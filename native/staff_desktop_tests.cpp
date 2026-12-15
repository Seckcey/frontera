#include "staff_desktop.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using namespace frontera;
using namespace frontera::staff_desktop;

void expect(bool condition, const char* failure) {
    if (condition) return;
    std::cerr << "FAIL: " << failure << '\n';
    std::exit(1);
}

bool all_zero(const std::vector<std::uint8_t>& bytes) {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t value) { return value == 0; });
}

Screen make_screen(std::uintptr_t monitor_id, LONG width, LONG height, LONG left = 0, LONG top = 0) {
    Screen screen{};
    screen.monitor = reinterpret_cast<HMONITOR>(monitor_id);
    screen.bounds = RECT{left, top, left + width, top + height};
    return screen;
}

struct FakeClockState {
    DualTime current{1'000, 1'700'000'000'000ULL};
    std::function<void()> on_read;

    void advance(std::uint64_t delta_ms) {
        current.monotonic_ms += delta_ms;
        current.wall_ms += delta_ms;
    }
};

class FakeClock final : public Clock {
public:
    explicit FakeClock(std::shared_ptr<FakeClockState> state) : state_(std::move(state)) {}

    DualTime now() override {
        if (state_->on_read) state_->on_read();
        return state_->current;
    }

private:
    std::shared_ptr<FakeClockState> state_;
};

struct FakeDesktopState {
    std::optional<Screen> primary = make_screen(0x1001, 16, 12);
    DWORD active_session = 1;
    bool unlocked = true;
    bool unchanged = true;
    std::uint32_t desktop_checks = 0;
    std::uint32_t screen_checks = 0;
    std::function<void()> on_desktop_check;
    std::function<void()> on_screen_check;
};

class FakeDesktopEnvironment final : public DesktopEnvironment {
public:
    explicit FakeDesktopEnvironment(std::shared_ptr<FakeDesktopState> state) : state_(std::move(state)) {}

    std::optional<Screen> primary_screen() override {
        return state_->primary;
    }

    bool desktop_available(DWORD session) override {
        ++state_->desktop_checks;
        if (state_->on_desktop_check) state_->on_desktop_check();
        return state_->unlocked && session != 0 && session != MAXDWORD && session == state_->active_session;
    }

    bool screen_unchanged(const Screen& screen) override {
        ++state_->screen_checks;
        if (state_->on_screen_check) state_->on_screen_check();
        return state_->unchanged && state_->primary &&
               state_->primary->monitor == screen.monitor &&
               state_->primary->bounds.left == screen.bounds.left &&
               state_->primary->bounds.top == screen.bounds.top &&
               state_->primary->bounds.right == screen.bounds.right &&
               state_->primary->bounds.bottom == screen.bounds.bottom;
    }

private:
    std::shared_ptr<FakeDesktopState> state_;
};

struct FakeInputState {
    std::array<bool, 256> keys{};
    std::array<bool, 3> buttons{};
    bool allow_dispatch = true;
    bool allow_release = true;
    std::uint32_t dispatch_calls = 0;
    std::uint32_t release_calls = 0;
    std::vector<Packet> dispatched;
    std::vector<std::string>* log = nullptr;
    std::function<void(const Packet&)> on_dispatch;
    std::function<void()> on_release;

    bool empty() const {
        return std::none_of(keys.begin(), keys.end(), [](bool held) { return held; }) &&
               std::none_of(buttons.begin(), buttons.end(), [](bool held) { return held; });
    }
};

class FakeInputBackend final : public InputBackend {
public:
    explicit FakeInputBackend(std::shared_ptr<FakeInputState> state) : state_(std::move(state)) {}

    bool dispatch(const Packet& packet, const Screen&) override {
        ++state_->dispatch_calls;
        if (state_->log) state_->log->push_back("input_dispatch");
        if (state_->on_dispatch) state_->on_dispatch(packet);
        if (!state_->allow_dispatch) return false;
        state_->dispatched.push_back(packet);
        if (packet.type == PacketType::key && packet.first < state_->keys.size()) {
            state_->keys[packet.first] = (packet.second == 1u);
        } else if (packet.type == PacketType::button && packet.first < state_->buttons.size()) {
            state_->buttons[packet.first] = (packet.second == 1u);
        }
        return true;
    }

    bool release() override {
        ++state_->release_calls;
        if (state_->log) state_->log->push_back("input_release");
        if (state_->on_release) state_->on_release();
        if (!state_->allow_release) return false;
        state_->keys.fill(false);
        state_->buttons.fill(false);
        return true;
    }

    bool empty() const override {
        return state_->empty();
    }

private:
    std::shared_ptr<FakeInputState> state_;
};

struct FakeWorkerState {
    std::uint64_t deadline = 0;
    CaptureEnd recorded_end = CaptureEnd::none;
    bool stopped = false;
    bool finished = false;
    bool finish_on_stop = false;
    bool joined_cleanly = false;
    bool joined_while_uncompleted = false;
    bool abandoned_without_join = false;
    std::uint32_t request_count = 0;
    std::uint32_t renew_count = 0;
    std::uint32_t stop_count = 0;
    CaptureWorker::Result next_result = CaptureWorker::Result::none;
    std::vector<std::uint8_t> next_pixels;
    std::vector<std::string>* log = nullptr;

    void stage_pixels(std::vector<std::uint8_t> pixels) {
        next_result = CaptureWorker::Result::pixels;
        next_pixels = std::move(pixels);
    }

    void stage_idle(std::vector<std::uint8_t> dirty_bytes = {}) {
        next_result = CaptureWorker::Result::idle;
        next_pixels = std::move(dirty_bytes);
    }

    void fail_with(CaptureEnd reason) {
        if (recorded_end == CaptureEnd::none) recorded_end = reason;
        deadline = 0;
        next_result = CaptureWorker::Result::failure;
    }
};

class FakeCaptureBackend final : public CaptureBackend {
public:
    explicit FakeCaptureBackend(std::shared_ptr<FakeWorkerState> state) : state_(std::move(state)) {}

    ~FakeCaptureBackend() override {
        if (state_->abandoned_without_join) return;
        if (state_->finished) {
            state_->joined_cleanly = true;
            if (state_->log) state_->log->push_back("worker_joined");
        } else {
            state_->joined_while_uncompleted = true;
            if (state_->log) state_->log->push_back("worker_joined_uncompleted");
        }
    }

    void request_frame() override {
        ++state_->request_count;
    }

    bool renew(std::uint64_t monotonic_deadline_ms, std::uint64_t monotonic_now_ms) override {
        ++state_->renew_count;
        if (state_->recorded_end != CaptureEnd::none || state_->finished) return false;
        if (monotonic_now_ms >= state_->deadline || monotonic_deadline_ms <= monotonic_now_ms) return false;
        state_->deadline = monotonic_deadline_ms;
        return true;
    }

    bool permitted(std::uint64_t monotonic_now_ms) const override {
        return state_->recorded_end == CaptureEnd::none && !state_->finished && monotonic_now_ms < state_->deadline;
    }

    CaptureEnd terminal_reason() const override {
        return state_->recorded_end;
    }

    void stop() override {
        ++state_->stop_count;
        state_->stopped = true;
        if (state_->recorded_end == CaptureEnd::none) {
            state_->recorded_end = CaptureEnd::stopped;
        }
        state_->deadline = 0;
        if (state_->log) state_->log->push_back("worker_stop");
        if (state_->finish_on_stop) {
            state_->finished = true;
        }
    }

    bool finished() const override {
        return state_->finished;
    }

    CaptureWorker::Result take_result(std::vector<std::uint8_t>& pixels) override {
        const auto result = state_->next_result;
        state_->next_result = CaptureWorker::Result::none;
        pixels.swap(state_->next_pixels);
        return result;
    }

    void abandon_uncompleted() override {
        state_->abandoned_without_join = true;
        if (state_->log) state_->log->push_back("worker_abandoned");
    }

private:
    std::shared_ptr<FakeWorkerState> state_;
};

struct FakeCaptureFactoryState {
    bool fail_next_create = false;
    bool finish_on_stop_default = false;
    std::vector<std::shared_ptr<FakeWorkerState>> created;
    std::vector<std::string>* log = nullptr;
    std::function<void()> on_create;

    std::shared_ptr<FakeWorkerState> latest() const {
        return created.empty() ? nullptr : created.back();
    }
};

class FakeCaptureFactory final : public CaptureFactory {
public:
    explicit FakeCaptureFactory(std::shared_ptr<FakeCaptureFactoryState> state) : state_(std::move(state)) {}

    std::unique_ptr<CaptureBackend> create(HWND, UINT, const Screen&, DWORD,
                                           std::uint64_t monotonic_deadline_ms) override {
        if (state_->fail_next_create) {
            state_->fail_next_create = false;
            return nullptr;
        }
        auto worker = std::make_shared<FakeWorkerState>();
        worker->deadline = monotonic_deadline_ms;
        worker->finish_on_stop = state_->finish_on_stop_default;
        worker->log = state_->log;
        state_->created.push_back(worker);
        if (state_->on_create) state_->on_create();
        return std::make_unique<FakeCaptureBackend>(worker);
    }

private:
    std::shared_ptr<FakeCaptureFactoryState> state_;
};

struct FakeSinkState {
    bool fail_acquire = false;
    std::optional<std::size_t> override_acquire_size;
    CommitResult commit_mode = CommitResult::committed_released;
    bool close_succeeds = true;
    bool idle_succeeds = true;

    std::uint64_t next_token = 1;
    std::uint32_t acquire_calls = 0;
    std::uint32_t commit_calls = 0;
    std::uint32_t close_calls = 0;
    std::uint32_t idle_calls = 0;
    bool last_closed_buffer_was_zeroed = false;

    std::vector<std::uint8_t> active_storage;
    std::vector<std::vector<std::uint8_t>> committed_pixels;
    std::vector<FrameMetadata> committed_meta;
    std::vector<FrameMetadata> idle_meta;

    std::function<void()> on_acquire;
    std::function<void(const FrameMetadata&)> on_commit;
    std::function<void()> on_close;
    std::function<void(const FrameMetadata&)> on_idle;
};

class FakeFrameSink final : public FrameSink {
public:
    explicit FakeFrameSink(std::shared_ptr<FakeSinkState> state) : state_(std::move(state)) {}

    std::optional<AcquiredBuffer> acquire_buffer(std::size_t byte_size) override {
        ++state_->acquire_calls;
        if (state_->on_acquire) state_->on_acquire();
        if (state_->fail_acquire) return std::nullopt;
        const std::size_t alloc_size = state_->override_acquire_size.value_or(byte_size);
        state_->active_storage.assign(alloc_size, 0xCCu);
        return AcquiredBuffer{state_->active_storage.data(), state_->active_storage.size(), state_->next_token++};
    }

    CommitResult commit_frame(const AcquiredBuffer& buffer, const FrameMetadata& metadata) override {
        ++state_->commit_calls;
        if (state_->on_commit) state_->on_commit(metadata);
        if (state_->commit_mode == CommitResult::failed) return CommitResult::failed;
        state_->committed_meta.push_back(metadata);
        std::vector<std::uint8_t> copy(metadata.byte_size);
        std::memcpy(copy.data(), buffer.data, metadata.byte_size);
        state_->committed_pixels.push_back(std::move(copy));
        return state_->commit_mode;
    }

    bool close_buffer(const AcquiredBuffer&) override {
        ++state_->close_calls;
        state_->last_closed_buffer_was_zeroed = all_zero(state_->active_storage);
        if (state_->on_close) state_->on_close();
        return state_->close_succeeds;
    }

    bool on_idle(const FrameMetadata& metadata) override {
        ++state_->idle_calls;
        if (state_->on_idle) state_->on_idle(metadata);
        if (!state_->idle_succeeds) return false;
        state_->idle_meta.push_back(metadata);
        return true;
    }

private:
    std::shared_ptr<FakeSinkState> state_;
};

struct Harness {
    std::vector<std::string> log;
    std::shared_ptr<FakeClockState> clock = std::make_shared<FakeClockState>();
    std::shared_ptr<FakeDesktopState> desktop = std::make_shared<FakeDesktopState>();
    std::shared_ptr<FakeInputState> input = std::make_shared<FakeInputState>();
    std::shared_ptr<FakeCaptureFactoryState> factory = std::make_shared<FakeCaptureFactoryState>();
    std::shared_ptr<FakeSinkState> sink = std::make_shared<FakeSinkState>();

    OwnerSnapshot owner{};
    std::uint32_t owner_reads = 0;
    std::uint32_t disable_com_calls = 0;
    std::uint32_t pump_calls = 0;
    std::uint32_t finish_worker_on_pump = 1;
    bool pump_advances_clock = false;
    std::function<void()> on_owner_read;
    std::function<void()> on_disable_com;
    std::function<bool()> on_pump;

    std::unique_ptr<StaffDesktopAdapter> adapter;

    Harness() {
        input->log = &log;
        factory->log = &log;
        reset_owner(1, 1, DualDeadline{5'000, clock->current.wall_ms + 4'000});
    }

    void reset_owner(std::uint64_t generation, std::uint64_t grant_seq, DualDeadline grant_deadline) {
        owner.sharing_allowed = true;
        owner.stop_visible = true;
        owner.consent_active = true;
        owner.consent_deadline = DualDeadline{
            grant_deadline.monotonic_ms + 60'000,
            grant_deadline.wall_ms + 60'000,
        };
        owner.generation = generation;
        owner.grant_sequence = grant_seq;
        owner.grant_deadline = grant_deadline;
        owner.session_cutoff = DualDeadline{
            grant_deadline.monotonic_ms + 120'000,
            grant_deadline.wall_ms + 120'000,
        };
        owner.painted = PaintedFrameState{};
        owner.visibility_deadline = DualDeadline{};
    }

    void build(std::uint32_t max_pump_steps = 8, std::uint64_t pump_budget_ms = 500) {
        Dependencies deps;
        deps.clock = std::make_unique<FakeClock>(clock);
        deps.desktop = std::make_unique<FakeDesktopEnvironment>(desktop);
        deps.input = std::make_unique<FakeInputBackend>(input);
        deps.capture_factory = std::make_unique<FakeCaptureFactory>(factory);
        deps.frame_sink = std::make_unique<FakeFrameSink>(sink);
        deps.max_stop_pump_steps = max_pump_steps;
        deps.stop_pump_budget_ms = pump_budget_ms;
        deps.owner_snapshot = [this] {
            ++owner_reads;
            if (on_owner_read) on_owner_read();
            return owner;
        };
        deps.disable_com = [this] {
            ++disable_com_calls;
            log.push_back("disable_com");
            if (on_disable_com) on_disable_com();
        };
        deps.pump = [this] {
            ++pump_calls;
            log.push_back("pump");
            if (pump_advances_clock) clock->advance(25);
            if (on_pump) return on_pump();
            if (auto worker = factory->latest(); worker && finish_worker_on_pump > 0 && pump_calls >= finish_worker_on_pump) {
                worker->finished = true;
            }
            return true;
        };
        adapter = std::make_unique<StaffDesktopAdapter>(std::move(deps));
    }

    StartResult start_default(std::uint64_t generation = 1, std::uint64_t grant_seq = 1) {
        StartConfig cfg{};
        cfg.generation = generation;
        cfg.grant = Grant{grant_seq, owner.grant_deadline};
        cfg.console_session = desktop->active_session;
        return adapter->start(cfg);
    }

    void mark_painted(std::uint64_t generation, std::uint64_t grant_seq, std::uint64_t frame_id) {
        owner.painted.ack = FrameAck::painted;
        owner.painted.encrypted_verified = true;
        owner.painted.live_matching = true;
        owner.painted.generation = generation;
        owner.painted.grant_sequence = grant_seq;
        owner.painted.frame_id = frame_id;
    }
};

std::vector<std::uint8_t> solid_rgba(std::uint32_t width, std::uint32_t height,
                                     std::uint8_t r, std::uint8_t g, std::uint8_t b, std::uint8_t a = 255) {
    std::vector<std::uint8_t> pixels(std::size_t{width} * std::size_t{height} * 4u);
    for (std::size_t i = 0; i < pixels.size(); i += 4u) {
        pixels[i] = r;
        pixels[i + 1u] = g;
        pixels[i + 2u] = b;
        pixels[i + 3u] = a;
    }
    return pixels;
}

void test_downscaling_and_metadata_bounds() {
    // Aspect-preserving proportional output dimensions <= 1920x1080.
    expect(compute_output_dimensions(1920, 1080) == Dimensions{1920, 1080, false}, "1080p stays 1:1");
    expect(compute_output_dimensions(800, 600) == Dimensions{800, 600, false}, "small screen stays 1:1");
    expect(compute_output_dimensions(3840, 2160) == Dimensions{1920, 1080, true}, "4K scales cleanly to 1920x1080");
    expect(compute_output_dimensions(2560, 1440) == Dimensions{1920, 1080, true}, "1440p scales cleanly to 1920x1080");
    expect(compute_output_dimensions(3440, 1440) == Dimensions{1920, 804, true}, "ultrawide scales proportionally");
    expect(compute_output_dimensions(5120, 1440) == Dimensions{1920, 540, true}, "super-ultrawide scales proportionally");
    expect(compute_output_dimensions(1080, 1920) == Dimensions{608, 1080, true}, "portrait scales by height bound");
    expect(compute_output_dimensions(2560, 1920) == Dimensions{1440, 1080, true}, "4:3 scales proportionally");
    expect(compute_output_dimensions(2000, 1) == Dimensions{1920, 1, true}, "extreme wide keeps height >= 1");
    expect(compute_output_dimensions(1, 2000) == Dimensions{1, 1080, true}, "extreme tall keeps width >= 1");
    expect(!compute_output_dimensions(0, 1080) && !compute_output_dimensions(1920, 0), "zero dimensions rejected");
    expect(!compute_output_dimensions(8192, 8192), "dimensions exceeding max_frame_bytes rejected");

    // Verify exact 2x2 RGBA box-averaging on 4x4 -> 2x2.
    std::vector<std::uint8_t> src(4u * 4u * 4u, 0u);
    auto set_px = [&](std::uint32_t x, std::uint32_t y, std::uint8_t r, std::uint8_t g, std::uint8_t b, std::uint8_t a) {
        const std::size_t off = (std::size_t{y} * 4u + x) * 4u;
        src[off] = r;
        src[off + 1u] = g;
        src[off + 2u] = b;
        src[off + 3u] = a;
    };
    set_px(0, 0, 10, 20, 30, 255);
    set_px(1, 0, 30, 40, 50, 255);
    set_px(0, 1, 50, 60, 70, 255);
    set_px(1, 1, 70, 80, 90, 255);
    set_px(2, 0, 100, 100, 100, 255);
    set_px(3, 0, 100, 100, 100, 255);
    set_px(2, 1, 100, 100, 100, 255);
    set_px(3, 1, 100, 100, 100, 255);
    for (std::uint32_t y = 2; y < 4; ++y) {
        for (std::uint32_t x = 0; x < 4; ++x) {
            set_px(x, y, 200, 150, 50, 255);
        }
    }
    std::vector<std::uint8_t> dst(2u * 2u * 4u, 0u);
    expect(downscale_rgba(src.data(), 4, 4, dst.data(), 2, 2), "4x4 -> 2x2 downscale succeeds");
    expect(dst[0] == 40 && dst[1] == 50 && dst[2] == 60 && dst[3] == 255, "top-left 2x2 average exact");
    expect(dst[4] == 100 && dst[5] == 100 && dst[6] == 100 && dst[7] == 255, "top-right 2x2 average exact");
    expect(dst[8] == 200 && dst[9] == 150 && dst[10] == 50 && dst[11] == 255, "bottom-left average exact");
    expect(dst[12] == 200 && dst[13] == 150 && dst[14] == 50 && dst[15] == 255, "bottom-right average exact");

    // End-to-end 4K capture downscales proportionally to 1920x1080 and enforces single outstanding demand.
    Harness h;
    h.desktop->primary = make_screen(0x2001, 3840, 2160);
    h.build();
    expect(h.start_default() == StartResult::started, "4K adapter starts");
    expect(h.adapter->request_frame() == FrameRequestResult::requested, "first frame demand accepted");
    expect(h.adapter->request_frame() == FrameRequestResult::already_pending, "single outstanding captured demand enforced");
    expect(h.factory->latest()->request_count == 1, "worker receives only one request");

    h.factory->latest()->stage_pixels(solid_rgba(3840, 2160, 12, 34, 56, 255));
    expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "4K frame downscaled and issued");
    expect(h.sink->committed_meta.size() == 1, "one frame metadata committed");
    const auto& meta = h.sink->committed_meta.front();
    expect(valid_frame_metadata(meta), "issued metadata passes bounds validation");
    expect(meta.kind == FrameKind::rgba && meta.source_width == 3840 && meta.source_height == 2160 &&
           meta.width == 1920 && meta.height == 1080 && meta.stride == 1920u * 4u &&
           meta.byte_size == 1920u * 1080u * 4u && meta.downscaled && meta.frame_id == 1,
           "4K downscaled metadata exact");
    expect(h.sink->committed_pixels.front().size() == meta.byte_size &&
           h.sink->committed_pixels.front()[0] == 12 &&
           h.sink->committed_pixels.front()[1] == 34 &&
           h.sink->committed_pixels.front()[2] == 56 &&
           h.sink->committed_pixels.front()[3] == 255,
           "downscaled RGBA pixels match");

    // Bounded frame metadata rejects malformed values.
    FrameMetadata bad = meta;
    bad.width = 1921;
    expect(!valid_frame_metadata(bad), "oversized output width rejected");
    bad = meta;
    bad.stride += 4;
    expect(!valid_frame_metadata(bad), "mismatched stride rejected");
    bad = meta;
    bad.kind = FrameKind::idle;
    expect(!valid_frame_metadata(bad), "idle metadata with nonzero frame_id/dimensions rejected");

    const auto settled = h.adapter->stop();
    expect(settled.drained(), "clean stop drains 4K test");
}

void test_static_idle_without_fabricated_pixels() {
    Harness h;
    h.build();
    expect(h.start_default() == StartResult::started, "start for static idle");
    expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame for static idle");

    // Stage idle with dirty residual bytes to verify zeroizing and zero pixel fabrication.
    h.factory->latest()->stage_idle({0xAAu, 0xBBu, 0xCCu, 0xDDu});
    expect(h.adapter->handle_capture() == CaptureHandleResult::forwarded_idle, "idle forwarded");
    expect(h.sink->acquire_calls == 0 && h.sink->commit_calls == 0, "idle acquires no buffer and fabricates no pixels");
    expect(h.sink->idle_calls == 1 && h.sink->idle_meta.size() == 1, "idle delivered once");
    const auto& idle = h.sink->idle_meta.front();
    expect(valid_frame_metadata(idle) && idle.kind == FrameKind::idle && idle.frame_id == 0 &&
           idle.width == 0 && idle.height == 0 && idle.stride == 0 && idle.byte_size == 0 &&
           !idle.downscaled && idle.generation == 1 && idle.grant_sequence == 1,
           "idle metadata bounded with zero dimensions and frame_id 0");
    expect(h.adapter->last_issued_frame_id() == 0 && !h.adapter->frame_pending(),
           "idle clears pending demand without issuing a pixel frame id");

    // Input must remain refused when only static idle has occurred (no live painted pixel frame).
    h.mark_painted(1, 1, 1);
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::move, 100, 100}, 1, 1}) ==
           InputResult::rejected_not_painted,
           "static idle cannot unlock input even if caller claims painted frame 1");
    expect(h.input->dispatch_calls == 0, "no input dispatched after static idle");

    // Demand slot cleared, so a follow-up request is accepted.
    expect(h.adapter->request_frame() == FrameRequestResult::requested, "subsequent demand accepted after idle");
    const auto settled = h.adapter->stop();
    expect(settled.drained() && settled.missing_frame, "stop while second demand pending records missing_frame");
}

void test_input_gate_painted_vs_released_consent_and_desktop() {
    Harness h;
    h.build();
    expect(h.start_default() == StartResult::started, "start for input gate");
    expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
    h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
    expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame 1");
    expect(h.adapter->last_issued_frame_id() == 1, "frame 1 recorded");

    const InputRequest move_req{Packet{PacketType::move, 500, 500}, 1, 1};
    const InputRequest key_a_down{Packet{PacketType::key, 'A', 1}, 1, 1};

    // 1. FrameAck::none -> rejected.
    expect(h.adapter->inject_input(move_req) == InputResult::rejected_not_painted, "none ack rejected");

    // 2. RELEASED alone -> insufficient even if encrypted/live flags are true!
    h.owner.painted = PaintedFrameState{FrameAck::released, true, true, 1, 1, 1};
    expect(h.adapter->inject_input(move_req) == InputResult::rejected_not_painted, "RELEASED alone insufficient for input");

    // 3. Unencrypted PAINTED -> rejected.
    h.owner.painted = PaintedFrameState{FrameAck::painted, false, true, 1, 1, 1};
    expect(h.adapter->inject_input(move_req) == InputResult::rejected_not_painted, "unencrypted PAINTED rejected");

    // 4. Non-live/non-matching PAINTED -> rejected.
    h.owner.painted = PaintedFrameState{FrameAck::painted, true, false, 1, 1, 1};
    expect(h.adapter->inject_input(move_req) == InputResult::rejected_not_painted, "non-matching PAINTED rejected");

    // 5. Wrong generation / future frame_id -> rejected.
    h.owner.painted = PaintedFrameState{FrameAck::painted, true, true, 2, 1, 1};
    expect(h.adapter->inject_input(move_req) == InputResult::rejected_not_painted, "wrong generation PAINTED rejected");
    h.owner.painted = PaintedFrameState{FrameAck::painted, true, true, 1, 1, 2};
    expect(h.adapter->inject_input(move_req) == InputResult::rejected_not_painted, "unissued frame_id PAINTED rejected");

    // 6. Malformed/disallowed packets rejected even with valid PAINTED.
    h.mark_painted(1, 1, 1);
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, VK_LWIN, 1}, 1, 1}) ==
           InputResult::rejected_invalid_packet, "disallowed system key rejected");
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 3, 1}, 1, 1}) ==
           InputResult::rejected_invalid_packet, "out-of-range button rejected");
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::wheel, 0, 0, 121}, 1, 1}) ==
           InputResult::rejected_invalid_packet, "invalid wheel delta rejected");
    expect(h.input->dispatch_calls == 0, "no rejected input reached backend");

    // 7. Valid live matching encrypted PAINTED -> injected and key held.
    expect(h.adapter->inject_input(key_a_down) == InputResult::injected, "valid key down injected");
    expect(h.input->dispatch_calls == 1 && !h.input->empty(), "key 'A' held");

    // 8. Invisible Stop halts sharing and releases held key immediately.
    h.owner.stop_visible = false;
    expect(h.adapter->inject_input(move_req) == InputResult::rejected_stop_visibility, "invisible Stop blocks input");
    expect(!h.adapter->sharing_enabled() && h.input->empty() && h.input->release_calls == 1,
           "invisible Stop immediately disables sharing and releases held input");
    const auto settled_stop = h.adapter->stop();
    expect(settled_stop.drained() && settled_stop.reason == StopReason::stop_not_visible,
           "stop_not_visible settles cleanly");

    // 9. Stale/expired consent on wall clock blocks input and releases held keys.
    Harness h2;
    h2.build();
    expect(h2.start_default() == StartResult::started, "start for consent check");
    expect(h2.adapter->request_frame() == FrameRequestResult::requested, "request frame");
    h2.factory->latest()->stage_pixels(solid_rgba(16, 12, 9, 9, 9));
    expect(h2.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame");
    h2.mark_painted(1, 1, 1);
    expect(h2.adapter->inject_input(key_a_down) == InputResult::injected, "hold key before consent expiry");
    h2.owner.consent_deadline.wall_ms = h2.clock->current.wall_ms; // expired on wall clock
    expect(h2.adapter->inject_input(move_req) == InputResult::rejected_consent, "expired wall consent rejected");
    expect(!h2.adapter->sharing_enabled() && h2.input->empty(), "consent loss releases held input immediately");
    expect(h2.adapter->stop().drained(), "consent expiry settles cleanly");

    // 10. Desktop recheck directly before injection fails closed without injecting.
    Harness h3;
    h3.build();
    expect(h3.start_default() == StartResult::started, "start for desktop recheck");
    expect(h3.adapter->request_frame() == FrameRequestResult::requested, "request frame");
    h3.factory->latest()->stage_pixels(solid_rgba(16, 12, 5, 5, 5));
    expect(h3.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame");
    h3.mark_painted(1, 1, 1);
    // Flip desktop unavailable specifically on the explicit pre-injection recheck (2nd check inside inject_input).
    const std::uint32_t baseline = h3.desktop->desktop_checks;
    h3.desktop->on_desktop_check = [&] {
        if (h3.desktop->desktop_checks == baseline + 2u) {
            h3.desktop->unlocked = false;
        }
    };
    expect(h3.adapter->inject_input(key_a_down) == InputResult::rejected_desktop,
           "desktop recheck directly before injection blocks SendInput");
    expect(h3.input->dispatch_calls == 0 && !h3.adapter->sharing_enabled(),
           "zero input dispatched when pre-injection desktop recheck fails");
    expect(h3.adapter->stop().drained(), "desktop recheck stop drains");
}

void test_crossed_grant_dual_clocks_and_renew_cannot_extend_pending_frame() {
    // Subcase A: Renew cannot extend pending frame past its original cutoff.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{2'000, h.clock->current.wall_ms + 1'000});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start grant 1");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame under grant 1");

        // Renew to grant 2 with much later deadlines before grant 1 expires.
        h.clock->advance(500); // mono=1500, wall=+500
        const DualDeadline grant2_deadline{5'000, h.clock->current.wall_ms + 4'000};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2_deadline;
        expect(h.adapter->renew(Grant{2, grant2_deadline}), "renew to grant 2 succeeds");

        // Stale/replayed grant sequence is rejected without altering active grant.
        expect(!h.adapter->renew(Grant{2, DualDeadline{9'000, h.clock->current.wall_ms + 8'000}}),
               "duplicate grant sequence rejected");
        expect(!h.adapter->renew(Grant{1, DualDeadline{9'000, h.clock->current.wall_ms + 8'000}}),
               "older grant sequence rejected");

        // Advance past grant 1's original cutoff (mono=2000), while grant 2 is still live (mono < 5000).
        h.clock->advance(500); // mono=2000
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 77, 88, 99));
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_cutoff_expired,
               "renew cannot extend pending frame past original cutoff");
        expect(h.sink->acquire_calls == 0 && h.sink->commit_calls == 0, "expired pending frame never issued");
        expect(h.adapter->sharing_enabled() && !h.adapter->frame_pending(),
               "healthy grant 2 remains active and demand slot clears");

        // Fresh frame under grant 2 succeeds.
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "fresh request under grant 2");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 11, 22, 33));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "grant 2 frame issued");
        expect(h.sink->committed_meta.back().grant_sequence == 2, "metadata carries grant sequence 2");

        // Input tagged with old grant sequence 1 is rejected (crossed grant), while up releases held input.
        h.mark_painted(1, 2, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'A', 1}, 1, 2}) ==
               InputResult::injected, "key down under current grant 2 succeeds");
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'B', 1}, 1, 1}) ==
               InputResult::rejected_crossed_grant, "key down under crossed grant 1 rejected");
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'A', 0}, 1, 1}) ==
               InputResult::rejected_crossed_grant && h.input->empty(),
               "key up under crossed grant releases held inputs instead of leaving keys stuck");

        expect(h.adapter->stop().drained(), "grant 2 test drains");
    }

    // Subcase B: Pending frame from grant 1 arriving BEFORE original cutoff after grant moved to 2 is still rejected.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{2'000, h.clock->current.wall_ms + 2'000});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for early crossed grant");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request under grant 1");

        h.clock->advance(200);
        const DualDeadline grant2_deadline{6'000, h.clock->current.wall_ms + 6'000};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2_deadline;
        expect(h.adapter->renew(Grant{2, grant2_deadline}), "renew to grant 2");

        h.clock->advance(100); // still before grant 1's cutoff 2000
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 44, 55, 66));
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_crossed_grant,
               "crossed grant rejects pending frame even before original cutoff");
        expect(h.sink->commit_calls == 0, "crossed grant emits no pixels");
        expect(h.adapter->stop().drained(), "crossed grant test drains");
    }

    // Subcase C: Crossed grant / cutoff violation at final pixel issue (after copy, before commit) zeroizes buffer!
    {
        Harness h;
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for final-issue crossed grant");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 0xABu, 0xCDu, 0xEFu));

        // Flip owner's grant_sequence to 2 right after pre-copy check, before final pixel issue check.
        const std::uint32_t reads_before = h.owner_reads;
        h.on_owner_read = [&] {
            // Read 1 = worker result check, Read 2 = pre-copy check, Read 3 = final pixel issue check.
            if (h.owner_reads == reads_before + 3u) {
                h.owner.grant_sequence = 2;
            }
        };
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_crossed_grant,
               "final pixel issue check rejects crossed grant");
        expect(h.sink->commit_calls == 0, "commit_frame never called when final check fails");
        expect(h.sink->close_calls == 1 && h.sink->last_closed_buffer_was_zeroed,
               "destination buffer zeroized before close_buffer");
        expect(h.adapter->stop().drained(), "final-issue test drains");
    }

    // Subcase D: Dual clocks — wall clock expiry halts even when monotonic has not expired,
    // and monotonic expiry halts even when wall clock rolled back, and monotonic regression fails closed.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 500});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start wall-expiry test");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        // Jump wall clock past wall deadline without moving monotonic past 10000.
        h.clock->current.wall_ms += 500;
        h.clock->current.monotonic_ms += 10;
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_grant_expired,
               "wall clock expiry rejects capture even while monotonic clock has time left");
        expect(!h.adapter->sharing_enabled(), "wall clock expiry halts sharing");
        expect(h.adapter->stop().drained(), "wall expiry drains");
    }
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{2'000, h.clock->current.wall_ms + 50'000});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start monotonic-expiry test");
        // Roll wall clock backward while advancing monotonic past deadline.
        h.clock->current.wall_ms -= 10'000;
        h.clock->current.monotonic_ms = 2'000;
        const auto req = h.adapter->request_frame();
        expect(req == FrameRequestResult::denied_worker,
               "monotonic expiry fails closed even when wall clock rolls back");
        expect(!h.adapter->sharing_enabled(), "monotonic expiry halts sharing");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.reason == StopReason::grant_expired,
               "monotonic expiry records grant_expired and drains");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start monotonic-regression test");
        h.clock->advance(50);
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "advance monotonic to 1050");
        h.clock->current.monotonic_ms -= 10; // illegal monotonic regression
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 1, 1));
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_clock,
               "monotonic clock regression fails closed");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.reason == StopReason::clock_invalid,
               "monotonic regression records clock_invalid");
    }
}

void test_reentrant_input_stop_and_ordering() {
    // Subcase A: Reentrant Stop inside SendInput returns Release::busy, arms owed release,
    // and releases BOTH earlier held key and just-pressed key immediately on unwind!
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for reentrant Stop in SendInput");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 8, 8, 8));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame");
        h.mark_painted(1, 1, 1);

        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'A', 1}, 1, 1}) ==
               InputResult::injected, "hold key 'A'");

        std::optional<Settlement> inner_stop;
        InputResult nested_press = InputResult::injected;
        InputResult nested_up = InputResult::injected;
        bool sharing_during_reentrant_stop = true;
        std::uint32_t pumps_during_dispatch = 99;
        std::uint32_t com_during_dispatch = 99;

        h.input->on_dispatch = [&](const Packet& pkt) {
            if (pkt.type == PacketType::key && pkt.first == static_cast<std::uint32_t>('B') && pkt.second == 1u) {
                // Reentrant press must be rejected without queuing.
                nested_press = h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'C', 1}, 1, 1});
                // Reentrant key-up must arm owed release and report busy.
                nested_up = h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'A', 0}, 1, 1});
                // Reentrant Stop inside SendInput.
                inner_stop = h.adapter->stop();
                sharing_during_reentrant_stop = h.adapter->sharing_enabled();
                pumps_during_dispatch = h.pump_calls;
                com_during_dispatch = h.disable_com_calls;
            }
        };

        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'B', 1}, 1, 1}) ==
               InputResult::injected, "outer dispatch of 'B' completes");

        expect(nested_press == InputResult::rejected_reentrant, "reentrant press dropped without queuing");
        expect(nested_up == InputResult::release_busy, "reentrant up returns busy while injecting");
        expect(inner_stop.has_value(), "reentrant Stop ran");
        expect(!sharing_during_reentrant_stop, "reentrant Stop disabled sharing immediately");
        expect(pumps_during_dispatch == 0 && com_during_dispatch == 0,
               "reentrant Stop inside SendInput neither pumps nor invokes COM prematurely");
        expect(inner_stop->sharing_disabled && inner_stop->worker_stopped &&
               inner_stop->release == managed::Release::busy && inner_stop->owed_release_pending &&
               !inner_stop->drained(),
               "reentrant Stop reports actual busy/owed settlement instead of lying");

        // Immediately upon unwind of inject_input('B'), owed release cleared BOTH 'A' and 'B'!
        expect(h.input->empty() && h.input->release_calls == 1,
               "owed release ran immediately on unwind and cleared both held keys");
        expect(h.adapter->settlement().release_settled(), "release is now settled after unwind");

        // Outer settle now runs COM disable (seeing sharing disabled!), pumps until finished, and drains.
        bool sharing_in_com = true;
        h.on_disable_com = [&] { sharing_in_com = h.adapter->sharing_enabled(); };
        const auto final_settlement = h.adapter->settle();
        expect(!sharing_in_com && h.disable_com_calls == 1, "disable_com saw sharing already disabled");
        expect(final_settlement.drained() && final_settlement.worker_joined && final_settlement.release_settled(),
               "outer settle drains cleanly after reentrant Stop");
    }

    // Subcase B: Reentrant Stop inside FrameSink::acquire_buffer reports buffer_outstanding and zeroizes aborted buffer.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for reentrant Stop in acquire_buffer");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 3, 4, 5));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame 1");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 0, 1}, 1, 1}) ==
               InputResult::injected, "hold mouse button");

        const std::uint32_t acquire_before_frame2 = h.sink->acquire_calls;
        const std::uint32_t commit_before_frame2 = h.sink->commit_calls;
        const std::uint32_t close_before_frame2 = h.sink->close_calls;
        const std::size_t committed_meta_before_frame2 = h.sink->committed_meta.size();
        const std::size_t committed_pixels_before_frame2 = h.sink->committed_pixels.size();
        expect(acquire_before_frame2 == 1u && commit_before_frame2 == 1u && close_before_frame2 == 1u &&
               committed_meta_before_frame2 == 1u && committed_pixels_before_frame2 == 1u &&
               h.sink->committed_meta.front().frame_id == 1ull && h.adapter->last_issued_frame_id() == 1ull &&
               !h.sink->last_closed_buffer_was_zeroed,
               "frame 1 acquired, committed, and closed before frame 2");

        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 6, 7, 8));

        std::optional<Settlement> stop_in_acquire;
        h.sink->on_acquire = [&] {
            stop_in_acquire = h.adapter->stop();
        };
        expect(h.adapter->handle_capture() == CaptureHandleResult::ignored_inactive,
               "reentrant Stop during acquire_buffer aborts frame before copy");
        expect(stop_in_acquire.has_value() && stop_in_acquire->buffer_outstanding &&
               stop_in_acquire->outstanding_buffers == 1 && !stop_in_acquire->drained() &&
               stop_in_acquire->release_settled() && h.input->empty(),
               "reentrant Stop during acquire_buffer releases held input immediately and reports buffer outstanding");
        expect(h.sink->acquire_calls == acquire_before_frame2 + 1u &&
               h.sink->commit_calls == commit_before_frame2 &&
               h.sink->committed_meta.size() == committed_meta_before_frame2 &&
               h.sink->committed_pixels.size() == committed_pixels_before_frame2 &&
               h.adapter->last_issued_frame_id() == 1ull &&
               h.sink->close_calls == close_before_frame2 + 1u &&
               !h.sink->active_storage.empty() && h.sink->last_closed_buffer_was_zeroed,
               "aborted buffer zeroized and closed without commit");
        const auto settled = h.adapter->settle();
        expect(settled.drained() && !settled.buffer_outstanding && settled.missing_frame,
               "settle completes after frame flight unwinds");
    }

    // Subcase B2: Reentrant Stop inside FrameSink::commit_frame reports buffer_outstanding while on stack.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for reentrant Stop in commit_frame");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 9, 10, 11));

        std::optional<Settlement> stop_in_commit;
        h.sink->on_commit = [&](const FrameMetadata&) {
            stop_in_commit = h.adapter->stop();
        };
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels,
               "commit_frame completes after reentrant Stop");
        expect(stop_in_commit.has_value() && stop_in_commit->sharing_disabled &&
               stop_in_commit->worker_stopped && stop_in_commit->buffer_outstanding &&
               stop_in_commit->outstanding_buffers == 1 && !stop_in_commit->drained(),
               "reentrant Stop inside commit_frame reports buffer_outstanding");
        expect(h.sink->acquire_calls == 1u && h.sink->commit_calls == 1u && h.sink->close_calls == 1u &&
               h.adapter->last_issued_frame_id() == 1ull,
               "committed frame closed once after reentrant Stop inside commit_frame");
        const auto settled = h.adapter->settle();
        expect(settled.drained() && !settled.buffer_outstanding,
               "settle drains after commit_frame buffer closes");
    }

    // Subcase C: Exact top-level Stop order: sharing disabled before COM -> worker_stop -> input_release -> disable_com -> pump -> worker_joined.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for Stop order");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'D', 1}, 1, 1}) ==
               InputResult::injected, "hold key 'D'");

        h.log.clear();
        bool sharing_during_com = true;
        h.on_disable_com = [&] { sharing_during_com = h.adapter->sharing_enabled(); };
        const auto settled = h.adapter->stop();
        expect(!sharing_during_com, "Stop disables sharing before COM");
        expect(settled.drained(), "top-level Stop drains");
        const std::vector<std::string> expected{"worker_stop", "input_release", "disable_com", "pump", "worker_joined"};
        expect(h.log == expected, "exact Stop order: stop worker, release now, COM, pump until finished, join");
    }
}

void test_blocked_worker_never_joined_on_sta() {
    // Subcase A: Blocked worker stays alive across bounded pump, held input still released immediately,
    // later finishes and is drained/zeroized/joined on settle().
    {
        Harness h;
        h.finish_worker_on_pump = 0; // worker never finishes during pump
        h.pump_advances_clock = true;
        h.build(5, 500);
        expect(h.start_default() == StartResult::started, "start for blocked worker");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 4, 5, 6));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'E', 1}, 1, 1}) ==
               InputResult::injected, "hold key 'E'");

        const auto worker = h.factory->latest();
        worker->stage_pixels(solid_rgba(16, 12, 99, 88, 77)); // residual pixels in blocked worker

        const auto stopped = h.adapter->stop();
        expect(stopped.sharing_disabled && stopped.worker_stopped && !stopped.worker_finished &&
               !stopped.worker_joined && stopped.worker_blocked && !stopped.drained(),
               "blocked worker reported truthfully as unfinished and unjoined");
        expect(stopped.release_settled() && h.input->empty(),
               "held input released immediately without waiting for blocked worker");
        expect(h.pump_calls == 5, "pump bounded by max_stop_pump_steps");
        expect(!worker->joined_cleanly && !worker->joined_while_uncompleted,
               "blocked worker was NOT joined on STA");

        // Follow-up settle while still blocked still does not join.
        const auto still_blocked = h.adapter->settle();
        expect(still_blocked.worker_blocked && !still_blocked.drained() && !worker->joined_while_uncompleted,
               "repeated settle never joins uncompleted worker");

        // Once worker actually completes, settle drains residual pixels and joins cleanly.
        worker->finished = true;
        const auto final_settled = h.adapter->settle();
        expect(final_settled.drained() && final_settled.worker_finished && final_settled.worker_joined &&
               !final_settled.worker_blocked && worker->joined_cleanly && !worker->joined_while_uncompleted,
               "completed worker is drained and joined cleanly on settle");
        expect(worker->next_pixels.empty(), "residual pixels drained from completed worker");
    }

    // Subcase B: Destroying adapter while worker is STILL blocked abandons instead of joining on STA.
    {
        std::shared_ptr<FakeWorkerState> worker;
        {
            Harness h;
            h.finish_worker_on_pump = 0;
            h.build(3, 500);
            expect(h.start_default() == StartResult::started, "start for destructor abandon test");
            worker = h.factory->latest();
            const auto stopped = h.adapter->stop();
            expect(stopped.worker_blocked && !stopped.drained(), "worker blocked at stop");
        }
        expect(worker->abandoned_without_join && !worker->joined_while_uncompleted,
               "destructor never joins an uncompleted worker on STA");
    }
}

void test_lock_display_and_failed_releases() {
    // Subcase A: Lock screen (desktop_unavailable) — no target switch, release stays desktop_lost until unlock.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for lock test");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 10, 20, 30));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'F', 1}, 1, 1}) ==
               InputResult::injected, "hold key 'F'");

        // Lock the desktop.
        h.desktop->unlocked = false;
        expect(h.adapter->request_frame() == FrameRequestResult::denied_desktop, "lock blocks frame request");
        expect(!h.adapter->sharing_enabled() && h.input->release_calls == 0 && !h.input->empty(),
               "locked desktop receives no injected release (no target switch) and key stays owed");

        const auto locked_stop = h.adapter->stop();
        expect(locked_stop.worker_finished && locked_stop.worker_joined &&
               locked_stop.release == managed::Release::desktop_lost &&
               locked_stop.held_input_remaining && !locked_stop.drained() &&
               locked_stop.reason == StopReason::desktop_unavailable,
               "settlement withholds drained while release is desktop_lost");
        expect(h.input->release_calls == 0, "still zero release injections on locked desktop");

        // Unlock desktop -> settle releases held key and drains.
        h.desktop->unlocked = true;
        const auto unlocked_settle = h.adapter->settle();
        expect(unlocked_settle.drained() && unlocked_settle.release == managed::Release::settled &&
               !unlocked_settle.held_input_remaining && h.input->empty() && h.input->release_calls == 1,
               "returning to unlocked shared desktop settles owed release");
    }

    // Subcase B: Blocked release (SendInput refused) — stays owed until unblocked.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for blocked release");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 1, 1));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 2, 1}, 1, 1}) ==
               InputResult::injected, "hold right button");

        h.input->allow_release = false;
        const auto blocked = h.adapter->stop();
        expect(blocked.worker_finished && blocked.release == managed::Release::blocked &&
               blocked.held_input_remaining && !blocked.drained(),
               "blocked release reported truthfully and prevents drained");

        h.input->allow_release = true;
        const auto cleared = h.adapter->settle();
        expect(cleared.drained() && cleared.release == managed::Release::settled && h.input->empty(),
               "subsequent settle clears blocked release");
    }

    // Subcase C: Primary display change while unlocked halts with display_changed AND releases held keys immediately!
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for display change");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 2, 3, 4));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame 1");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'G', 1}, 1, 1}) ==
               InputResult::injected, "hold key 'G'");

        const std::uint32_t acquire_before_frame2 = h.sink->acquire_calls;
        const std::uint32_t commit_before_frame2 = h.sink->commit_calls;
        const std::uint32_t close_before_frame2 = h.sink->close_calls;
        expect(acquire_before_frame2 == 1u && commit_before_frame2 == 1u && close_before_frame2 == 1u &&
               h.sink->committed_meta.size() == 1u && h.sink->committed_meta.front().frame_id == 1ull &&
               h.adapter->last_issued_frame_id() == 1ull,
               "frame 1 issued, committed, and closed before display change on frame 2");

        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
        h.desktop->unchanged = false; // display resolution/monitor changed while desktop stays unlocked
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 9, 8, 7));
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_display,
               "display change rejects worker result");
        expect(!h.adapter->sharing_enabled() && h.input->empty() && h.input->release_calls == 1 &&
               h.sink->acquire_calls == acquire_before_frame2 &&
               h.sink->commit_calls == commit_before_frame2 &&
               h.sink->close_calls == close_before_frame2 &&
               h.adapter->last_issued_frame_id() == 1ull,
               "display change immediately releases held input on the still-unlocked desktop without issuing frame 2");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.reason == StopReason::display_changed && settled.missing_frame,
               "display change settles with display_changed reason");
    }
}

void test_pause_and_resume_generation_isolation() {
    Harness h;
    h.finish_worker_on_pump = 0; // first control worker completion manually during pause
    h.build(2, 500);
    expect(h.start_default(1, 1) == StartResult::started, "start generation 1");
    expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame gen 1");
    h.factory->latest()->stage_pixels(solid_rgba(16, 12, 5, 6, 7));
    expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame gen 1");
    h.mark_painted(1, 1, 1);
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'H', 1}, 1, 1}) ==
           InputResult::injected, "hold key 'H' in gen 1");

    // Pause while worker is still blocked -> sharing disabled, held key released, but cannot resume until drained!
    const auto pausing = h.adapter->pause();
    expect(!h.adapter->sharing_enabled() && h.adapter->state() == AdapterState::pausing &&
           pausing.reason == StopReason::paused && pausing.release_settled() && h.input->empty() &&
           pausing.worker_blocked && !pausing.drained(),
           "pause disables sharing and releases input immediately, waits for worker to finish before drained");

    // While pausing: cannot request, renew, inject, or start new generation.
    expect(h.adapter->request_frame() == FrameRequestResult::not_active, "no capture while pausing");
    expect(!h.adapter->renew(Grant{2, DualDeadline{9'000, h.clock->current.wall_ms + 9'000}}),
           "no renew while pausing");
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::move, 10, 10}, 1, 1}) ==
           InputResult::rejected_inactive, "no input while pausing");
    h.reset_owner(2, 1, DualDeadline{9'000, h.clock->current.wall_ms + 9'000});
    expect(h.start_default(2, 1) == StartResult::invalid_state,
           "cannot resume into gen 2 while gen 1 pause is not yet drained");

    // Finish worker -> settle transitions to AdapterState::paused.
    h.factory->latest()->finished = true;
    const auto paused = h.adapter->settle();
    expect(paused.drained() && h.adapter->state() == AdapterState::paused, "pause drains cleanly to paused state");

    // Reusing old generation 1 is rejected; starting strictly newer generation 2 succeeds.
    h.reset_owner(1, 1, DualDeadline{9'000, h.clock->current.wall_ms + 9'000});
    expect(h.start_default(1, 1) == StartResult::invalid_generation, "cannot reuse pre-pause generation");

    h.reset_owner(2, 1, DualDeadline{9'000, h.clock->current.wall_ms + 9'000});
    h.mark_painted(1, 1, 1); // stale gen 1 painted proof
    expect(h.start_default(2, 1) == StartResult::started, "resume succeeds on new generation 2");
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::move, 10, 10}, 2, 1}) ==
           InputResult::rejected_not_painted,
           "gen 1 PAINTED cannot unlock input after Pause/resume into gen 2");

    // Issue and verify PAINTED for gen 2 -> input works again.
    expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame in gen 2");
    h.factory->latest()->stage_pixels(solid_rgba(16, 12, 20, 30, 40));
    expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame in gen 2");
    h.mark_painted(2, 1, 1);
    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::move, 20, 20}, 2, 1}) ==
           InputResult::injected, "input works after gen 2 PAINTED");

    // Terminal stop prevents any subsequent start.
    h.finish_worker_on_pump = 1;
    h.pump_calls = 0;
    const auto stopped = h.adapter->stop();
    expect(stopped.drained() && h.adapter->state() == AdapterState::stopped, "terminal stop drains");
    h.reset_owner(3, 1, DualDeadline{20'000, h.clock->current.wall_ms + 20'000});
    expect(h.start_default(3, 1) == StartResult::invalid_state, "terminal stop cannot be restarted");
}

void test_missing_buffer_missing_frame_and_outstanding_buffer() {
    // Subcase A: Missing buffer (acquire_buffer returns std::nullopt).
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for missing buffer");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame 1");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'J', 1}, 1, 1}) ==
               InputResult::injected, "hold key 'J'");

        const std::uint32_t acquire_before_frame2 = h.sink->acquire_calls;
        const std::uint32_t commit_before_frame2 = h.sink->commit_calls;
        const std::uint32_t close_before_frame2 = h.sink->close_calls;
        expect(acquire_before_frame2 == 1u && commit_before_frame2 == 1u && close_before_frame2 == 1u &&
               h.sink->committed_meta.size() == 1u && h.sink->committed_meta.front().frame_id == 1ull &&
               h.adapter->last_issued_frame_id() == 1ull,
               "frame 1 issued, committed, and closed before missing buffer on frame 2");

        h.sink->fail_acquire = true;
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 0xFEu, 0xDCu, 0xBAu));
        expect(h.adapter->handle_capture() == CaptureHandleResult::missing_buffer,
               "null buffer acquisition returns missing_buffer");
        expect(!h.adapter->sharing_enabled() && h.input->empty() &&
               h.sink->acquire_calls == acquire_before_frame2 + 1u &&
               h.sink->commit_calls == commit_before_frame2 &&
               h.sink->close_calls == close_before_frame2 &&
               h.sink->committed_meta.size() == 1u &&
               h.adapter->last_issued_frame_id() == 1ull,
               "missing buffer halts sharing and releases held input immediately without additional commit or close");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.missing_buffer && settled.missing_frame &&
               settled.reason == StopReason::missing_buffer,
               "settlement reports missing_buffer and missing_frame");
    }

    // Subcase B: Undersized buffer from acquire_buffer is rejected, zeroized, and closed safely.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for undersized buffer");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.sink->override_acquire_size = 16; // far smaller than 16*12*4 = 768
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 5, 5, 5));
        expect(h.adapter->handle_capture() == CaptureHandleResult::missing_buffer,
               "undersized buffer rejected as missing_buffer");
        expect(h.sink->close_calls == 1 && h.sink->last_closed_buffer_was_zeroed && h.sink->commit_calls == 0,
               "undersized buffer zeroized and closed without commit");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.missing_buffer && settled.missing_frame,
               "undersized buffer recorded in settlement");
    }

    // Subcase C: Worker returns Result::pixels with wrong byte count -> missing_frame.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for corrupt worker payload");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels({1, 2, 3, 4}); // wrong size for 16x12
        expect(h.adapter->handle_capture() == CaptureHandleResult::missing_frame,
               "truncated pixel payload returns missing_frame");
        expect(h.sink->acquire_calls == 0 && !h.adapter->sharing_enabled(),
               "truncated payload acquires no buffer and halts sharing");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.missing_frame && !settled.missing_buffer &&
               settled.reason == StopReason::missing_frame,
               "truncated payload recorded as missing_frame");
    }

    // Subcase D: Retained buffer outstanding prevents drained until matching notify_buffer_released.
    {
        Harness h;
        h.sink->commit_mode = CommitResult::committed_retained;
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for retained buffer");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 7, 8, 9));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue retained frame");

        const auto stopped = h.adapter->stop();
        expect(stopped.worker_finished && stopped.worker_joined && stopped.release_settled() &&
               stopped.buffer_outstanding && stopped.outstanding_buffers == 1 && !stopped.drained(),
               "retained buffer prevents drained until released");

        expect(!h.adapter->notify_buffer_released(1, 999), "wrong frame_id does not clear retained buffer");
        expect(!h.adapter->notify_buffer_released(2, 1), "wrong generation does not clear retained buffer");
        expect(h.adapter->settlement().buffer_outstanding && !h.adapter->settlement().drained(),
               "buffer still outstanding after mismatched releases");

        expect(h.adapter->notify_buffer_released(1, 1), "matching release clears retained buffer");
        const auto final_settled = h.adapter->settle();
        expect(final_settled.drained() && !final_settled.buffer_outstanding && final_settled.outstanding_buffers == 0,
               "settlement drains once retained buffer is released");
    }

    // Subcase E: commit_frame failure wipes buffer before close; close_buffer failure leaves buffer outstanding.
    {
        Harness h;
        h.sink->commit_mode = CommitResult::failed;
        h.sink->close_succeeds = false;
        h.build();
        expect(h.start_default() == StartResult::started, "start for commit+close failure");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 0x55u, 0x66u, 0x77u));
        expect(h.adapter->handle_capture() == CaptureHandleResult::delivery_failed,
               "failed commit_frame returns delivery_failed");
        expect(h.sink->last_closed_buffer_was_zeroed, "failed commit zeroizes buffer before close_buffer");
        const auto settled = h.adapter->stop();
        expect(settled.missing_frame && settled.buffer_outstanding && settled.outstanding_buffers == 1 &&
               !settled.drained() && settled.reason == StopReason::frame_delivery_failed,
               "failed close_buffer keeps buffer_outstanding true and prevents drained");
    }

    // Subcase F: Worker failure while a frame is pending reports missing_frame and worker_end and releases held keys.
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for worker failure");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame 1");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'K', 1}, 1, 1}) ==
               InputResult::injected, "hold key 'K'");

        const std::uint32_t acquire_before_frame2 = h.sink->acquire_calls;
        const std::uint32_t commit_before_frame2 = h.sink->commit_calls;
        const std::uint32_t close_before_frame2 = h.sink->close_calls;
        expect(acquire_before_frame2 == 1u && commit_before_frame2 == 1u && close_before_frame2 == 1u &&
               h.sink->committed_meta.size() == 1u && h.sink->committed_meta.front().frame_id == 1ull &&
               h.adapter->last_issued_frame_id() == 1ull,
               "frame 1 issued, committed, and closed before worker failure on frame 2");

        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
        h.factory->latest()->fail_with(CaptureEnd::duplication_read);
        expect(h.adapter->handle_capture() == CaptureHandleResult::worker_failed,
               "duplication_read failure reported as worker_failed");
        expect(!h.adapter->sharing_enabled() && h.input->empty() &&
               h.sink->acquire_calls == acquire_before_frame2 &&
               h.sink->commit_calls == commit_before_frame2 &&
               h.sink->close_calls == close_before_frame2 &&
               h.adapter->last_issued_frame_id() == 1ull,
               "worker failure immediately disables sharing and releases held input without issuing frame 2");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.missing_frame &&
               settled.reason == StopReason::worker_failed &&
               settled.worker_end == CaptureEnd::duplication_read,
               "worker failure preserves worker_end and missing_frame in settlement");
    }
}

void test_post_desktop_hook_regressions_and_pinned_identity() {
    const auto setup_painted = [](Harness& h, bool finish_on_stop = true) {
        h.factory->finish_on_stop_default = finish_on_stop;
        h.build();
        expect(h.start_default() == StartResult::started, "setup start");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "setup request");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 10, 20, 30));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "setup issue");
        h.mark_painted(1, 1, 1);
    };

    const InputRequest key_a_down{Packet{PacketType::key, 'A', 1}, 1, 1};
    const InputRequest key_b_down{Packet{PacketType::key, 'B', 1}, 1, 1};

    // 1. inject_input: FakeDesktop.on_desktop_check at baseline+2 calls adapter.stop() and still returns true.
    {
        Harness h;
        setup_painted(h, true);
        expect(h.adapter->inject_input(key_a_down) == InputResult::injected, "hold key A before hook stop");
        const std::uint32_t dispatch_before = h.input->dispatch_calls;
        const std::uint32_t baseline = h.desktop->desktop_checks;
        h.desktop->on_desktop_check = [&] {
            if (h.desktop->desktop_checks == baseline + 2u) {
                (void)h.adapter->stop();
            }
        };
        expect(h.adapter->inject_input(key_b_down) == InputResult::rejected_inactive,
               "Stop at baseline+2 desktop hook blocks dispatch even when desktop_available returns true");
        expect(h.input->dispatch_calls == dispatch_before && h.input->empty() &&
               !h.adapter->sharing_enabled() && h.adapter->state() == AdapterState::stopped &&
               h.adapter->settlement().drained() && h.adapter->settlement().reason == StopReason::local_stop,
               "zero post-Stop key-down dispatched and Stop settlement preserved");
    }

    // 2. inject_input at LAST desktop hook (on_screen_check #2): Stop, expiry, visibility, consent, painted loss.
    {
        Harness h;
        setup_painted(h, true);
        expect(h.adapter->inject_input(key_a_down) == InputResult::injected, "hold key A");
        const std::uint32_t dispatch_before = h.input->dispatch_calls;
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 2u) {
                (void)h.adapter->stop();
            }
        };
        expect(h.adapter->inject_input(key_b_down) == InputResult::rejected_inactive,
               "Stop at last screen_unchanged hook blocks dispatch");
        expect(h.input->dispatch_calls == dispatch_before && h.input->empty() &&
               h.adapter->state() == AdapterState::stopped,
               "no dispatch after last-hook Stop");
    }
    {
        Harness h;
        setup_painted(h, true);
        expect(h.adapter->inject_input(key_a_down) == InputResult::injected, "hold key A before last-hook expiry");
        const std::uint32_t dispatch_before = h.input->dispatch_calls;
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 2u) {
                h.clock->advance(5'000); // beyond grant deadline on both clocks
            }
        };
        expect(h.adapter->inject_input(key_b_down) == InputResult::rejected_grant_expired,
               "expiry at last desktop hook blocks dispatch");
        expect(h.input->dispatch_calls == dispatch_before && !h.adapter->sharing_enabled() && h.input->empty() &&
               h.adapter->settlement().reason == StopReason::grant_expired,
               "last-hook expiry halts sharing and releases held input without dispatch");
    }
    {
        Harness h;
        setup_painted(h, true);
        expect(h.adapter->inject_input(key_a_down) == InputResult::injected, "hold key A before visibility loss");
        const std::uint32_t dispatch_before = h.input->dispatch_calls;
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 2u) {
                h.owner.stop_visible = false;
            }
        };
        expect(h.adapter->inject_input(key_b_down) == InputResult::rejected_stop_visibility,
               "visibility loss at last desktop hook blocks dispatch");
        expect(h.input->dispatch_calls == dispatch_before && !h.adapter->sharing_enabled() && h.input->empty() &&
               h.adapter->settlement().reason == StopReason::stop_not_visible,
               "last-hook visibility loss halts and releases without dispatch");
    }
    {
        Harness h;
        setup_painted(h, true);
        expect(h.adapter->inject_input(key_a_down) == InputResult::injected, "hold key A before consent loss");
        const std::uint32_t dispatch_before = h.input->dispatch_calls;
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 2u) {
                h.owner.consent_active = false;
            }
        };
        expect(h.adapter->inject_input(key_b_down) == InputResult::rejected_consent,
               "consent loss at last desktop hook blocks dispatch");
        expect(h.input->dispatch_calls == dispatch_before && !h.adapter->sharing_enabled() && h.input->empty() &&
               h.adapter->settlement().reason == StopReason::consent_lost,
               "last-hook consent loss halts and releases without dispatch");
    }
    {
        Harness h;
        setup_painted(h, true);
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 2u) {
                h.owner.painted.ack = FrameAck::released;
            }
        };
        expect(h.adapter->inject_input(key_b_down) == InputResult::rejected_not_painted,
               "painted loss at last desktop hook blocks dispatch");
        expect(h.input->dispatch_calls == 0 && h.adapter->sharing_enabled(),
               "last-hook painted loss blocks dispatch without killing active session");
        expect(h.adapter->stop().drained(), "painted-loss test drains");
    }
    // Pinned worker/generation change across pause + resume inside desktop hook.
    {
        Harness h;
        setup_painted(h, true);
        const std::uint32_t baseline = h.desktop->desktop_checks;
        bool swapped = false;
        h.desktop->on_desktop_check = [&] {
            if (!swapped && h.desktop->desktop_checks == baseline + 2u) {
                swapped = true;
                expect(h.adapter->pause().drained(), "nested pause drains");
                h.reset_owner(2, 1, DualDeadline{9'000, h.clock->current.wall_ms + 8'000});
                expect(h.start_default(2, 1) == StartResult::started, "nested gen 2 start succeeds");
            }
        };
        expect(h.adapter->inject_input(key_b_down) == InputResult::rejected_inactive,
               "gen 1 inject_input rejects after hook replaces worker/generation");
        expect(h.input->dispatch_calls == 0 && h.adapter->sharing_enabled() && h.adapter->generation() == 2,
               "gen 2 remains intact and zero gen 1 input dispatched");
        expect(h.adapter->stop().drained(), "gen 2 drains cleanly");
    }

    // 3. request_frame at last desktop hook (on_screen_check): Stop (reaps worker), expiry, consent, visibility.
    {
        Harness h;
        h.factory->finish_on_stop_default = true;
        h.build();
        expect(h.start_default() == StartResult::started, "start for request_frame hook Stop");
        const auto worker = h.factory->latest();
        h.desktop->on_screen_check = [&] { (void)h.adapter->stop(); };
        expect(h.adapter->request_frame() == FrameRequestResult::not_active,
               "Stop at last desktop hook in request_frame fails closed without dereferencing reaped worker");
        expect(worker->request_count == 0 && worker->joined_cleanly && !h.adapter->frame_pending() &&
               h.adapter->state() == AdapterState::stopped,
               "no worker request issued after Stop");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for request_frame hook expiry");
        h.desktop->on_screen_check = [&] { h.clock->advance(5'000); };
        const auto req = h.adapter->request_frame();
        expect(req == FrameRequestResult::denied_worker || req == FrameRequestResult::denied_grant_expired,
               "expiry at last desktop hook in request_frame fails closed");
        expect(h.factory->latest()->request_count == 0 && !h.adapter->sharing_enabled() &&
               h.adapter->settlement().reason == StopReason::grant_expired,
               "last-hook expiry halts without requesting frame");
        expect(h.adapter->stop().drained(), "request_frame expiry drains");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for request_frame hook consent/visibility");
        h.desktop->on_screen_check = [&] { h.owner.consent_active = false; };
        expect(h.adapter->request_frame() == FrameRequestResult::denied_consent &&
               h.factory->latest()->request_count == 0 && !h.adapter->sharing_enabled(),
               "consent loss at last desktop hook in request_frame halts without work");
        expect(h.adapter->stop().drained(), "request_frame consent drains");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for request_frame hook visibility");
        h.desktop->on_screen_check = [&] { h.owner.stop_visible = false; };
        expect(h.adapter->request_frame() == FrameRequestResult::denied_stop_visibility &&
               h.factory->latest()->request_count == 0 && !h.adapter->sharing_enabled(),
               "visibility loss at last desktop hook in request_frame halts without work");
        expect(h.adapter->stop().drained(), "request_frame visibility drains");
    }

    // 4. handle_capture at last desktop hook right before commit: Stop, expiry, visibility, consent.
    {
        Harness h;
        h.factory->finish_on_stop_default = true;
        h.build();
        expect(h.start_default() == StartResult::started, "start for handle_capture pre-commit hook Stop");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 0xAAu, 0xBBu, 0xCCu));
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 3u) {
                (void)h.adapter->stop();
            }
        };
        expect(h.adapter->handle_capture() == CaptureHandleResult::ignored_inactive,
               "Stop at Checkpoint 3 last desktop hook aborts before commit");
        expect(h.sink->commit_calls == 0 && h.sink->close_calls == 1 && h.sink->last_closed_buffer_was_zeroed &&
               !h.adapter->sharing_enabled(),
               "no commit after Stop and buffer zeroized before close");
        expect(h.adapter->settle().drained(), "handle_capture hook Stop settles");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for handle_capture pre-commit hook expiry");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 3u) {
                h.clock->advance(5'000);
            }
        };
        const auto res = h.adapter->handle_capture();
        expect(res == CaptureHandleResult::worker_failed || res == CaptureHandleResult::rejected_grant_expired,
               "expiry at Checkpoint 3 last desktop hook rejects before commit");
        expect(h.sink->commit_calls == 0 && h.sink->close_calls == 1 && h.sink->last_closed_buffer_was_zeroed &&
               !h.adapter->sharing_enabled() && h.adapter->settlement().reason == StopReason::grant_expired,
               "pre-commit expiry wipes buffer and halts");
        expect(h.adapter->stop().drained(), "handle_capture hook expiry drains");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for handle_capture pre-commit hook visibility");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        const std::uint32_t screen_base = h.desktop->screen_checks;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 3u) {
                h.owner.stop_visible = false;
            }
        };
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_stop_visibility &&
               h.sink->commit_calls == 0 && h.sink->last_closed_buffer_was_zeroed && !h.adapter->sharing_enabled(),
               "visibility loss at Checkpoint 3 wipes buffer and blocks commit");
        expect(h.adapter->stop().drained(), "handle_capture visibility drains");
    }

    // 5. renew at last desktop hook (on_screen_check): Stop (reaps worker), expiry, consent, visibility.
    {
        Harness h;
        h.factory->finish_on_stop_default = true;
        h.build();
        expect(h.start_default() == StartResult::started, "start for renew hook Stop");
        const auto worker = h.factory->latest();
        const DualDeadline grant2{9'000, h.clock->current.wall_ms + 8'000};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2;
        h.desktop->on_screen_check = [&] { (void)h.adapter->stop(); };
        expect(!h.adapter->renew(Grant{2, grant2}), "Stop at last desktop hook in renew fails closed");
        expect(worker->renew_count == 0 && worker->joined_cleanly && h.adapter->grant_sequence() == 1 &&
               h.adapter->state() == AdapterState::stopped && h.adapter->settlement().reason == StopReason::local_stop,
               "renew does not dereference reaped worker or reverse Stop");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for renew hook expiry");
        const DualDeadline grant2{9'000, h.clock->current.wall_ms + 8'000};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2;
        h.desktop->on_screen_check = [&] { h.clock->advance(5'000); };
        expect(!h.adapter->renew(Grant{2, grant2}), "expiry at last desktop hook in renew fails closed");
        expect(h.factory->latest()->renew_count == 0 && h.adapter->grant_sequence() == 1 &&
               !h.adapter->sharing_enabled() && h.adapter->settlement().reason == StopReason::grant_expired,
               "last-hook expiry during renew halts without extending worker");
        expect(h.adapter->stop().drained(), "renew expiry drains");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for renew hook consent loss");
        const DualDeadline grant2{9'000, h.clock->current.wall_ms + 8'000};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2;
        h.desktop->on_screen_check = [&] { h.owner.consent_active = false; };
        expect(!h.adapter->renew(Grant{2, grant2}) && h.factory->latest()->renew_count == 0 &&
               !h.adapter->sharing_enabled() && h.adapter->settlement().reason == StopReason::consent_lost,
               "consent loss at last desktop hook in renew halts without renewing worker");
        expect(h.adapter->stop().drained(), "renew consent drains");
    }
    {
        Harness h;
        h.build();
        expect(h.start_default() == StartResult::started, "start for renew hook visibility loss");
        const DualDeadline grant2{9'000, h.clock->current.wall_ms + 8'000};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2;
        h.desktop->on_screen_check = [&] { h.owner.stop_visible = false; };
        expect(!h.adapter->renew(Grant{2, grant2}) && h.factory->latest()->renew_count == 0 &&
               !h.adapter->sharing_enabled() && h.adapter->settlement().reason == StopReason::stop_not_visible,
               "visibility loss at last desktop hook in renew halts without renewing worker");
        expect(h.adapter->stop().drained(), "renew visibility drains");
    }

    // 6. start at last desktop hook (on_screen_check) AND inside capture_factory->create:
    //    Stop never reversed, new worker aborted/reaped or abandoned nonblockingly on changed state.
    {
        Harness h;
        h.build();
        h.desktop->on_screen_check = [&] { (void)h.adapter->stop(); };
        expect(h.start_default() == StartResult::invalid_state,
               "Stop at last desktop hook in start blocks activation");
        expect(h.factory->created.empty() && !h.adapter->sharing_enabled() &&
               h.adapter->state() == AdapterState::stopped &&
               h.adapter->settlement().reason == StopReason::local_stop,
               "no worker created and no stale Stop reversal");
    }
    {
        Harness h;
        h.build();
        h.desktop->on_screen_check = [&] { h.clock->advance(5'000); };
        expect(h.start_default() == StartResult::invalid_grant && h.factory->created.empty() &&
               !h.adapter->sharing_enabled() && h.adapter->state() == AdapterState::idle,
               "expiry at last desktop hook in start creates no worker");
    }
    {
        Harness h;
        h.build();
        h.desktop->on_screen_check = [&] { h.owner.stop_visible = false; };
        expect(h.start_default() == StartResult::denied_stop_visibility && h.factory->created.empty() &&
               !h.adapter->sharing_enabled(),
               "visibility loss at last desktop hook in start creates no worker");
    }
    {
        Harness h;
        h.build();
        h.desktop->on_screen_check = [&] { h.owner.consent_active = false; };
        expect(h.start_default() == StartResult::denied_consent && h.factory->created.empty() &&
               !h.adapter->sharing_enabled(),
               "consent loss at last desktop hook in start creates no worker");
    }
    {
        Harness h;
        h.finish_worker_on_pump = 0; // control actual finish explicitly
        h.factory->finish_on_stop_default = false; // newly created worker is unfinished when aborted
        h.build(3, 500);
        std::optional<Settlement> nested_stop;
        AdapterState state_in_create = AdapterState::idle;
        std::uint32_t com_in_create = 99;
        std::uint32_t pumps_in_create = 99;
        h.factory->on_create = [&] {
            nested_stop = h.adapter->stop();
            state_in_create = h.adapter->state();
            com_in_create = h.disable_com_calls;
            pumps_in_create = h.pump_calls;
        };
        expect(h.start_default() == StartResult::invalid_state,
               "Stop during worker creation aborts start without reversing Stop");
        expect(nested_stop.has_value() && nested_stop->sharing_disabled &&
               !nested_stop->worker_stopped && !nested_stop->worker_finished &&
               !nested_stop->worker_joined && !nested_stop->drained() &&
               nested_stop->reason == StopReason::local_stop &&
               state_in_create == AdapterState::stopping && com_in_create == 0u && pumps_in_create == 0u,
               "nested Stop inside create does not falsely report finished, joined, or drained");
        expect(h.factory->created.size() == 1u, "new worker was created before abort");
        const auto aborted = h.factory->latest();
        const auto before_finish = h.adapter->settlement();
        expect(aborted->stopped && !aborted->joined_cleanly && !aborted->joined_while_uncompleted &&
               !aborted->abandoned_without_join && !h.adapter->sharing_enabled() &&
               h.adapter->state() == AdapterState::stopping &&
               before_finish.sharing_disabled && before_finish.worker_stopped &&
               !before_finish.worker_finished && !before_finish.worker_joined &&
               before_finish.worker_blocked && !before_finish.drained() &&
               before_finish.reason == StopReason::local_stop && h.disable_com_calls == 1u,
               "aborted unfinished worker stays in tracked stopped ownership before actual finish");

        const auto still_pending = h.adapter->settle();
        expect(still_pending.worker_stopped && !still_pending.worker_finished &&
               !still_pending.worker_joined && still_pending.worker_blocked && !still_pending.drained() &&
               !aborted->joined_cleanly && !aborted->joined_while_uncompleted &&
               h.adapter->state() == AdapterState::stopping,
               "settle before actual finish keeps rejected worker blocked and unjoined");

        h.reset_owner(2, 1, DualDeadline{9'000, h.clock->current.wall_ms + 8'000});
        expect(h.start_default(2, 1) == StartResult::invalid_state,
               "cannot start new generation while aborted worker is outstanding");

        aborted->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        aborted->finished = true;
        const auto after_finish = h.adapter->settle();
        expect(after_finish.sharing_disabled && after_finish.worker_stopped &&
               after_finish.worker_finished && after_finish.worker_joined &&
               !after_finish.worker_blocked && after_finish.drained() &&
               after_finish.reason == StopReason::local_stop &&
               aborted->joined_cleanly && !aborted->joined_while_uncompleted &&
               aborted->next_pixels.empty() && h.adapter->state() == AdapterState::stopped,
               "settlement drains and joins tracked aborted worker after actual finish");
    }
    {
        Harness h;
        h.factory->finish_on_stop_default = true;
        h.build();
        h.factory->on_create = [&] { h.owner.consent_active = false; };
        expect(h.start_default() == StartResult::denied_consent,
               "consent loss during worker creation aborts and reaps new worker");
        const auto aborted = h.factory->latest();
        expect(aborted->stopped && aborted->joined_cleanly && !aborted->joined_while_uncompleted &&
               !h.adapter->sharing_enabled() && h.adapter->state() == AdapterState::idle,
               "aborted finished worker reaped cleanly without publishing generation");
    }
}

void test_dual_clock_projection_utc_regression_and_renewal_rules() {
    // 1. Regressed raw UTC while monotonic tick is still valid fails closed as clock_invalid.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 9'000});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for UTC regression test");
        h.clock->current.monotonic_ms = 1'500; // tick still well before cutoff 10'000
        h.clock->current.wall_ms -= 1;         // raw UTC regressed
        expect(h.adapter->request_frame() == FrameRequestResult::denied_clock,
               "raw UTC regression while tick valid rejected with denied_clock");
        expect(!h.adapter->sharing_enabled(), "UTC regression halts sharing");
        const auto settled = h.adapter->stop();
        expect(settled.drained() && settled.reason == StopReason::clock_invalid,
               "UTC regression records clock_invalid");
    }
    {
        // Also check UTC regression in handle_capture and inject_input while tick is valid.
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 9'000});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for capture UTC regression");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        h.clock->current.monotonic_ms = 1'200;
        h.clock->current.wall_ms -= 500;
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_clock &&
               !h.adapter->sharing_enabled() && h.adapter->stop().reason == StopReason::clock_invalid,
               "raw UTC regression during handle_capture while tick valid fails closed");
    }

    // 2. Checked effective wall floor from monotonic elapsed time catches frozen/lagging UTC.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 5'000});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for effective wall floor");
        // Shorten owner consent wall deadline to +500ms while mono consent remains +60s.
        h.owner.consent_deadline = DualDeadline{60'000, h.clock->current.wall_ms + 500};
        // Advance monotonic by +500ms while raw UTC wall clock stays frozen (no raw regression).
        h.clock->current.monotonic_ms += 500;
        expect(h.adapter->request_frame() == FrameRequestResult::denied_consent,
               "checked effective wall floor derived from monotonic trips wall consent cutoff");
        expect(!h.adapter->sharing_enabled() && h.adapter->stop().reason == StopReason::consent_lost,
               "frozen UTC wall clock cannot extend wall deadline");
    }

    // 3. Wall +500 vs tick +9000 clips CaptureWorker monotonic deadline on both start and renew.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 500});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start wall +500 vs tick +9000");
        expect(h.factory->latest()->deadline == 1'500,
               "worker deadline clipped from mono 10'000 to 1'000 + 500 = 1'500");

        h.clock->advance(200); // mono=1200, wall=+200
        const DualDeadline grant2{20'000, h.clock->current.wall_ms + 700};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2;
        expect(h.adapter->renew(Grant{2, grant2}), "renew with wall +700 vs tick +18800");
        expect(h.factory->latest()->deadline == 1'900,
               "renew clips worker deadline to 1'200 + 700 = 1'900");
        expect(h.adapter->stop().drained(), "wall vs tick projection drains");
    }

    // 4. Earlier consent (wall or monotonic) and earlier session cutoff clip CaptureWorker deadline.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 9'000});
        h.owner.consent_deadline = DualDeadline{10'000, h.clock->current.wall_ms + 600};
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start with earlier wall consent");
        expect(h.factory->latest()->deadline == 1'600,
               "worker deadline clipped to earlier wall consent (1'000 + 600)");

        // Renew to grant 2 with long deadline while consent expires earlier on monotonic.
        h.clock->advance(200); // mono=1200
        const DualDeadline grant2{20'000, h.clock->current.wall_ms + 19'000};
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = grant2;
        h.owner.consent_deadline = DualDeadline{2'400, h.clock->current.wall_ms + 19'000};
        expect(h.adapter->renew(Grant{2, grant2}), "renew with earlier mono consent");
        expect(h.factory->latest()->deadline == 2'400,
               "renew clips worker deadline to earlier consent 2'400");
        expect(h.adapter->stop().drained(), "earlier consent drains");
    }
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 9'000});
        h.owner.session_cutoff = DualDeadline{10'000, h.clock->current.wall_ms + 800};
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start with earlier session cutoff");
        expect(h.factory->latest()->deadline == 1'800,
               "worker deadline clipped to earlier session cutoff");
        expect(h.adapter->stop().drained(), "earlier session cutoff drains");
    }

    // 5. Prior-owner and sequence jump rejected by renew without mutating worker/grant.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{5'000, h.clock->current.wall_ms + 4'000});
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for renewal sequence rules");
        const auto worker = h.factory->latest();
        const DualDeadline future{15'000, h.clock->current.wall_ms + 14'000};

        // Prior-owner: owner is still at grant 1 while caller tries to renew to grant 2.
        expect(!h.adapter->renew(Grant{2, future}), "renew rejected while owner still at old grant 1");
        expect(h.adapter->grant_sequence() == 1 && worker->renew_count == 0 && worker->deadline == 5'000,
               "prior-owner rejection does not extend worker or mutate grant");

        // Sequence jump: owner and caller both jump from 1 to 3.
        h.owner.grant_sequence = 3;
        h.owner.grant_deadline = future;
        expect(!h.adapter->renew(Grant{3, future}), "sequence jump 1 -> 3 rejected");
        expect(!h.adapter->renew(Grant{2, future}), "owner mismatch (owner=3, req=2) rejected");
        expect(h.adapter->grant_sequence() == 1 && worker->renew_count == 0 && worker->deadline == 5'000,
               "sequence jump does not mutate worker or grant");

        // Exact next sequence with owner approval succeeds.
        h.owner.grant_sequence = 2;
        h.owner.grant_deadline = future;
        expect(h.adapter->renew(Grant{2, future}), "owner-approved exact next grant 2 succeeds");
        expect(h.adapter->grant_sequence() == 2 && worker->renew_count == 1 && worker->deadline == 15'000,
               "approved exact next grant advances grant and worker");
        expect(h.adapter->stop().drained(), "renewal sequence test drains");
    }

    // 6. Verified same-grant visibility refresh: clipped to immutable transport, does not lengthen pending frame.
    {
        Harness h;
        h.reset_owner(1, 1, DualDeadline{10'000, h.clock->current.wall_ms + 9'000});
        h.owner.visibility_deadline = DualDeadline{3'000, h.clock->current.wall_ms + 2'000};
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start with initial visibility window");
        const auto worker = h.factory->latest();
        expect(worker->deadline == 3'000, "worker starts clipped to initial visibility window 3'000");

        // Pending frame requested under initial visibility cutoff 3'000.
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame under visibility 3'000");

        h.clock->advance(1'000); // mono=2'000, wall=+1'000
        const DualDeadline next_vis{4'500, h.clock->current.wall_ms + 2'500};
        h.owner.visibility_deadline = next_vis;

        // Same-grant renew() stays rejected; distinct refresh_visibility() refreshes within immutable grant.
        expect(!h.adapter->renew(Grant{1, next_vis}), "same-grant renew rejected");
        expect(!h.adapter->refresh_visibility(2, next_vis), "wrong-grant visibility refresh rejected");
        expect(h.adapter->refresh_visibility(1, next_vis), "verified same-grant visibility refresh succeeds");
        expect(h.adapter->grant_sequence() == 1 && worker->deadline == 4'500,
               "visibility refresh advances worker without changing grant sequence");

        // Advance to mono=3'000 (past pending frame's original cutoff 3'000, before refreshed visibility 4'500).
        h.clock->advance(1'000); // mono=3'000
        worker->stage_pixels(solid_rgba(16, 12, 33, 44, 55));
        expect(h.adapter->handle_capture() == CaptureHandleResult::rejected_cutoff_expired,
               "visibility refresh did not lengthen pending frame past its original cutoff");
        expect(h.adapter->sharing_enabled() && !h.adapter->frame_pending(),
               "healthy session stays live after pending cutoff expiry");

        // Attempt visibility refresh past immutable transport grant 10'000 -> clipped strictly to 10'000!
        const DualDeadline oversized_vis{25'000, h.clock->current.wall_ms + 24'000};
        h.owner.visibility_deadline = oversized_vis;
        expect(h.adapter->refresh_visibility(1, oversized_vis), "oversized visibility refresh clipped");
        expect(worker->deadline == 10'000 && h.adapter->grant_sequence() == 1,
               "visibility refresh strictly clipped to immutable transport grant 10'000");

        // Last-check expiry during visibility refresh fails closed.
        h.desktop->on_screen_check = [&] { h.clock->advance(8'000); };
        expect(!h.adapter->refresh_visibility(1, oversized_vis) && !h.adapter->sharing_enabled() &&
               h.adapter->settlement().reason == StopReason::grant_expired,
               "last-check expiry during visibility refresh halts sharing");
        expect(h.adapter->stop().drained(), "visibility refresh test drains");
    }
}

void test_single_retained_slot_and_close_buffer_failure() {
    // 1. committed_retained occupies single slot; second request blocked; wrong release does not clear; no new work.
    {
        Harness h;
        h.sink->commit_mode = CommitResult::committed_retained;
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for single retained slot");
        const auto worker = h.factory->latest();

        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
        expect(worker->request_count == 1u, "worker received frame 1 request");
        worker->stage_pixels(solid_rgba(16, 12, 11, 22, 33));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue retained frame 1");
        expect(h.adapter->buffer_retained() && h.adapter->settlement().buffer_outstanding &&
               h.adapter->settlement().outstanding_buffers == 1u,
               "single retained slot occupied");

        // Second request blocked without issuing work to the worker.
        expect(h.adapter->request_frame() == FrameRequestResult::already_pending,
               "second capture request blocked while retained buffer awaits release");
        expect(worker->request_count == 1u && h.sink->acquire_calls == 1u, "no new capture work started");

        // Wrong generation / wrong frame_id release fails and keeps capture blocked.
        expect(!h.adapter->notify_buffer_released(1, 2), "wrong frame_id rejected");
        expect(!h.adapter->notify_buffer_released(2, 1), "wrong generation rejected");
        expect(h.adapter->request_frame() == FrameRequestResult::already_pending && worker->request_count == 1u,
               "wrong release leaves single retained slot blocked with no new work");

        // Exact release frees slot and allows next capture.
        expect(h.adapter->notify_buffer_released(1, 1), "exact release accepted");
        expect(!h.adapter->notify_buffer_released(1, 1), "duplicate release rejected");
        expect(!h.adapter->buffer_retained() && !h.adapter->settlement().buffer_outstanding,
               "slot cleared after exact release");

        expect(h.adapter->request_frame() == FrameRequestResult::requested && worker->request_count == 2u,
               "subsequent request accepted only after exact release");
        worker->stage_pixels(solid_rgba(16, 12, 44, 55, 66));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue retained frame 2");
        expect(h.adapter->notify_buffer_released(1, 2), "release frame 2");
        expect(h.adapter->stop().drained(), "single retained slot test drains");
    }

    // 2. committed_released + close_buffer failure halts sharing, blocks new work, stays outstanding until closed.
    {
        Harness h;
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for committed_released close failure");
        const auto worker = h.factory->latest();

        // First frame succeeds so we can hold a key and confirm immediate release on close failure.
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
        worker->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame 1");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'M', 1}, 1, 1}) ==
               InputResult::injected, "hold key M");

        h.sink->commit_mode = CommitResult::committed_released;
        h.sink->close_succeeds = false;
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
        worker->stage_pixels(solid_rgba(16, 12, 7, 8, 9));
        expect(h.adapter->handle_capture() == CaptureHandleResult::delivery_failed,
               "committed_released with close_buffer=false returns delivery_failed instead of issued_pixels");
        expect(!h.adapter->sharing_enabled() && h.input->empty(),
               "close_buffer failure immediately halts sharing and releases held input");
        expect(h.adapter->request_frame() == FrameRequestResult::not_active && worker->request_count == 2u,
               "no new capture work allowed after close_buffer failure");
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::move, 10, 10}, 1, 1}) ==
               InputResult::rejected_inactive,
               "no input allowed after close_buffer failure");
        expect(!h.adapter->notify_buffer_released(1, 2),
               "notify_buffer_released cannot clear an unclosed buffer");

        const auto stopped = h.adapter->stop();
        expect(stopped.sharing_disabled && stopped.worker_finished && stopped.worker_joined &&
               stopped.release_settled() && stopped.buffer_outstanding && stopped.outstanding_buffers == 1u &&
               !stopped.drained() && stopped.reason == StopReason::frame_delivery_failed,
               "unclosed buffer remains outstanding and prevents drained while close_buffer fails");

        // Once close_buffer genuinely succeeds, settle drains cleanly.
        h.sink->close_succeeds = true;
        const auto settled = h.adapter->settle();
        expect(settled.drained() && !settled.buffer_outstanding && settled.outstanding_buffers == 0u &&
               h.adapter->state() == AdapterState::stopped,
               "settlement drains once unclosed buffer is genuinely closed");
    }

    // 3. committed_retained + close_buffer failure requires BOTH exact release AND genuine close_buffer success.
    {
        Harness h;
        h.sink->commit_mode = CommitResult::committed_retained;
        h.sink->close_succeeds = false;
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for committed_retained close failure");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 9, 8, 7));
        expect(h.adapter->handle_capture() == CaptureHandleResult::delivery_failed && !h.adapter->sharing_enabled(),
               "committed_retained with close failure halts sharing and returns delivery_failed");
        expect(h.adapter->request_frame() == FrameRequestResult::not_active && h.factory->latest()->request_count == 1u,
               "no new work after retained+close failure");

        expect(!h.adapter->notify_buffer_released(1, 99), "wrong release rejected");
        expect(h.adapter->notify_buffer_released(1, 1), "exact retained release accepted");
        const auto still_open = h.adapter->stop();
        expect(still_open.buffer_outstanding && still_open.outstanding_buffers == 1u && !still_open.drained(),
               "buffer stays outstanding after retained release until close_buffer genuinely succeeds");

        h.sink->close_succeeds = true;
        const auto drained = h.adapter->settle();
        expect(drained.drained() && !drained.buffer_outstanding && drained.outstanding_buffers == 0u,
               "drains after both retained release and genuine close_buffer success");
    }

    // 4. Non-fatal crossed-grant abort followed by close_buffer=false still halts sharing and stays outstanding.
    {
        Harness h;
        h.build();
        expect(h.start_default(1, 1) == StartResult::started, "start for abort close failure");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 5, 6, 7));

        h.sink->close_succeeds = false;
        h.sink->on_acquire = [&] {
            // Move owner ahead to grant 2 so pre-copy hits non-fatal crossed_grant before close_buffer fails.
            h.owner.grant_sequence = 2;
        };
        expect(h.adapter->handle_capture() == CaptureHandleResult::delivery_failed && !h.adapter->sharing_enabled(),
               "close_buffer failure on non-fatal aborted frame halts sharing");
        const auto stopped = h.adapter->stop();
        expect(stopped.buffer_outstanding && stopped.outstanding_buffers == 1u && !stopped.drained() &&
               stopped.reason == StopReason::frame_delivery_failed,
               "aborted unclosed buffer stays outstanding with frame_delivery_failed");
        h.sink->close_succeeds = true;
        expect(h.adapter->settle().drained(), "aborted unclosed buffer drains once closed");
    }
}

void test_nonblocking_reaper_and_preallocated_backend_failures() {
    struct FakeLiveWorkerState {
        bool finished = false;
        bool stopped = false;
        bool destroyed = false;
        bool destroyed_on_sta_while_unfinished = false;
        bool destroyed_off_sta = false;
        bool* in_background_reaper = nullptr;
    };

    class FakeLiveWorker {
    public:
        explicit FakeLiveWorker(std::shared_ptr<FakeLiveWorkerState> state) : state_(std::move(state)) {}

        ~FakeLiveWorker() {
            state_->destroyed = true;
            const bool off_sta = state_->in_background_reaper && *state_->in_background_reaper;
            if (off_sta) {
                state_->destroyed_off_sta = true;
            } else if (!state_->finished) {
                state_->destroyed_on_sta_while_unfinished = true;
            }
        }

        void request_frame() {}
        bool renew(std::uint64_t, std::uint64_t) { return !state_->stopped && !state_->finished; }
        bool permitted(std::uint64_t) const { return !state_->stopped && !state_->finished; }
        CaptureEnd terminal_reason() const { return state_->stopped ? CaptureEnd::stopped : CaptureEnd::none; }
        void stop() { state_->stopped = true; }
        bool finished() const { return state_->finished; }
        CaptureWorker::Result take_result(std::vector<std::uint8_t>&) { return CaptureWorker::Result::none; }

    private:
        std::shared_ptr<FakeLiveWorkerState> state_;
    };

    // 1. Wrapper allocation failure occurs BEFORE worker creation, so no worker is constructed or joined.
    {
        std::uint32_t worker_creates = 0;
        auto backend = create_reapable_capture_backend<FakeLiveWorker>(
            []() -> std::unique_ptr<ReapableCaptureBackend<FakeLiveWorker>> {
                throw std::bad_alloc();
            },
            [&]() -> std::unique_ptr<FakeLiveWorker> {
                ++worker_creates;
                return std::make_unique<FakeLiveWorker>(std::make_shared<FakeLiveWorkerState>());
            });
        expect(backend == nullptr && worker_creates == 0u,
               "wrapper allocation failure happens before worker construction and never joins on STA");
    }

    // 2. Reaper prerequisite failure occurs BEFORE worker creation, so no worker is constructed or joined.
    {
        std::uint32_t worker_creates = 0;
        auto backend = create_reapable_capture_backend<FakeLiveWorker>(
            []() -> std::unique_ptr<ReapableCaptureBackend<FakeLiveWorker>> {
                return std::make_unique<ReapableCaptureBackend<FakeLiveWorker>>(nullptr);
            },
            [&]() -> std::unique_ptr<FakeLiveWorker> {
                ++worker_creates;
                return std::make_unique<FakeLiveWorker>(std::make_shared<FakeLiveWorkerState>());
            });
        expect(backend == nullptr && worker_creates == 0u,
               "reaper setup failure happens before worker construction and never joins on STA");
    }

    // 3. Failed thread scheduling on abandon_uncompleted neither destroys unfinished worker on STA nor loses it;
    //    retrying once scheduler recovers reaps it cleanly off-STA.
    {
        bool fail_schedule = true;
        bool in_background = false;
        std::vector<std::pair<NonblockingWorkerReaper::EntryFn, void*>> queued_tasks;
        auto reaper = std::make_shared<NonblockingWorkerReaper>(
            [&](NonblockingWorkerReaper::EntryFn entry, void* arg) {
                if (fail_schedule) {
                    throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
                }
                queued_tasks.emplace_back(entry, arg);
            });

        auto worker_state = std::make_shared<FakeLiveWorkerState>();
        worker_state->in_background_reaper = &in_background;
        auto backend = create_reapable_capture_backend<FakeLiveWorker>(
            [&] { return std::make_unique<ReapableCaptureBackend<FakeLiveWorker>>(reaper); },
            [&] { return std::make_unique<FakeLiveWorker>(worker_state); });
        expect(backend != nullptr, "reapable backend created");

        backend->abandon_uncompleted();
        backend.reset();
        expect(worker_state->stopped && !worker_state->destroyed &&
               !worker_state->destroyed_on_sta_while_unfinished &&
               reaper->pending_count() == 1u && queued_tasks.empty(),
               "failed scheduler neither synchronously destroys unfinished worker on STA nor loses ownership");

        // Recovery via retry_pending once scheduling succeeds.
        fail_schedule = false;
        expect(reaper->retry_pending() == 1u && reaper->pending_count() == 0u && queued_tasks.size() == 1u,
               "retry_pending schedules retained unfinished worker");
        expect(!worker_state->destroyed, "worker awaits background reaper execution");

        in_background = true;
        queued_tasks.front().first(queued_tasks.front().second);
        in_background = false;
        expect(worker_state->destroyed && worker_state->destroyed_off_sta &&
               !worker_state->destroyed_on_sta_while_unfinished,
               "background reaper cleanly destroys previously unscheduled worker off STA");
    }

    // 4. Permanently failing scheduler: unfinished worker stays owned on destructor abandon,
    //    and reap_finished reclaims it once finished() becomes true.
    {
        auto reaper = std::make_shared<NonblockingWorkerReaper>(
            [](NonblockingWorkerReaper::EntryFn, void*) {
                throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
            });

        auto worker_state = std::make_shared<FakeLiveWorkerState>();
        {
            auto backend = create_reapable_capture_backend<FakeLiveWorker>(
                [&] { return std::make_unique<ReapableCaptureBackend<FakeLiveWorker>>(reaper); },
                [&] { return std::make_unique<FakeLiveWorker>(worker_state); });
            expect(backend != nullptr, "backend created for destructor abandon");
        } // destructor invokes abandon_uncompleted() while scheduler throws!
        expect(worker_state->stopped && !worker_state->destroyed &&
               !worker_state->destroyed_on_sta_while_unfinished && reaper->pending_count() == 1u,
               "destructor never synchronously destroys unfinished worker on STA when launch fails");

        expect(reaper->reap_finished() == 0u && !worker_state->destroyed && reaper->pending_count() == 1u,
               "reap_finished does not touch still-unfinished worker");

        worker_state->finished = true;
        expect(reaper->reap_finished() == 1u && worker_state->destroyed &&
               !worker_state->destroyed_on_sta_while_unfinished && reaper->pending_count() == 0u,
               "reap_finished reclaims worker safely once finished");
    }

    // 5. Subsequent background reaper thread drains earlier unscheduled pending workers too.
    {
        std::uint32_t allow_launches = 0;
        bool in_background = false;
        std::vector<std::pair<NonblockingWorkerReaper::EntryFn, void*>> queued_tasks;
        auto reaper = std::make_shared<NonblockingWorkerReaper>(
            [&](NonblockingWorkerReaper::EntryFn entry, void* arg) {
                if (allow_launches == 0u) {
                    throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
                }
                --allow_launches;
                queued_tasks.emplace_back(entry, arg);
            });

        auto w1 = std::make_shared<FakeLiveWorkerState>();
        auto w2 = std::make_shared<FakeLiveWorkerState>();
        w1->in_background_reaper = &in_background;
        w2->in_background_reaper = &in_background;

        auto b1 = create_reapable_capture_backend<FakeLiveWorker>(
            [&] { return std::make_unique<ReapableCaptureBackend<FakeLiveWorker>>(reaper); },
            [&] { return std::make_unique<FakeLiveWorker>(w1); });
        auto b2 = create_reapable_capture_backend<FakeLiveWorker>(
            [&] { return std::make_unique<ReapableCaptureBackend<FakeLiveWorker>>(reaper); },
            [&] { return std::make_unique<FakeLiveWorker>(w2); });
        expect(b1 != nullptr && b2 != nullptr, "both backends created");

        b1.reset();
        expect(reaper->pending_count() == 1u && !w1->destroyed, "w1 retained pending after failed launch");

        allow_launches = 1u; // allow exactly one reaper task launch for b2; w1 stays queued for background drain
        b2.reset();
        expect(queued_tasks.size() == 1u && reaper->pending_count() == 1u &&
               !w1->destroyed && !w2->destroyed,
               "one background reaper task scheduled while w1 remains owned pending");

        in_background = true;
        queued_tasks.front().first(queued_tasks.front().second);
        in_background = false;
        expect(w1->destroyed && w1->destroyed_off_sta && !w1->destroyed_on_sta_while_unfinished &&
               w2->destroyed && w2->destroyed_off_sta && !w2->destroyed_on_sta_while_unfinished &&
               reaper->pending_count() == 0u,
               "background reaper task drains both w2 and previously unscheduled w1 off STA");
    }
}

void test_rejected_and_reentrant_up_release_failures() {
    const auto setup_painted = [](Harness& h, std::uint64_t gen = 1, std::uint64_t grant_seq = 1) {
        h.reset_owner(gen, grant_seq, DualDeadline{10'000, h.clock->current.wall_ms + 9'000});
        h.build();
        expect(h.start_default(gen, grant_seq) == StartResult::started, "setup painted start");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "setup painted request");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 10, 20, 30));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "setup painted issue");
        h.mark_painted(gen, grant_seq, 1);
    };

    const auto verify_halted_and_retry = [](Harness& h, bool desktop_lost,
                                            std::uint64_t gen, std::uint64_t grant_seq) {
        h.desktop->on_desktop_check = {};
        h.desktop->on_screen_check = {};
        h.sink->on_acquire = {};
        h.sink->on_commit = {};
        h.input->on_dispatch = {};

        const StopReason expected_reason = desktop_lost ? StopReason::desktop_unavailable : StopReason::release_failed;
        const managed::Release expected_release = desktop_lost ? managed::Release::desktop_lost : managed::Release::blocked;

        expect(!h.adapter->sharing_enabled() && h.adapter->state() == AdapterState::stopping &&
               h.factory->latest()->stopped && !h.input->empty(),
               "failed release immediately disables sharing, stops worker, and leaves actual held input");
        if (desktop_lost) {
            expect(h.input->release_calls == 0u, "desktop_lost release does not inject on wrong/locked desktop");
        } else {
            expect(h.input->release_calls >= 1u, "blocked release attempted input release");
        }

        const auto halted = h.adapter->settlement();
        expect(halted.sharing_disabled && halted.worker_stopped && halted.release == expected_release &&
               halted.held_input_remaining && !halted.owed_release_pending &&
               !halted.release_settled() && !halted.drained() && halted.reason == expected_reason,
               "settlement reports actual failed release and held state");

        const std::uint32_t reqs_before = h.factory->latest()->request_count;
        const std::uint32_t disp_before = h.input->dispatch_calls;
        expect(h.adapter->request_frame() == FrameRequestResult::not_active &&
               h.factory->latest()->request_count == reqs_before,
               "no frames admitted after failed UP release");
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'X', 1}, gen, grant_seq}) ==
               InputResult::rejected_inactive && h.input->dispatch_calls == disp_before,
               "no input admitted after failed UP release");

        const auto retry_fail = h.adapter->settle();
        expect(retry_fail.release == expected_release && retry_fail.held_input_remaining &&
               !retry_fail.release_settled() && !retry_fail.drained() && !h.input->empty() &&
               h.adapter->state() == AdapterState::stopping,
               "retry while still blocked or off desktop stays held and undrained");

        if (desktop_lost) {
            expect(h.input->release_calls == 0u, "still zero release injections while locked");
            h.desktop->unlocked = true;
            h.desktop->active_session = 2;
            const auto wrong_session = h.adapter->settle();
            expect(wrong_session.release == managed::Release::desktop_lost &&
                   wrong_session.held_input_remaining && !wrong_session.drained() &&
                   h.input->release_calls == 0u,
                   "unlocked different console session cannot release held input");
            h.desktop->active_session = 1;
        } else {
            h.input->allow_release = true;
        }

        const auto settled = h.adapter->settle();
        expect(settled.drained() && settled.worker_finished && settled.worker_joined &&
               settled.release == managed::Release::settled && !settled.held_input_remaining &&
               !settled.owed_release_pending && settled.release_settled() &&
               h.input->empty() && h.adapter->state() == AdapterState::stopped,
               "verified retry on same desktop clears held input and drains");
    };

    for (bool desktop_lost : {false, true}) {
        // 1. Valid DOWN followed by stale-generation UP with blocked / desktop_lost release.
        {
            Harness h;
            setup_painted(h, 1, 1);
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'A', 1}, 1, 1}) ==
                   InputResult::injected, "hold key A before stale-generation UP");
            if (desktop_lost) {
                const std::uint32_t desk_base = h.desktop->desktop_checks;
                h.desktop->on_desktop_check = [&] {
                    if (h.desktop->desktop_checks == desk_base + 2u) {
                        h.desktop->unlocked = false;
                    }
                };
            } else {
                h.input->allow_release = false;
            }
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'A', 0}, 99, 1}) ==
                   InputResult::rejected_generation, "stale-generation UP rejected");
            verify_halted_and_retry(h, desktop_lost, 1, 1);
        }

        // 2. Valid DOWN followed by stale-grant UP with blocked / desktop_lost release.
        {
            Harness h;
            setup_painted(h, 1, 1);
            const DualDeadline g2{12'000, h.clock->current.wall_ms + 11'000};
            h.owner.grant_sequence = 2;
            h.owner.grant_deadline = g2;
            expect(h.adapter->renew(Grant{2, g2}), "renew to grant 2 for stale-grant UP");
            expect(h.adapter->request_frame() == FrameRequestResult::requested, "request grant 2 frame");
            h.factory->latest()->stage_pixels(solid_rgba(16, 12, 2, 3, 4));
            expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue grant 2 frame");
            h.mark_painted(1, 2, 2);

            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 0, 1}, 1, 2}) ==
                   InputResult::injected, "hold button 0 before stale-grant UP");
            if (desktop_lost) {
                const std::uint32_t desk_base = h.desktop->desktop_checks;
                h.desktop->on_desktop_check = [&] {
                    if (h.desktop->desktop_checks == desk_base + 2u) {
                        h.desktop->unlocked = false;
                    }
                };
            } else {
                h.input->allow_release = false;
            }
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 0, 0}, 1, 1}) ==
                   InputResult::rejected_crossed_grant, "stale-grant button UP rejected");
            verify_halted_and_retry(h, desktop_lost, 1, 2);
        }

        // 3A. Valid DOWN followed by unpainted UP (initial painted check) with blocked / desktop_lost release.
        {
            Harness h;
            setup_painted(h, 1, 1);
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'B', 1}, 1, 1}) ==
                   InputResult::injected, "hold key B before unpainted UP");
            h.owner.painted.ack = FrameAck::released;
            if (desktop_lost) {
                const std::uint32_t desk_base = h.desktop->desktop_checks;
                h.desktop->on_desktop_check = [&] {
                    if (h.desktop->desktop_checks == desk_base + 2u) {
                        h.desktop->unlocked = false;
                    }
                };
            } else {
                h.input->allow_release = false;
            }
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'B', 0}, 1, 1}) ==
                   InputResult::rejected_not_painted, "unpainted UP rejected");
            verify_halted_and_retry(h, desktop_lost, 1, 1);
        }

        // 3B. Valid DOWN followed by unpainted UP at final nonpumping check (after pre-dispatch screen hook).
        {
            Harness h;
            setup_painted(h, 1, 1);
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 1, 1}, 1, 1}) ==
                   InputResult::injected, "hold button 1 before final-check unpainted UP");
            const std::uint32_t screen_base = h.desktop->screen_checks;
            h.desktop->on_screen_check = [&] {
                if (h.desktop->screen_checks == screen_base + 2u) {
                    h.owner.painted.ack = FrameAck::none;
                    if (desktop_lost) {
                        h.desktop->unlocked = false;
                    } else {
                        h.input->allow_release = false;
                    }
                }
            };
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 1, 0}, 1, 1}) ==
                   InputResult::rejected_not_painted, "final-check unpainted button UP rejected");
            verify_halted_and_retry(h, desktop_lost, 1, 1);
        }

        // 4. Valid DOWN followed by crossed owner grant UP (owner ahead of adapter) with blocked / desktop_lost release.
        {
            Harness h;
            setup_painted(h, 1, 1);
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'C', 1}, 1, 1}) ==
                   InputResult::injected, "hold key C before crossed owner grant UP");
            h.owner.grant_sequence = 2; // owner ahead of active_grant_.sequence (1)
            if (desktop_lost) {
                const std::uint32_t desk_base = h.desktop->desktop_checks;
                h.desktop->on_desktop_check = [&] {
                    if (h.desktop->desktop_checks == desk_base + 2u) {
                        h.desktop->unlocked = false;
                    }
                };
            } else {
                h.input->allow_release = false;
            }
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'C', 0}, 1, 1}) ==
                   InputResult::rejected_crossed_grant, "crossed owner grant UP rejected");
            verify_halted_and_retry(h, desktop_lost, 1, 1);
        }

        // 5. Reentrant key UP inside frame callback (acquire_buffer) with blocked / desktop_lost release.
        {
            Harness h;
            setup_painted(h, 1, 1);
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'D', 1}, 1, 1}) ==
                   InputResult::injected, "hold key D before reentrant frame acquire UP");
            expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
            h.factory->latest()->stage_pixels(solid_rgba(16, 12, 4, 5, 6));

            InputResult reentrant_res = InputResult::injected;
            std::uint32_t com_in_acquire = 99;
            h.sink->on_acquire = [&] {
                if (desktop_lost) {
                    h.desktop->unlocked = false;
                } else {
                    h.input->allow_release = false;
                }
                reentrant_res = h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'D', 0}, 1, 1});
                com_in_acquire = h.disable_com_calls;
            };
            expect(h.adapter->handle_capture() == CaptureHandleResult::ignored_inactive,
                   "failed reentrant key UP inside acquire_buffer aborts frame before copy");
            expect(reentrant_res == (desktop_lost ? InputResult::release_desktop_lost : InputResult::release_blocked) &&
                   com_in_acquire == 0u && h.sink->commit_calls == 1u && h.sink->last_closed_buffer_was_zeroed,
                   "reentrant frame-callback key UP reports failed release, defers COM, and wipes buffer");
            verify_halted_and_retry(h, desktop_lost, 1, 1);
            expect(h.disable_com_calls == 1u, "COM disabled safely after unwind and settle");
        }

        // 6. Reentrant button UP inside frame callback (commit_frame) with blocked / desktop_lost release.
        {
            Harness h;
            setup_painted(h, 1, 1);
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 0, 1}, 1, 1}) ==
                   InputResult::injected, "hold button 0 before reentrant commit UP");
            expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
            h.factory->latest()->stage_pixels(solid_rgba(16, 12, 7, 8, 9));

            InputResult reentrant_res = InputResult::injected;
            std::uint32_t com_in_commit = 99;
            h.sink->on_commit = [&](const FrameMetadata&) {
                if (desktop_lost) {
                    h.desktop->unlocked = false;
                } else {
                    h.input->allow_release = false;
                }
                reentrant_res = h.adapter->inject_input(InputRequest{Packet{PacketType::button, 0, 0}, 1, 1});
                com_in_commit = h.disable_com_calls;
            };
            expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels,
                   "commit_frame finishes cleanly after reentrant button UP halts sharing");
            expect(reentrant_res == (desktop_lost ? InputResult::release_desktop_lost : InputResult::release_blocked) &&
                   com_in_commit == 0u,
                   "reentrant commit button UP reports failed release and defers COM");
            verify_halted_and_retry(h, desktop_lost, 1, 1);
            expect(h.disable_com_calls == 1u, "COM disabled safely after commit unwind and settle");
        }

        // 7. Reentrant key and button UP inside input dispatch preserves busy/owed, then halts on unwind failure.
        {
            Harness h;
            setup_painted(h, 1, 1);
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'E', 1}, 1, 1}) ==
                   InputResult::injected, "hold key E before reentrant dispatch UP");

            InputResult reentrant_key_up = InputResult::injected;
            InputResult reentrant_btn_up = InputResult::injected;
            std::optional<Settlement> busy_settlement;
            bool sharing_while_busy = false;
            h.input->on_dispatch = [&](const Packet& pkt) {
                if (pkt.type == PacketType::button && pkt.first == 2u && pkt.second == 1u) {
                    reentrant_key_up = h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'E', 0}, 1, 1});
                    reentrant_btn_up = h.adapter->inject_input(InputRequest{Packet{PacketType::button, 2, 0}, 1, 1});
                    busy_settlement = h.adapter->settlement();
                    sharing_while_busy = h.adapter->sharing_enabled();
                    if (desktop_lost) {
                        h.desktop->unlocked = false;
                    } else {
                        h.input->allow_release = false;
                    }
                }
            };
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::button, 2, 1}, 1, 1}) ==
                   InputResult::injected, "outer button down completes and triggers owed release on unwind");
            expect(reentrant_key_up == InputResult::release_busy && reentrant_btn_up == InputResult::release_busy &&
                   sharing_while_busy && busy_settlement.has_value() &&
                   busy_settlement->release == managed::Release::busy &&
                   busy_settlement->owed_release_pending && !busy_settlement->release_settled(),
                   "reentrant UP during SendInput preserves busy/owed semantics before unwind");
            verify_halted_and_retry(h, desktop_lost, 1, 1);
        }

        // 8. Pin-changed UP after desktop hook pauses gen 1 and resumes gen 2 halts gen 2 on failed release.
        {
            Harness h;
            setup_painted(h, 1, 1);
            const std::uint32_t desk_base = h.desktop->desktop_checks;
            bool swapped = false;
            h.desktop->on_desktop_check = [&] {
                if (!swapped && h.desktop->desktop_checks == desk_base + 2u) {
                    swapped = true;
                    h.factory->finish_on_stop_default = true;
                    expect(h.adapter->pause().drained(), "nested pause drains gen 1");
                    h.reset_owner(2, 1, DualDeadline{15'000, h.clock->current.wall_ms + 14'000});
                    expect(h.start_default(2, 1) == StartResult::started, "nested gen 2 start");
                    expect(h.adapter->request_frame() == FrameRequestResult::requested, "nested gen 2 request");
                    h.factory->latest()->stage_pixels(solid_rgba(16, 12, 7, 7, 7));
                    expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "nested gen 2 issue");
                    h.mark_painted(2, 1, 1);
                    expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'Q', 1}, 2, 1}) ==
                           InputResult::injected, "hold key Q in gen 2");
                    if (desktop_lost) {
                        h.desktop->unlocked = false;
                    } else {
                        h.input->allow_release = false;
                    }
                }
            };
            expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'Q', 0}, 1, 1}) ==
                   InputResult::rejected_inactive, "gen 1 UP rejects after pin swap to gen 2");
            verify_halted_and_retry(h, desktop_lost, 2, 1);
        }
    }
}

void test_worker_creation_tracking_and_pre_wipe_capture_stop() {
    // 1. Nested Pause inside create when resuming from paused (finish_on_stop=false):
    //    never reports drained or allows resume while rejected worker is unfinished or unjoined.
    {
        Harness h;
        h.factory->finish_on_stop_default = true;
        h.build(3, 500);
        expect(h.start_default(1, 1) == StartResult::started, "start gen 1");
        expect(h.adapter->pause().drained() && h.adapter->state() == AdapterState::paused, "pause gen 1 drains");

        h.finish_worker_on_pump = 0;
        h.factory->finish_on_stop_default = false;
        h.reset_owner(2, 1, DualDeadline{12'000, h.clock->current.wall_ms + 11'000});
        std::optional<Settlement> nested_pause;
        AdapterState state_in_create = AdapterState::idle;
        h.factory->on_create = [&] {
            nested_pause = h.adapter->pause();
            state_in_create = h.adapter->state();
        };
        expect(h.start_default(2, 1) == StartResult::invalid_state,
               "nested Pause during gen 2 worker creation aborts resume");
        h.factory->on_create = {};

        expect(nested_pause.has_value() && nested_pause->sharing_disabled &&
               !nested_pause->worker_stopped && !nested_pause->worker_finished &&
               !nested_pause->worker_joined && !nested_pause->drained() &&
               state_in_create == AdapterState::pausing,
               "nested Pause inside create reports worker construction in progress and undrained");

        const auto aborted = h.factory->latest();
        const auto before_finish = h.adapter->settlement();
        expect(aborted->stopped && !aborted->joined_cleanly && !aborted->joined_while_uncompleted &&
               !aborted->abandoned_without_join && h.adapter->state() == AdapterState::pausing &&
               before_finish.worker_stopped && !before_finish.worker_finished &&
               !before_finish.worker_joined && before_finish.worker_blocked && !before_finish.drained(),
               "unfinished rejected worker stays owned in pausing state before actual finish");
        expect(h.start_default(2, 1) == StartResult::invalid_state,
               "cannot resume into gen 2 while rejected worker is still unfinished");

        // Even after finished becomes true, cannot resume until settle actually drains and joins it.
        aborted->finished = true;
        const auto finished_unjoined = h.adapter->settlement();
        expect(finished_unjoined.worker_finished && !finished_unjoined.worker_joined && !finished_unjoined.drained(),
               "finished rejected worker stays undrained until joined");
        expect(h.start_default(2, 1) == StartResult::invalid_state,
               "cannot resume while finished rejected worker has not been joined");

        const auto after_join = h.adapter->settle();
        expect(after_join.drained() && after_join.worker_finished && after_join.worker_joined &&
               !after_join.worker_blocked && aborted->joined_cleanly &&
               h.adapter->state() == AdapterState::paused,
               "settle joins rejected worker and returns to paused state");

        expect(h.start_default(2, 1) == StartResult::started, "resume into gen 2 succeeds after settle joins");
        h.factory->latest()->finished = true;
        expect(h.adapter->stop().drained(), "gen 2 drains cleanly");
    }

    // 2. Non-stop rejection (consent loss) during create with finish_on_stop=false keeps tracked stopped
    //    ownership, refuses new start until settled, and settles cleanly from idle without COM disable.
    {
        Harness h;
        h.finish_worker_on_pump = 0;
        h.factory->finish_on_stop_default = false;
        h.build(2, 500);
        h.factory->on_create = [&] { h.owner.consent_active = false; };
        expect(h.start_default(1, 1) == StartResult::denied_consent, "consent loss during create fails start");
        h.factory->on_create = {};

        const auto aborted = h.factory->latest();
        const auto before = h.adapter->settlement();
        expect(aborted->stopped && !aborted->joined_cleanly && !aborted->joined_while_uncompleted &&
               !aborted->abandoned_without_join && h.adapter->state() == AdapterState::idle &&
               h.disable_com_calls == 0u && before.worker_stopped && !before.worker_finished &&
               !before.worker_joined && before.worker_blocked && !before.drained(),
               "rejected unfinished worker remains tracked from idle");

        h.owner.consent_active = true;
        expect(h.start_default(1, 1) == StartResult::invalid_state,
               "cannot start while rejected unfinished worker from idle is outstanding");

        aborted->finished = true;
        const auto after = h.adapter->settle();
        expect(after.drained() && after.worker_finished && after.worker_joined && !after.worker_blocked &&
               aborted->joined_cleanly && h.adapter->state() == AdapterState::idle && h.disable_com_calls == 0u,
               "settle drains rejected worker from idle without premature COM teardown");

        expect(h.start_default(1, 1) == StartResult::started, "subsequent start succeeds after join");
        h.factory->latest()->finished = true;
        expect(h.adapter->stop().drained(), "subsequent start stops cleanly");
    }

    // 3. Destroying adapter while rejected unfinished worker from create is still unfinished abandons nonblockingly.
    {
        std::shared_ptr<FakeWorkerState> aborted;
        {
            Harness h;
            h.finish_worker_on_pump = 0;
            h.factory->finish_on_stop_default = false;
            h.build(2, 500);
            h.factory->on_create = [&] { (void)h.adapter->stop(); };
            expect(h.start_default() == StartResult::invalid_state, "stop during create aborts start");
            aborted = h.factory->latest();
            expect(aborted->stopped && !aborted->abandoned_without_join &&
                   !aborted->joined_while_uncompleted && h.adapter->settlement().worker_blocked,
                   "rejected worker stays tracked while adapter lives");
        }
        expect(aborted->abandoned_without_join && !aborted->joined_while_uncompleted,
               "destructor abandons unfinished rejected worker nonblockingly without STA join");
    }

    // 4. Nested Stop inside create when create subsequently fails (throws) AND when finish_on_stop=true.
    {
        Harness h;
        h.build();
        std::optional<Settlement> nested_stop;
        std::uint32_t com_in_create = 99;
        h.factory->on_create = [&] {
            nested_stop = h.adapter->stop();
            com_in_create = h.disable_com_calls;
            throw std::runtime_error("simulated create failure");
        };
        expect(h.start_default() == StartResult::invalid_state,
               "Stop followed by create failure returns invalid_state");
        expect(nested_stop.has_value() && !nested_stop->worker_finished && !nested_stop->worker_joined &&
               !nested_stop->drained() && com_in_create == 0u,
               "nested Stop during failing create withholds drained and COM teardown");
        expect(h.disable_com_calls == 1u && h.adapter->state() == AdapterState::stopped &&
               h.adapter->settlement().drained() && h.adapter->settlement().worker_finished &&
               h.adapter->settlement().worker_joined,
               "after failed create returns null, state cleanly settles to stopped and drained");
    }
    {
        Harness h;
        h.factory->finish_on_stop_default = true;
        h.build();
        std::optional<Settlement> nested_stop;
        std::uint32_t com_in_create = 99;
        h.factory->on_create = [&] {
            nested_stop = h.adapter->stop();
            com_in_create = h.disable_com_calls;
        };
        expect(h.start_default() == StartResult::invalid_state,
               "Stop during create with finish_on_stop=true aborts start");
        const auto aborted = h.factory->latest();
        expect(nested_stop.has_value() && !nested_stop->worker_stopped && !nested_stop->worker_finished &&
               !nested_stop->worker_joined && !nested_stop->drained() && com_in_create == 0u,
               "nested Stop inside create never lies even when worker finishes on stop");
        expect(aborted->stopped && aborted->joined_cleanly && !aborted->joined_while_uncompleted &&
               h.disable_com_calls == 1u && h.adapter->state() == AdapterState::stopped &&
               h.adapter->settlement().drained(),
               "finished rejected worker is cleanly reaped once create returns");
    }

    // 5. Reentrant Stop inside FIRST post-result screen hook (Checkpoint 2, while raw pixels from
    //    take_result are still live before acquire_buffer/frame_flight_depth_): finish_on_stop=true.
    {
        Harness h;
        h.factory->finish_on_stop_default = true;
        h.build();
        expect(h.start_default() == StartResult::started, "start for first post-result screen hook Stop");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 1");
        h.factory->latest()->stage_pixels(solid_rgba(16, 12, 1, 2, 3));
        expect(h.adapter->handle_capture() == CaptureHandleResult::issued_pixels, "issue frame 1");
        h.mark_painted(1, 1, 1);
        expect(h.adapter->inject_input(InputRequest{Packet{PacketType::key, 'Z', 1}, 1, 1}) ==
               InputResult::injected, "hold key Z before first post-result screen hook Stop");

        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame 2");
        const auto worker = h.factory->latest();
        worker->stage_pixels(solid_rgba(16, 12, 0xAAu, 0xBBu, 0xCCu));

        const std::uint32_t screen_base = h.desktop->screen_checks;
        std::optional<Settlement> stop_in_hook;
        std::uint32_t com_in_hook = 99;
        std::uint32_t pumps_in_hook = 99;
        bool joined_in_hook = true;
        AdapterState state_in_hook = AdapterState::idle;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 1u) {
                stop_in_hook = h.adapter->stop();
                com_in_hook = h.disable_com_calls;
                pumps_in_hook = h.pump_calls;
                joined_in_hook = worker->joined_cleanly;
                state_in_hook = h.adapter->state();
            }
        };

        expect(h.adapter->handle_capture() == CaptureHandleResult::ignored_inactive,
               "Stop in first post-result screen hook aborts before sink acquire");
        expect(stop_in_hook.has_value() && stop_in_hook->sharing_disabled &&
               stop_in_hook->worker_stopped && stop_in_hook->worker_finished &&
               !stop_in_hook->worker_joined && stop_in_hook->buffer_outstanding &&
               stop_in_hook->outstanding_buffers == 1u && !stop_in_hook->drained() &&
               stop_in_hook->release_settled() && stop_in_hook->missing_frame && h.input->empty() &&
               com_in_hook == 0u && pumps_in_hook == 0u && !joined_in_hook &&
               state_in_hook == AdapterState::stopping,
               "Stop while raw pixels are live withholds drained, worker join, and COM teardown");
        expect(h.sink->acquire_calls == 1u && h.sink->commit_calls == 1u && h.sink->close_calls == 1u,
               "no sink buffer acquired or committed for aborted frame 2");

        const auto after_wipe = h.adapter->settlement();
        expect(!after_wipe.buffer_outstanding && after_wipe.outstanding_buffers == 0u &&
               !after_wipe.worker_joined && !after_wipe.drained() && h.disable_com_calls == 0u,
               "raw pixel tracking clears upon wipe while COM teardown awaits safe settle");

        bool sharing_in_com = true;
        bool buf_outstanding_in_com = true;
        h.on_disable_com = [&] {
            sharing_in_com = h.adapter->sharing_enabled();
            buf_outstanding_in_com = h.adapter->settlement().buffer_outstanding;
        };
        const auto settled = h.adapter->settle();
        expect(!sharing_in_com && !buf_outstanding_in_com && h.disable_com_calls == 1u &&
               settled.drained() && settled.worker_finished && settled.worker_joined &&
               !settled.buffer_outstanding && worker->joined_cleanly &&
               !worker->joined_while_uncompleted && h.adapter->state() == AdapterState::stopped,
               "settle runs COM teardown only after raw pixels wiped and joins cleanly");
    }

    // 6. Reentrant Stop inside FIRST post-result screen hook with finish_on_stop=false (unfinished worker).
    {
        Harness h;
        h.finish_worker_on_pump = 0;
        h.factory->finish_on_stop_default = false;
        h.build(3, 500);
        expect(h.start_default() == StartResult::started, "start for unfinished first screen hook Stop");
        expect(h.adapter->request_frame() == FrameRequestResult::requested, "request frame");
        const auto worker = h.factory->latest();
        worker->stage_pixels(solid_rgba(16, 12, 0x11u, 0x22u, 0x33u));

        const std::uint32_t screen_base = h.desktop->screen_checks;
        std::optional<Settlement> stop_in_hook;
        std::uint32_t com_in_hook = 99;
        std::uint32_t pumps_in_hook = 99;
        AdapterState state_in_hook = AdapterState::idle;
        h.desktop->on_screen_check = [&] {
            if (h.desktop->screen_checks == screen_base + 1u) {
                stop_in_hook = h.adapter->stop();
                com_in_hook = h.disable_com_calls;
                pumps_in_hook = h.pump_calls;
                state_in_hook = h.adapter->state();
            }
        };

        expect(h.adapter->handle_capture() == CaptureHandleResult::ignored_inactive,
               "unfinished Stop in first post-result screen hook aborts before sink acquire");
        expect(stop_in_hook.has_value() && stop_in_hook->sharing_disabled &&
               stop_in_hook->worker_stopped && !stop_in_hook->worker_finished &&
               !stop_in_hook->worker_joined && stop_in_hook->worker_blocked &&
               stop_in_hook->buffer_outstanding && stop_in_hook->outstanding_buffers == 1u &&
               !stop_in_hook->drained() && com_in_hook == 0u && pumps_in_hook == 0u &&
               state_in_hook == AdapterState::stopping,
               "unfinished Stop in first post-result screen hook neither pumps, drains, nor disables COM");

        const auto after_wipe = h.adapter->settlement();
        expect(!after_wipe.buffer_outstanding && after_wipe.worker_blocked && !after_wipe.drained() &&
               h.disable_com_calls == 0u,
               "buffer tracking clears after raw wipe while unfinished worker stays blocked");

        const auto still_blocked = h.adapter->settle();
        expect(still_blocked.worker_blocked && !still_blocked.drained() && h.disable_com_calls == 1u &&
               !worker->joined_cleanly && !worker->joined_while_uncompleted,
               "settle after wipe runs COM teardown safely without joining unfinished worker");

        worker->finished = true;
        const auto final_settled = h.adapter->settle();
        expect(final_settled.drained() && final_settled.worker_finished && final_settled.worker_joined &&
               !final_settled.buffer_outstanding && worker->joined_cleanly &&
               !worker->joined_while_uncompleted && h.adapter->state() == AdapterState::stopped,
               "settle drains cleanly once worker actually finishes");
    }
}

} // namespace

int main() {
    test_downscaling_and_metadata_bounds();
    test_static_idle_without_fabricated_pixels();
    test_input_gate_painted_vs_released_consent_and_desktop();
    test_crossed_grant_dual_clocks_and_renew_cannot_extend_pending_frame();
    test_reentrant_input_stop_and_ordering();
    test_blocked_worker_never_joined_on_sta();
    test_lock_display_and_failed_releases();
    test_pause_and_resume_generation_isolation();
    test_missing_buffer_missing_frame_and_outstanding_buffer();
    test_post_desktop_hook_regressions_and_pinned_identity();
    test_dual_clock_projection_utc_regression_and_renewal_rules();
    test_single_retained_slot_and_close_buffer_failure();
    test_nonblocking_reaper_and_preallocated_backend_failures();
    test_rejected_and_reentrant_up_release_failures();
    test_worker_creation_tracking_and_pre_wipe_capture_stop();
    std::cout << "Frontera staff desktop adapter fake unit tests passed.\n";
    return 0;
}
