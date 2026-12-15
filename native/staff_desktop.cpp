#include "staff_desktop.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <thread>

namespace frontera::staff_desktop {
namespace {

struct DepthGuard {
    std::uint32_t& depth;
    explicit DepthGuard(std::uint32_t& value) noexcept : depth(value) { ++depth; }
    ~DepthGuard() { --depth; }
    DepthGuard(const DepthGuard&) = delete;
    DepthGuard& operator=(const DepthGuard&) = delete;
};

struct BoolGuard {
    bool& flag;
    explicit BoolGuard(bool& value) noexcept : flag(value) { flag = true; }
    ~BoolGuard() { flag = false; }
    BoolGuard(const BoolGuard&) = delete;
    BoolGuard& operator=(const BoolGuard&) = delete;
};

struct ZeroizeVectorGuard {
    std::vector<std::uint8_t>& pixels;
    explicit ZeroizeVectorGuard(std::vector<std::uint8_t>& target) noexcept : pixels(target) {}
    ~ZeroizeVectorGuard() { wipe(); }
    void wipe() noexcept {
        if (!pixels.empty()) {
            secure_zero(pixels.data(), pixels.size());
            pixels.clear();
        }
    }
    ZeroizeVectorGuard(const ZeroizeVectorGuard&) = delete;
    ZeroizeVectorGuard& operator=(const ZeroizeVectorGuard&) = delete;
};

struct ResultProcessingGuard {
    std::uint32_t& depth;
    std::vector<std::uint8_t>& pixels;
    bool active = true;

    ResultProcessingGuard(std::uint32_t& target_depth, std::vector<std::uint8_t>& target_pixels) noexcept
        : depth(target_depth), pixels(target_pixels) {
        ++depth;
    }
    ~ResultProcessingGuard() { wipe_and_release(); }
    void wipe_and_release() noexcept {
        if (!pixels.empty()) {
            secure_zero(pixels.data(), pixels.size());
            pixels.clear();
        }
        if (active) {
            active = false;
            --depth;
        }
    }
    ResultProcessingGuard(const ResultProcessingGuard&) = delete;
    ResultProcessingGuard& operator=(const ResultProcessingGuard&) = delete;
};

constexpr StopReason stop_reason_for_capture_end(CaptureEnd end) noexcept {
    switch (end) {
    case CaptureEnd::deadline:
        return StopReason::grant_expired;
    case CaptureEnd::desktop:
        return StopReason::desktop_unavailable;
    case CaptureEnd::primary:
        return StopReason::display_changed;
    default:
        return StopReason::worker_failed;
    }
}

bool same_screen(const Screen& a, const Screen& b) noexcept {
    return a.monitor == b.monitor &&
           a.bounds.left == b.bounds.left &&
           a.bounds.top == b.bounds.top &&
           a.bounds.right == b.bounds.right &&
           a.bounds.bottom == b.bounds.bottom;
}

std::optional<DualDeadline> project_deadline(const DualTime& now,
                                             const DualDeadline& deadline) noexcept {
    if (!now.valid() || !deadline.active(now)) {
        return std::nullopt;
    }
    const std::uint64_t remaining_mono = deadline.monotonic_ms - now.monotonic_ms;
    const std::uint64_t remaining_wall = deadline.wall_ms - now.wall_ms;
    const std::uint64_t remaining = remaining_mono < remaining_wall ? remaining_mono : remaining_wall;
    return DualDeadline{
        now.monotonic_ms + remaining,
        now.wall_ms + remaining,
    };
}

struct StartValidation {
    StartResult result = StartResult::started;
    DualDeadline grant_deadline{};
    DualDeadline visibility_deadline{};
    DualDeadline worker_deadline{};
};

StartValidation validate_start_snapshot(const StartConfig& config,
                                        const DualTime& now,
                                        const OwnerSnapshot& owner) noexcept {
    StartValidation out;
    if (!config.grant.deadline.active(now)) {
        out.result = StartResult::invalid_grant;
        return out;
    }
    if (!owner.sharing_allowed) {
        out.result = StartResult::denied_owner;
        return out;
    }
    if (owner.generation != config.generation) {
        out.result = StartResult::invalid_generation;
        return out;
    }
    if (owner.grant_sequence != config.grant.sequence) {
        out.result = StartResult::invalid_grant;
        return out;
    }
    if (!owner.stop_visible) {
        out.result = StartResult::denied_stop_visibility;
        return out;
    }
    if (owner.visibility_deadline.any_set() && !owner.visibility_deadline.active(now)) {
        out.result = StartResult::denied_stop_visibility;
        return out;
    }
    if (!owner.consent_active || !owner.consent_deadline.active(now)) {
        out.result = StartResult::denied_consent;
        return out;
    }
    if (!owner.grant_deadline.active(now)) {
        out.result = StartResult::invalid_grant;
        return out;
    }
    if (owner.session_cutoff.any_set() && !owner.session_cutoff.active(now)) {
        out.result = StartResult::invalid_grant;
        return out;
    }

    DualDeadline grant_base = tighten_deadline(config.grant.deadline, owner.grant_deadline);
    if (owner.session_cutoff.any_set()) {
        grant_base = tighten_deadline(grant_base, owner.session_cutoff);
    }
    const auto projected_grant = project_deadline(now, grant_base);
    if (!projected_grant) {
        out.result = StartResult::invalid_grant;
        return out;
    }

    DualDeadline projected_vis{};
    if (owner.visibility_deadline.any_set()) {
        const auto vis = project_deadline(now, tighten_deadline(owner.visibility_deadline, *projected_grant));
        if (!vis) {
            out.result = StartResult::denied_stop_visibility;
            return out;
        }
        projected_vis = *vis;
    }

    DualDeadline worker_base = tighten_deadline(*projected_grant, owner.consent_deadline);
    if (projected_vis.any_set()) {
        worker_base = tighten_deadline(worker_base, projected_vis);
    }
    const auto projected_worker = project_deadline(now, worker_base);
    if (!projected_worker) {
        out.result = StartResult::denied_consent;
        return out;
    }

    out.result = StartResult::started;
    out.grant_deadline = *projected_grant;
    out.visibility_deadline = projected_vis;
    out.worker_deadline = *projected_worker;
    return out;
}

// Live dual clock: GetTickCount64() tick-domain milliseconds (distinct from QPC) and UTC epoch milliseconds.
class LiveClock final : public Clock {
public:
    DualTime now() override {
        FILETIME ft{};
        GetSystemTimeAsFileTime(&ft);
        ULARGE_INTEGER ticks{};
        ticks.LowPart = ft.dwLowDateTime;
        ticks.HighPart = ft.dwHighDateTime;
        constexpr std::uint64_t unix_epoch_100ns = 116444736000000000ULL;
        const std::uint64_t wall = ticks.QuadPart >= unix_epoch_100ns
            ? (ticks.QuadPart - unix_epoch_100ns) / 10000ULL
            : 0ULL;
        return DualTime{GetTickCount64(), wall};
    }
};

class LiveDesktopEnvironment final : public DesktopEnvironment {
public:
    std::optional<Screen> primary_screen() override {
        return frontera::primary_screen();
    }
    bool desktop_available(DWORD session) override {
        return frontera::desktop_available(session);
    }
    bool screen_unchanged(const Screen& screen) override {
        return frontera::screen_unchanged(screen);
    }
};

class LiveInputBackend final : public InputBackend {
public:
    bool dispatch(const Packet& packet, const Screen& screen) override {
        return held_.dispatch(packet, screen);
    }
    bool release() override {
        return held_.release();
    }
    bool empty() const override {
        return held_.empty();
    }

private:
    HeldInput held_;
};

std::shared_ptr<NonblockingWorkerReaper> default_worker_reaper() {
    // Immortal singleton so detached reaper threads never access a destroyed mutex at process exit.
    static auto* const reaper = new std::shared_ptr<NonblockingWorkerReaper>(
        std::make_shared<NonblockingWorkerReaper>());
    return *reaper;
}

class LiveCaptureFactory final : public CaptureFactory {
public:
    std::unique_ptr<CaptureBackend> create(HWND window, UINT message, const Screen& screen,
                                           DWORD session, std::uint64_t monotonic_deadline_ms) override {
        return create_reapable_capture_backend<CaptureWorker>(
            [] { return std::make_unique<ReapableCaptureBackend<CaptureWorker>>(default_worker_reaper()); },
            [&] { return std::make_unique<CaptureWorker>(window, message, screen, session, monotonic_deadline_ms); });
    }
};

bool live_sta_pump_step() {
    const DWORD wake = MsgWaitForMultipleObjectsEx(0, nullptr, 15, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
    if (wake == WAIT_FAILED) return false;
    MSG message{};
    for (unsigned count = 0; count < 16 && PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE); ++count) {
        if (message.message == WM_QUIT) {
            PostQuitMessage(static_cast<int>(message.wParam));
            return false;
        }
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return true;
}

} // namespace

struct NonblockingWorkerReaper::State {
    explicit State(ScheduleFn fn)
        : schedule(fn ? std::move(fn) : ScheduleFn{&NonblockingWorkerReaper::default_schedule}) {}

    ~State() {
        // Only destroy already-finished workers synchronously; never join an unfinished worker on STA.
        Node* cur = pending;
        pending = nullptr;
        pending_total = 0;
        while (cur) {
            Node* next = cur->next;
            cur->next = nullptr;
            if (!cur->worker) {
                delete cur;
            } else if (cur->is_finished && cur->is_finished(cur->worker)) {
                if (cur->destroy_worker) {
                    cur->destroy_worker(cur->worker);
                    cur->worker = nullptr;
                }
                delete cur;
            }
            cur = next;
        }
    }

    void push_pending(Node* node) noexcept {
        std::scoped_lock lock(mutex);
        node->next = pending;
        pending = node;
        ++pending_total;
    }

    Node* pop_one_pending() noexcept {
        std::scoped_lock lock(mutex);
        if (!pending) return nullptr;
        Node* node = pending;
        pending = node->next;
        node->next = nullptr;
        --pending_total;
        return node;
    }

    std::size_t reap_finished_only() noexcept {
        Node* ready = nullptr;
        {
            std::scoped_lock lock(mutex);
            Node** link = &pending;
            while (*link) {
                Node* cur = *link;
                if (!cur->worker || (cur->is_finished && cur->is_finished(cur->worker))) {
                    *link = cur->next;
                    cur->next = ready;
                    ready = cur;
                    --pending_total;
                } else {
                    link = &cur->next;
                }
            }
        }
        std::size_t reaped = 0;
        while (ready) {
            Node* cur = ready;
            ready = cur->next;
            cur->next = nullptr;
            if (cur->worker && cur->destroy_worker) {
                cur->destroy_worker(cur->worker);
                cur->worker = nullptr;
                ++reaped;
            }
            delete cur;
        }
        return reaped;
    }

    std::size_t drain_on_background_thread() noexcept {
        std::size_t reaped = 0;
        while (Node* node = pop_one_pending()) {
            if (node->worker) {
                if (node->stop_worker) node->stop_worker(node->worker);
                if (node->destroy_worker) node->destroy_worker(node->worker);
                node->worker = nullptr;
                ++reaped;
            }
            delete node;
        }
        return reaped;
    }

    std::mutex mutex;
    Node* pending = nullptr;
    std::size_t pending_total = 0;
    ScheduleFn schedule;
};

NonblockingWorkerReaper::NonblockingWorkerReaper(ScheduleFn schedule)
    : state_(std::make_shared<State>(std::move(schedule))) {}

NonblockingWorkerReaper::~NonblockingWorkerReaper() = default;

std::unique_ptr<NonblockingWorkerReaper::Node> NonblockingWorkerReaper::allocate_node() {
    return std::make_unique<Node>();
}

void NonblockingWorkerReaper::default_schedule(EntryFn entry, void* arg) {
    std::thread(entry, arg).detach();
}

void NonblockingWorkerReaper::reap_entry(void* raw) noexcept {
    Node* node = static_cast<Node*>(raw);
    if (!node) return;
    auto keepalive = std::static_pointer_cast<State>(node->state_keepalive);
    node->state_keepalive.reset();
    if (node->worker) {
        if (node->stop_worker) node->stop_worker(node->worker);
        if (node->destroy_worker) node->destroy_worker(node->worker);
        node->worker = nullptr;
    }
    delete node;
    if (keepalive) {
        (void)keepalive->drain_on_background_thread();
    }
}

void NonblockingWorkerReaper::adopt(std::unique_ptr<Node> node) noexcept {
    if (!node || !node->worker) return;
    if (node->stop_worker) {
        node->stop_worker(node->worker);
    }
    if (node->is_finished && node->is_finished(node->worker)) {
        if (node->destroy_worker) {
            node->destroy_worker(node->worker);
            node->worker = nullptr;
        }
        return;
    }
    // Ownership moves into the pre-allocated intrusive queue before any scheduling attempt.
    Node* raw = node.release();
    state_->push_pending(raw);
    (void)retry_pending();
}

std::size_t NonblockingWorkerReaper::reap_finished() noexcept {
    return state_ ? state_->reap_finished_only() : 0u;
}

std::size_t NonblockingWorkerReaper::retry_pending() noexcept {
    if (!state_) return 0u;
    std::size_t handled = state_->reap_finished_only();
    for (;;) {
        Node* node = state_->pop_one_pending();
        if (!node) break;
        if (!node->worker) {
            delete node;
            continue;
        }
        if (node->is_finished && node->is_finished(node->worker)) {
            if (node->destroy_worker) {
                node->destroy_worker(node->worker);
                node->worker = nullptr;
            }
            delete node;
            ++handled;
            continue;
        }
        node->state_keepalive = state_;
        try {
            state_->schedule(&NonblockingWorkerReaper::reap_entry, node);
            ++handled;
        } catch (...) {
            // Scheduling failed without destroying `node` or its worker; keep owned in pending queue.
            node->state_keepalive.reset();
            state_->push_pending(node);
            break;
        }
    }
    return handled;
}

std::size_t NonblockingWorkerReaper::pending_count() const noexcept {
    if (!state_) return 0u;
    std::scoped_lock lock(state_->mutex);
    return state_->pending_total;
}

bool valid_screen(const Screen& screen) noexcept {
    if (!screen.monitor) return false;
    const auto width = static_cast<std::int64_t>(screen.bounds.right) -
                       static_cast<std::int64_t>(screen.bounds.left);
    const auto height = static_cast<std::int64_t>(screen.bounds.bottom) -
                        static_cast<std::int64_t>(screen.bounds.top);
    if (width <= 0 || height <= 0) return false;
    const auto uwidth = static_cast<std::uint64_t>(width);
    const auto uheight = static_cast<std::uint64_t>(height);
    if (uwidth > max_frame_bytes / 4ull || uheight > max_frame_bytes / 4ull) return false;
    return uwidth <= (max_frame_bytes / 4ull) / uheight;
}

bool valid_input_packet(const Packet& packet) noexcept {
    switch (packet.type) {
    case PacketType::move:
        return packet.first <= 65535u && packet.second <= 65535u;
    case PacketType::button:
        return packet.first <= 2u && packet.second <= 1u;
    case PacketType::key:
        return allows_key(packet.first) && packet.second <= 1u;
    case PacketType::wheel:
        return packet.wheel != 0 && packet.wheel >= -max_wheel && packet.wheel <= max_wheel &&
               (packet.wheel % wheel_notch) == 0;
    default:
        return false;
    }
}

std::optional<Dimensions> compute_output_dimensions(std::uint32_t source_width,
                                                    std::uint32_t source_height) noexcept {
    if (source_width == 0 || source_height == 0) return std::nullopt;
    if (std::uint64_t{source_width} > max_frame_bytes / 4ull ||
        std::uint64_t{source_height} > max_frame_bytes / 4ull) {
        return std::nullopt;
    }
    if (std::uint64_t{source_width} * std::uint64_t{source_height} > max_frame_bytes / 4ull) {
        return std::nullopt;
    }
    if (source_width <= max_output_width && source_height <= max_output_height) {
        return Dimensions{source_width, source_height, false};
    }

    const std::uint64_t lhs = std::uint64_t{source_width} * std::uint64_t{max_output_height};
    const std::uint64_t rhs = std::uint64_t{source_height} * std::uint64_t{max_output_width};
    std::uint32_t out_width = 0;
    std::uint32_t out_height = 0;
    if (lhs >= rhs) {
        out_width = max_output_width;
        const std::uint64_t scaled =
            (std::uint64_t{source_height} * std::uint64_t{max_output_width} + std::uint64_t{source_width} / 2ull) /
            std::uint64_t{source_width};
        out_height = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(scaled, 1ull, max_output_height));
    } else {
        out_height = max_output_height;
        const std::uint64_t scaled =
            (std::uint64_t{source_width} * std::uint64_t{max_output_height} + std::uint64_t{source_height} / 2ull) /
            std::uint64_t{source_height};
        out_width = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(scaled, 1ull, max_output_width));
    }
    return Dimensions{out_width, out_height, true};
}

bool downscale_rgba(const std::uint8_t* src, std::uint32_t src_w, std::uint32_t src_h,
                    std::uint8_t* dst, std::uint32_t dst_w, std::uint32_t dst_h) noexcept {
    if (!src || !dst || src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0) return false;
    if (dst_w > src_w || dst_h > src_h || dst_w > max_output_width || dst_h > max_output_height) return false;
    if (std::uint64_t{src_w} * std::uint64_t{src_h} > max_frame_bytes / 4ull) return false;

    if (src_w == dst_w && src_h == dst_h) {
        std::memcpy(dst, src, std::size_t{dst_w} * std::size_t{dst_h} * 4u);
        return true;
    }

    const std::size_t src_stride = std::size_t{src_w} * 4u;
    std::uint8_t* out = dst;
    for (std::uint32_t dy = 0; dy < dst_h; ++dy) {
        const std::uint32_t sy0 = static_cast<std::uint32_t>((std::uint64_t{dy} * src_h) / dst_h);
        const std::uint32_t sy1_raw = static_cast<std::uint32_t>((std::uint64_t{dy + 1u} * src_h) / dst_h);
        const std::uint32_t sy1 = sy1_raw > sy0 ? sy1_raw : std::min(sy0 + 1u, src_h);
        for (std::uint32_t dx = 0; dx < dst_w; ++dx) {
            const std::uint32_t sx0 = static_cast<std::uint32_t>((std::uint64_t{dx} * src_w) / dst_w);
            const std::uint32_t sx1_raw = static_cast<std::uint32_t>((std::uint64_t{dx + 1u} * src_w) / dst_w);
            const std::uint32_t sx1 = sx1_raw > sx0 ? sx1_raw : std::min(sx0 + 1u, src_w);
            std::uint64_t r = 0;
            std::uint64_t g = 0;
            std::uint64_t b = 0;
            std::uint64_t a = 0;
            std::uint64_t count = 0;
            for (std::uint32_t sy = sy0; sy < sy1; ++sy) {
                const std::uint8_t* row = src + std::size_t{sy} * src_stride;
                for (std::uint32_t sx = sx0; sx < sx1; ++sx) {
                    const std::uint8_t* px = row + std::size_t{sx} * 4u;
                    r += px[0];
                    g += px[1];
                    b += px[2];
                    a += px[3];
                    ++count;
                }
            }
            const std::uint64_t half = count / 2ull;
            *out++ = static_cast<std::uint8_t>((r + half) / count);
            *out++ = static_cast<std::uint8_t>((g + half) / count);
            *out++ = static_cast<std::uint8_t>((b + half) / count);
            *out++ = static_cast<std::uint8_t>((a + half) / count);
        }
    }
    return true;
}

bool valid_frame_metadata(const FrameMetadata& meta) noexcept {
    if (meta.generation == 0 || meta.grant_sequence == 0) return false;
    if (meta.captured_monotonic_ms == 0 || meta.captured_wall_ms == 0) return false;
    if (meta.source_width == 0 || meta.source_height == 0) return false;
    if (std::uint64_t{meta.source_width} * std::uint64_t{meta.source_height} > max_frame_bytes / 4ull) return false;

    if (meta.kind == FrameKind::idle) {
        return meta.frame_id == 0 && meta.width == 0 && meta.height == 0 &&
               meta.stride == 0 && meta.byte_size == 0 && !meta.downscaled;
    }
    if (meta.kind != FrameKind::rgba) return false;
    if (meta.frame_id == 0) return false;
    if (meta.width == 0 || meta.height == 0 ||
        meta.width > max_output_width || meta.height > max_output_height) {
        return false;
    }
    const auto expected_dims = compute_output_dimensions(meta.source_width, meta.source_height);
    if (!expected_dims || expected_dims->width != meta.width ||
        expected_dims->height != meta.height || expected_dims->downscaled != meta.downscaled) {
        return false;
    }
    const std::uint64_t expected_stride = std::uint64_t{meta.width} * 4ull;
    const std::uint64_t expected_bytes = expected_stride * std::uint64_t{meta.height};
    return expected_bytes <= max_output_bytes &&
           meta.stride == expected_stride &&
           meta.byte_size == expected_bytes;
}

Dependencies make_live_dependencies(std::function<OwnerSnapshot()> owner_snapshot,
                                    std::unique_ptr<FrameSink> frame_sink,
                                    std::function<void()> disable_com,
                                    std::function<bool()> pump) {
    Dependencies deps;
    deps.clock = std::make_unique<LiveClock>();
    deps.desktop = std::make_unique<LiveDesktopEnvironment>();
    deps.input = std::make_unique<LiveInputBackend>();
    deps.capture_factory = std::make_unique<LiveCaptureFactory>();
    deps.frame_sink = std::move(frame_sink);
    deps.owner_snapshot = std::move(owner_snapshot);
    deps.disable_com = std::move(disable_com);
    deps.pump = pump ? std::move(pump) : std::function<bool()>{&live_sta_pump_step};
    return deps;
}

StaffDesktopAdapter::StaffDesktopAdapter(Dependencies deps) : deps_(std::move(deps)) {}

StaffDesktopAdapter::~StaffDesktopAdapter() {
    sharing_enabled_ = false;
    pending_frame_.reset();
    if (worker_) {
        worker_->stop();
        worker_stopped_ = true;
    }
    if (deps_.input && in_input_dispatch_ == 0 && in_release_ == 0) {
        (void)release_held_now();
    }
    if (worker_) {
        if (worker_->finished()) {
            drain_and_destroy_finished_worker();
        } else {
            // Never join an uncompleted worker on the STA thread.
            worker_->abandon_uncompleted();
            worker_.reset();
        }
    }
}

bool StaffDesktopAdapter::dependencies_valid() const noexcept {
    return deps_.clock && deps_.desktop && deps_.input && deps_.capture_factory &&
           deps_.frame_sink && static_cast<bool>(deps_.owner_snapshot);
}

DualTime StaffDesktopAdapter::read_clock_raw() const {
    return deps_.clock ? deps_.clock->now() : DualTime{};
}

std::optional<DualTime> StaffDesktopAdapter::advance_clock(const DualTime& sample) noexcept {
    if (!sample.valid() || sample.monotonic_ms < last_monotonic_ms_) {
        return std::nullopt;
    }
    if (last_raw_wall_ms_ != 0 && sample.wall_ms < last_raw_wall_ms_) {
        // Raw UTC wall clock regressed.
        return std::nullopt;
    }
    std::uint64_t checked_wall = sample.wall_ms;
    if (last_monotonic_ms_ != 0) {
        const std::uint64_t delta_mono = sample.monotonic_ms - last_monotonic_ms_;
        if (delta_mono > std::numeric_limits<std::uint64_t>::max() - effective_wall_ms_) {
            return std::nullopt;
        }
        const std::uint64_t wall_floor = effective_wall_ms_ + delta_mono;
        if (checked_wall < wall_floor) {
            checked_wall = wall_floor;
        }
    }
    last_monotonic_ms_ = sample.monotonic_ms;
    last_raw_wall_ms_ = sample.wall_ms;
    effective_wall_ms_ = checked_wall;
    return DualTime{sample.monotonic_ms, checked_wall};
}

std::optional<DualTime> StaffDesktopAdapter::read_clock() {
    return advance_clock(read_clock_raw());
}

StaffDesktopAdapter::PinnedContext StaffDesktopAdapter::capture_pin() const noexcept {
    PinnedContext pin;
    pin.worker = worker_.get();
    pin.generation = generation_;
    pin.grant_sequence = active_grant_.sequence;
    pin.state_epoch = state_epoch_;
    pin.console_session = console_session_;
    if (screen_) {
        pin.screen = *screen_;
    }
    return pin;
}

bool StaffDesktopAdapter::state_matches_pin(const PinnedContext& pinned) const noexcept {
    return sharing_enabled_ &&
           state_ == AdapterState::active &&
           dependencies_valid() &&
           pinned.worker != nullptr &&
           worker_.get() == pinned.worker &&
           generation_ == pinned.generation &&
           state_epoch_ == pinned.state_epoch &&
           console_session_ == pinned.console_session &&
           screen_.has_value() &&
           same_screen(*screen_, pinned.screen);
}

bool StaffDesktopAdapter::has_reentrant_operation() const noexcept {
    return in_start_ || worker_creating_ > 0 || in_input_dispatch_ > 0 || in_release_ > 0 ||
           frame_flight_depth_ > 0 || result_processing_depth_ > 0 || pumping_;
}

bool StaffDesktopAdapter::can_reap_finished_worker() const noexcept {
    return worker_ && worker_->finished() && !in_start_ && worker_creating_ == 0 &&
           in_input_dispatch_ == 0 && in_release_ == 0 &&
           frame_flight_depth_ == 0 && result_processing_depth_ == 0 && !pumping_;
}

void StaffDesktopAdapter::adopt_rejected_worker(std::unique_ptr<CaptureBackend>& candidate) noexcept {
    if (!candidate) return;
    try {
        candidate->stop();
    } catch (...) {
    }
    if (!worker_) {
        try {
            if (worker_end_ == CaptureEnd::none) {
                const CaptureEnd recorded = candidate->terminal_reason();
                if (recorded != CaptureEnd::none) worker_end_ = recorded;
            }
        } catch (...) {
        }
        worker_ = std::move(candidate);
        worker_stopped_ = true;
        worker_joined_ = false;
        return;
    }
    try {
        if (candidate->finished()) {
            std::vector<std::uint8_t> residual;
            ZeroizeVectorGuard wipe_residual(residual);
            (void)candidate->take_result(residual);
            wipe_residual.wipe();
            candidate.reset();
        } else {
            candidate->abandon_uncompleted();
            candidate.reset();
        }
    } catch (...) {
        try {
            if (candidate) {
                candidate->abandon_uncompleted();
                candidate.reset();
            }
        } catch (...) {
            (void)candidate.release();
        }
    }
}

StartResult StaffDesktopAdapter::start(const StartConfig& config) {
    if (!dependencies_valid()) return StartResult::invalid_dependencies;
    if (has_reentrant_operation()) {
        return StartResult::invalid_state;
    }
    if (sharing_enabled_ || worker_ != nullptr || retained_buffer_.has_value() || !unclosed_buffers_.empty()) {
        return StartResult::invalid_state;
    }
    if (state_ == AdapterState::paused) {
        if (!settlement().drained()) return StartResult::invalid_state;
    } else if (state_ != AdapterState::idle) {
        return StartResult::invalid_state;
    }
    if (config.generation == 0 || config.generation <= generation_) {
        return StartResult::invalid_generation;
    }
    if (config.console_session == 0 || config.console_session == MAXDWORD) {
        return StartResult::invalid_session;
    }
    if (config.grant.sequence == 0 || !config.grant.deadline.valid()) {
        return StartResult::invalid_grant;
    }

    const AdapterState initial_state = state_;
    const std::uint64_t initial_generation = generation_;
    const std::uint64_t initial_epoch = state_epoch_;
    BoolGuard starting(in_start_);

    const auto start_state_unchanged = [&]() noexcept -> bool {
        if (state_ != initial_state || generation_ != initial_generation ||
            state_epoch_ != initial_epoch || sharing_enabled_ || worker_ != nullptr ||
            in_input_dispatch_ > 0 || in_release_ > 0 || frame_flight_depth_ > 0 ||
            result_processing_depth_ > 0 || pumping_ ||
            retained_buffer_.has_value() || !unclosed_buffers_.empty() ||
            in_flight_buffers_ > 0 || acquiring_buffer_) {
            return false;
        }
        if (initial_state == AdapterState::paused) {
            const bool release_ok =
                last_release_ == managed::Release::settled &&
                !owed_release_pending_ &&
                (!deps_.input || deps_.input->empty());
            const bool prior_worker_ok = worker_joined_ || !worker_stopped_;
            if (!release_ok || !prior_worker_ok) {
                return false;
            }
        }
        return true;
    };

    const auto pre_now = read_clock();
    if (!start_state_unchanged()) return StartResult::invalid_state;
    if (!pre_now) return StartResult::invalid_clock;

    const OwnerSnapshot pre_owner = deps_.owner_snapshot();
    if (!start_state_unchanged()) return StartResult::invalid_state;
    const StartValidation pre_valid = validate_start_snapshot(config, *pre_now, pre_owner);
    if (pre_valid.result != StartResult::started) return pre_valid.result;

    const bool desktop_ok = deps_.desktop->desktop_available(config.console_session);
    if (!start_state_unchanged()) return StartResult::invalid_state;
    if (!desktop_ok) return StartResult::denied_desktop;

    const auto primary = deps_.desktop->primary_screen();
    if (!start_state_unchanged()) return StartResult::invalid_state;
    if (!primary || !valid_screen(*primary)) return StartResult::denied_display;

    const bool unchanged_ok = deps_.desktop->screen_unchanged(*primary);
    if (!start_state_unchanged()) return StartResult::invalid_state;
    if (!unchanged_ok) return StartResult::denied_display;

    // Fresh nonpumping validation after all desktop checks, before creating the worker.
    const auto post_now = read_clock();
    if (!start_state_unchanged()) return StartResult::invalid_state;
    if (!post_now) return StartResult::invalid_clock;

    const OwnerSnapshot post_owner = deps_.owner_snapshot();
    if (!start_state_unchanged()) return StartResult::invalid_state;
    const StartValidation post_valid = validate_start_snapshot(config, *post_now, post_owner);
    if (post_valid.result != StartResult::started) return post_valid.result;

    std::unique_ptr<CaptureBackend> created;
    struct WorkerCreationGuard {
        StaffDesktopAdapter& self;
        std::unique_ptr<CaptureBackend>& pending;
        bool active = true;

        WorkerCreationGuard(StaffDesktopAdapter& adapter, std::unique_ptr<CaptureBackend>& slot) noexcept
            : self(adapter), pending(slot) {
            ++self.worker_creating_;
        }
        ~WorkerCreationGuard() {
            if (!active) return;
            self.adopt_rejected_worker(pending);
            active = false;
            --self.worker_creating_;
            try {
                if (self.worker_ && self.worker_->finished() && self.worker_creating_ == 0 &&
                    self.in_input_dispatch_ == 0 && self.in_release_ == 0 &&
                    self.frame_flight_depth_ == 0 && self.result_processing_depth_ == 0 && !self.pumping_) {
                    self.drain_and_destroy_finished_worker();
                }
            } catch (...) {
            }
            if (!self.sharing_enabled_ && self.state_ == AdapterState::paused && self.worker_ != nullptr) {
                self.state_ = AdapterState::pausing;
            }
            self.update_terminal_state();
        }
        void finish_abort() {
            if (!active) return;
            self.adopt_rejected_worker(pending);
            active = false;
            --self.worker_creating_;
            if (!self.sharing_enabled_ &&
                (self.state_ == AdapterState::stopping || self.state_ == AdapterState::pausing)) {
                self.invoke_disable_com_if_safe();
            }
            if (self.worker_ && self.worker_->finished() && self.worker_creating_ == 0 &&
                self.in_input_dispatch_ == 0 && self.in_release_ == 0 &&
                self.frame_flight_depth_ == 0 && self.result_processing_depth_ == 0 && !self.pumping_) {
                self.drain_and_destroy_finished_worker();
            }
            if (!self.sharing_enabled_ && self.state_ == AdapterState::paused && self.worker_ != nullptr) {
                self.state_ = AdapterState::pausing;
            }
            self.update_terminal_state();
        }
        void commit_published() noexcept {
            if (!active) return;
            active = false;
            --self.worker_creating_;
        }
        WorkerCreationGuard(const WorkerCreationGuard&) = delete;
        WorkerCreationGuard& operator=(const WorkerCreationGuard&) = delete;
    } creation_guard(*this, created);

    try {
        created = deps_.capture_factory->create(config.notify_window, config.notify_message, *primary,
                                                config.console_session, post_valid.worker_deadline.monotonic_ms);
    } catch (...) {
        created.reset();
    }
    if (!start_state_unchanged()) {
        creation_guard.finish_abort();
        return StartResult::invalid_state;
    }
    if (!created) {
        creation_guard.finish_abort();
        reason_ = StopReason::worker_start_failed;
        return StartResult::worker_start_failed;
    }

    // Final nonpumping state/clock/owner/worker validation before publishing the new generation.
    const auto final_now = read_clock();
    if (!start_state_unchanged()) {
        creation_guard.finish_abort();
        return StartResult::invalid_state;
    }
    if (!final_now) {
        creation_guard.finish_abort();
        return StartResult::invalid_clock;
    }
    const OwnerSnapshot final_owner = deps_.owner_snapshot();
    if (!start_state_unchanged()) {
        creation_guard.finish_abort();
        return StartResult::invalid_state;
    }
    const StartValidation final_valid = validate_start_snapshot(config, *final_now, final_owner);
    if (final_valid.result != StartResult::started) {
        creation_guard.finish_abort();
        return final_valid.result;
    }
    if (created->terminal_reason() != CaptureEnd::none || created->finished() ||
        !created->permitted(final_now->monotonic_ms)) {
        creation_guard.finish_abort();
        reason_ = StopReason::worker_start_failed;
        return StartResult::worker_start_failed;
    }
    if (final_valid.worker_deadline.monotonic_ms < post_valid.worker_deadline.monotonic_ms) {
        const bool tightened = created->renew(final_valid.worker_deadline.monotonic_ms, final_now->monotonic_ms);
        if (!start_state_unchanged()) {
            creation_guard.finish_abort();
            return StartResult::invalid_state;
        }
        if (!tightened || created->terminal_reason() != CaptureEnd::none || created->finished() ||
            !created->permitted(final_now->monotonic_ms)) {
            creation_guard.finish_abort();
            reason_ = StopReason::worker_start_failed;
            return StartResult::worker_start_failed;
        }
    }

    ++state_epoch_;
    generation_ = config.generation;
    console_session_ = config.console_session;
    screen_ = *primary;
    active_grant_ = Grant{config.grant.sequence, final_valid.grant_deadline};
    active_visibility_deadline_ = final_valid.visibility_deadline;
    worker_ = std::move(created);
    creation_guard.commit_published();
    pending_frame_.reset();
    next_frame_id_ = 1;
    last_issued_pixel_frame_id_ = 0;
    last_issued_pixel_grant_sequence_ = 0;
    reason_ = StopReason::none;
    worker_end_ = CaptureEnd::none;
    worker_stopped_ = false;
    worker_joined_ = false;
    com_disabled_for_generation_ = false;
    last_release_ = managed::Release::settled;
    owed_release_pending_ = false;
    missing_frame_ = false;
    missing_buffer_ = false;
    sharing_enabled_ = true;
    state_ = AdapterState::active;
    return StartResult::started;
}

StaffDesktopAdapter::AccessCheck StaffDesktopAdapter::check_state_clock_worker(const PinnedContext& pinned) {
    AccessCheck result;
    if (!state_matches_pin(pinned)) {
        result.status = CheckStatus::inactive;
        return result;
    }

    const DualTime sample = read_clock_raw();
    if (!state_matches_pin(pinned)) {
        result.status = CheckStatus::inactive;
        return result;
    }
    if (!sample.valid() || sample.monotonic_ms < last_monotonic_ms_) {
        result.status = CheckStatus::clock_invalid;
        return result;
    }

    const CaptureEnd end = worker_->terminal_reason();
    if (end != CaptureEnd::none) {
        result.status = CheckStatus::worker_failed;
        result.worker_end = end;
        return result;
    }
    if (worker_->finished()) {
        result.status = CheckStatus::worker_failed;
        result.worker_end = CaptureEnd::internal;
        return result;
    }
    if (!worker_->permitted(sample.monotonic_ms)) {
        result.status = CheckStatus::worker_failed;
        result.worker_end = CaptureEnd::deadline;
        return result;
    }

    const auto checked_now = advance_clock(sample);
    if (!checked_now) {
        result.status = CheckStatus::clock_invalid;
        return result;
    }
    result.now = *checked_now;
    result.status = CheckStatus::ok;
    return result;
}

StaffDesktopAdapter::AccessCheck StaffDesktopAdapter::check_nonpumping_state(
    const PinnedContext& pinned,
    const PendingFrame* pending,
    bool require_exact_grant,
    bool require_painted) {
    AccessCheck result = check_state_clock_worker(pinned);
    if (result.status != CheckStatus::ok) {
        return result;
    }

    result.owner = deps_.owner_snapshot();
    if (!state_matches_pin(pinned)) {
        result.status = CheckStatus::inactive;
        return result;
    }
    if (!result.owner.sharing_allowed) {
        result.status = CheckStatus::owner_stopped;
        return result;
    }
    if (result.owner.generation != generation_) {
        result.status = CheckStatus::generation_mismatch;
        return result;
    }
    if (!result.owner.stop_visible) {
        result.status = CheckStatus::stop_not_visible;
        return result;
    }
    if ((active_visibility_deadline_.any_set() && !active_visibility_deadline_.active(result.now)) ||
        (result.owner.visibility_deadline.any_set() && !result.owner.visibility_deadline.active(result.now))) {
        result.status = CheckStatus::stop_not_visible;
        return result;
    }
    if (!result.owner.consent_active || !result.owner.consent_deadline.active(result.now)) {
        result.status = CheckStatus::consent_lost;
        return result;
    }
    if (!active_grant_.deadline.active(result.now) || !result.owner.grant_deadline.active(result.now) ||
        (result.owner.session_cutoff.any_set() && !result.owner.session_cutoff.active(result.now))) {
        result.status = CheckStatus::grant_expired;
        return result;
    }

    if (pending != nullptr) {
        if (!pending_frame_.has_value() ||
            pending_frame_->generation != pending->generation ||
            pending_frame_->grant_sequence != pending->grant_sequence ||
            pending_frame_->original_cutoff != pending->original_cutoff) {
            result.status = CheckStatus::inactive;
            return result;
        }
        if (pending->generation != generation_ || pending->generation != result.owner.generation) {
            result.status = CheckStatus::generation_mismatch;
            return result;
        }
        // Renew or visibility refresh cannot extend a pending frame beyond its original cutoff.
        if (!pending->original_cutoff.active(result.now)) {
            result.status = CheckStatus::cutoff_expired;
            return result;
        }
        if (pending->grant_sequence != active_grant_.sequence ||
            pending->grant_sequence != result.owner.grant_sequence) {
            result.status = CheckStatus::crossed_grant;
            return result;
        }
    }

    if (require_exact_grant) {
        if (pinned.grant_sequence != 0 && active_grant_.sequence != pinned.grant_sequence) {
            result.status = CheckStatus::crossed_grant;
            return result;
        }
        if (result.owner.grant_sequence == 0 || result.owner.grant_sequence != active_grant_.sequence) {
            result.status = CheckStatus::crossed_grant;
            return result;
        }
    }

    if (require_painted && !painted_matches(result.owner)) {
        result.status = CheckStatus::not_painted;
        return result;
    }

    result.status = CheckStatus::ok;
    return result;
}

StaffDesktopAdapter::AccessCheck StaffDesktopAdapter::check_access(
    const PinnedContext& pinned,
    const PendingFrame* pending,
    bool require_exact_grant,
    bool require_painted) {
    AccessCheck pre = check_state_clock_worker(pinned);
    if (pre.status != CheckStatus::ok) {
        return pre;
    }

    const bool desktop_ok = deps_.desktop->desktop_available(pinned.console_session);
    if (!state_matches_pin(pinned)) {
        AccessCheck inactive;
        inactive.status = CheckStatus::inactive;
        return inactive;
    }
    if (!desktop_ok) {
        AccessCheck lost;
        lost.status = CheckStatus::desktop_unavailable;
        return lost;
    }

    const bool unchanged_ok = deps_.desktop->screen_unchanged(pinned.screen);
    if (!state_matches_pin(pinned)) {
        AccessCheck inactive;
        inactive.status = CheckStatus::inactive;
        return inactive;
    }
    if (!unchanged_ok) {
        AccessCheck changed;
        changed.status = CheckStatus::display_changed;
        return changed;
    }

    // Final fresh nonpumping validation strictly after all external desktop checks.
    return check_nonpumping_state(pinned, pending, require_exact_grant, require_painted);
}

bool StaffDesktopAdapter::renew(const Grant& next_grant) {
    if (!sharing_enabled_ || state_ != AdapterState::active || !worker_ || !screen_ || !dependencies_valid()) {
        return false;
    }
    if (has_reentrant_operation()) {
        return false;
    }

    const PinnedContext pinned = capture_pin();
    const AccessCheck access = check_access(pinned, nullptr, /*require_exact_grant=*/false, /*require_painted=*/false);
    switch (access.status) {
    case CheckStatus::ok:
        break;
    case CheckStatus::inactive:
        return false;
    case CheckStatus::clock_invalid:
        halt_internal(StopReason::clock_invalid, false, true);
        return false;
    case CheckStatus::worker_failed:
        worker_end_ = access.worker_end;
        halt_internal(stop_reason_for_capture_end(access.worker_end), false, true);
        return false;
    case CheckStatus::owner_stopped:
        halt_internal(StopReason::local_stop, false, true);
        return false;
    case CheckStatus::generation_mismatch:
        halt_internal(StopReason::generation_mismatch, false, true);
        return false;
    case CheckStatus::stop_not_visible:
        halt_internal(StopReason::stop_not_visible, false, true);
        return false;
    case CheckStatus::consent_lost:
        halt_internal(StopReason::consent_lost, false, true);
        return false;
    case CheckStatus::grant_expired:
        halt_internal(StopReason::grant_expired, false, true);
        return false;
    case CheckStatus::desktop_unavailable:
        halt_internal(StopReason::desktop_unavailable, false, true);
        return false;
    case CheckStatus::display_changed:
        halt_internal(StopReason::display_changed, false, true);
        return false;
    case CheckStatus::crossed_grant:
    case CheckStatus::cutoff_expired:
    case CheckStatus::not_painted:
        return false;
    }

    if (active_grant_.sequence != pinned.grant_sequence) {
        return false;
    }
    if (access.owner.grant_sequence == 0 || access.owner.grant_sequence < active_grant_.sequence) {
        halt_internal(StopReason::crossed_grant, false, true);
        return false;
    }

    // Grant renewal strictly requires the owner-approved exact next sequence.
    if (next_grant.sequence <= active_grant_.sequence) {
        return false;
    }
    if (active_grant_.sequence == std::numeric_limits<std::uint64_t>::max() ||
        next_grant.sequence != active_grant_.sequence + 1u) {
        return false;
    }
    if (access.owner.grant_sequence != next_grant.sequence) {
        return false;
    }
    if (!next_grant.deadline.active(access.now)) {
        halt_internal(StopReason::grant_expired, false, true);
        return false;
    }

    DualDeadline grant_base = tighten_deadline(next_grant.deadline, access.owner.grant_deadline);
    if (access.owner.session_cutoff.any_set()) {
        grant_base = tighten_deadline(grant_base, access.owner.session_cutoff);
    }
    const auto projected_grant = project_deadline(access.now, grant_base);
    if (!projected_grant) {
        halt_internal(StopReason::grant_expired, false, true);
        return false;
    }

    DualDeadline projected_vis{};
    if (access.owner.visibility_deadline.any_set()) {
        const auto vis = project_deadline(
            access.now, tighten_deadline(access.owner.visibility_deadline, *projected_grant));
        if (!vis) {
            halt_internal(StopReason::stop_not_visible, false, true);
            return false;
        }
        projected_vis = *vis;
    } else if (active_visibility_deadline_.any_set()) {
        const auto vis = project_deadline(
            access.now, tighten_deadline(active_visibility_deadline_, *projected_grant));
        if (!vis) {
            halt_internal(StopReason::stop_not_visible, false, true);
            return false;
        }
        projected_vis = *vis;
    }

    DualDeadline worker_base = tighten_deadline(*projected_grant, access.owner.consent_deadline);
    if (projected_vis.any_set()) {
        worker_base = tighten_deadline(worker_base, projected_vis);
    }
    const auto projected_worker = project_deadline(access.now, worker_base);
    if (!projected_worker) {
        halt_internal(StopReason::consent_lost, false, true);
        return false;
    }

    if (!worker_->renew(projected_worker->monotonic_ms, access.now.monotonic_ms)) {
        if (!state_matches_pin(pinned)) {
            return false;
        }
        const CaptureEnd recorded = worker_->terminal_reason();
        worker_end_ = recorded != CaptureEnd::none ? recorded : CaptureEnd::deadline;
        halt_internal(stop_reason_for_capture_end(worker_end_), false, true);
        return false;
    }
    if (!state_matches_pin(pinned) || active_grant_.sequence != pinned.grant_sequence) {
        return false;
    }

    active_grant_ = Grant{next_grant.sequence, *projected_grant};
    active_visibility_deadline_ = projected_vis;
    // pending_frame_ intentionally keeps its original grant_sequence and original_cutoff.
    return true;
}

bool StaffDesktopAdapter::refresh_visibility(std::uint64_t grant_sequence,
                                             const DualDeadline& visibility_deadline) {
    if (!sharing_enabled_ || state_ != AdapterState::active || !worker_ || !screen_ || !dependencies_valid()) {
        return false;
    }
    if (has_reentrant_operation()) {
        return false;
    }

    const PinnedContext pinned = capture_pin();
    const AccessCheck access = check_access(pinned, nullptr, /*require_exact_grant=*/true, /*require_painted=*/false);
    switch (access.status) {
    case CheckStatus::ok:
        break;
    case CheckStatus::inactive:
        return false;
    case CheckStatus::clock_invalid:
        halt_internal(StopReason::clock_invalid, false, true);
        return false;
    case CheckStatus::worker_failed:
        worker_end_ = access.worker_end;
        halt_internal(stop_reason_for_capture_end(access.worker_end), false, true);
        return false;
    case CheckStatus::owner_stopped:
        halt_internal(StopReason::local_stop, false, true);
        return false;
    case CheckStatus::generation_mismatch:
        halt_internal(StopReason::generation_mismatch, false, true);
        return false;
    case CheckStatus::stop_not_visible:
        halt_internal(StopReason::stop_not_visible, false, true);
        return false;
    case CheckStatus::consent_lost:
        halt_internal(StopReason::consent_lost, false, true);
        return false;
    case CheckStatus::grant_expired:
        halt_internal(StopReason::grant_expired, false, true);
        return false;
    case CheckStatus::desktop_unavailable:
        halt_internal(StopReason::desktop_unavailable, false, true);
        return false;
    case CheckStatus::display_changed:
        halt_internal(StopReason::display_changed, false, true);
        return false;
    case CheckStatus::crossed_grant:
    case CheckStatus::cutoff_expired:
        if (access.owner.grant_sequence == 0 || access.owner.grant_sequence < active_grant_.sequence) {
            halt_internal(StopReason::crossed_grant, false, true);
        }
        return false;
    case CheckStatus::not_painted:
        return false;
    }

    if (grant_sequence == 0 || grant_sequence != active_grant_.sequence ||
        access.owner.grant_sequence != active_grant_.sequence) {
        return false;
    }
    if (!visibility_deadline.active(access.now) || !access.owner.visibility_deadline.active(access.now)) {
        halt_internal(StopReason::stop_not_visible, false, true);
        return false;
    }

    // Verified same-grant visibility refresh: strictly clipped to the immutable transport grant,
    // session cutoff, owner visibility window, and consent deadline without extending pending_frame_.
    DualDeadline vis_base = tighten_deadline(visibility_deadline, access.owner.visibility_deadline);
    vis_base = tighten_deadline(vis_base, active_grant_.deadline);
    vis_base = tighten_deadline(vis_base, access.owner.grant_deadline);
    if (access.owner.session_cutoff.any_set()) {
        vis_base = tighten_deadline(vis_base, access.owner.session_cutoff);
    }
    const auto projected_vis = project_deadline(access.now, vis_base);
    if (!projected_vis) {
        halt_internal(StopReason::stop_not_visible, false, true);
        return false;
    }

    const auto projected_worker = project_deadline(
        access.now, tighten_deadline(*projected_vis, access.owner.consent_deadline));
    if (!projected_worker) {
        halt_internal(StopReason::consent_lost, false, true);
        return false;
    }

    if (!worker_->renew(projected_worker->monotonic_ms, access.now.monotonic_ms)) {
        if (!state_matches_pin(pinned)) {
            return false;
        }
        const CaptureEnd recorded = worker_->terminal_reason();
        worker_end_ = recorded != CaptureEnd::none ? recorded : CaptureEnd::deadline;
        halt_internal(stop_reason_for_capture_end(worker_end_), false, true);
        return false;
    }
    if (!state_matches_pin(pinned) || active_grant_.sequence != pinned.grant_sequence) {
        return false;
    }

    active_visibility_deadline_ = *projected_vis;
    return true;
}

FrameRequestResult StaffDesktopAdapter::request_frame() {
    if (!sharing_enabled_ || state_ != AdapterState::active) return FrameRequestResult::not_active;
    if (has_reentrant_operation()) {
        return FrameRequestResult::reentrant;
    }
    if (pending_frame_.has_value() || retained_buffer_.has_value()) {
        return FrameRequestResult::already_pending;
    }
    if (!worker_ || !screen_ || !dependencies_valid()) return FrameRequestResult::not_active;

    const PinnedContext pinned = capture_pin();
    const AccessCheck access = check_access(pinned, nullptr, /*require_exact_grant=*/true, /*require_painted=*/false);
    switch (access.status) {
    case CheckStatus::ok:
        break;
    case CheckStatus::inactive:
        return FrameRequestResult::not_active;
    case CheckStatus::clock_invalid:
        halt_internal(StopReason::clock_invalid, false, true);
        return FrameRequestResult::denied_clock;
    case CheckStatus::worker_failed:
        worker_end_ = access.worker_end;
        halt_internal(stop_reason_for_capture_end(access.worker_end), false, true);
        return FrameRequestResult::denied_worker;
    case CheckStatus::owner_stopped:
        halt_internal(StopReason::local_stop, false, true);
        return FrameRequestResult::denied_owner;
    case CheckStatus::generation_mismatch:
        halt_internal(StopReason::generation_mismatch, false, true);
        return FrameRequestResult::denied_generation;
    case CheckStatus::stop_not_visible:
        halt_internal(StopReason::stop_not_visible, false, true);
        return FrameRequestResult::denied_stop_visibility;
    case CheckStatus::consent_lost:
        halt_internal(StopReason::consent_lost, false, true);
        return FrameRequestResult::denied_consent;
    case CheckStatus::grant_expired:
        halt_internal(StopReason::grant_expired, false, true);
        return FrameRequestResult::denied_grant_expired;
    case CheckStatus::desktop_unavailable:
        halt_internal(StopReason::desktop_unavailable, false, true);
        return FrameRequestResult::denied_desktop;
    case CheckStatus::display_changed:
        halt_internal(StopReason::display_changed, false, true);
        return FrameRequestResult::denied_display;
    case CheckStatus::crossed_grant:
    case CheckStatus::cutoff_expired:
        if (access.owner.grant_sequence == 0 || access.owner.grant_sequence < active_grant_.sequence) {
            halt_internal(StopReason::crossed_grant, false, true);
        }
        return FrameRequestResult::denied_grant;
    case CheckStatus::not_painted:
        return FrameRequestResult::not_active;
    }

    if (pending_frame_.has_value() || retained_buffer_.has_value()) {
        return FrameRequestResult::already_pending;
    }

    DualDeadline cutoff = tighten_deadline(active_grant_.deadline, access.owner.grant_deadline);
    cutoff = tighten_deadline(cutoff, access.owner.consent_deadline);
    if (access.owner.session_cutoff.any_set()) {
        cutoff = tighten_deadline(cutoff, access.owner.session_cutoff);
    }
    if (active_visibility_deadline_.any_set()) {
        cutoff = tighten_deadline(cutoff, active_visibility_deadline_);
    }
    if (access.owner.visibility_deadline.any_set()) {
        cutoff = tighten_deadline(cutoff, access.owner.visibility_deadline);
    }
    const auto projected_cutoff = project_deadline(access.now, cutoff);
    if (!projected_cutoff) {
        halt_internal(StopReason::grant_expired, false, true);
        return FrameRequestResult::denied_grant_expired;
    }

    pending_frame_ = PendingFrame{generation_, active_grant_.sequence, *projected_cutoff};
    worker_->request_frame();
    return FrameRequestResult::requested;
}

CaptureHandleResult StaffDesktopAdapter::handle_capture() {
    if (!worker_) return CaptureHandleResult::no_worker;

    const CaptureBackend* const entry_worker = worker_.get();
    const std::uint64_t entry_generation = generation_;
    const std::uint64_t entry_epoch = state_epoch_;

    std::vector<std::uint8_t> raw_pixels;
    ResultProcessingGuard raw_guard(result_processing_depth_, raw_pixels);

    const CaptureWorker::Result result = worker_->take_result(raw_pixels);

    if (!sharing_enabled_ || state_ != AdapterState::active ||
        worker_.get() != entry_worker || generation_ != entry_generation || state_epoch_ != entry_epoch) {
        raw_guard.wipe_and_release();
        if (can_reap_finished_worker()) {
            drain_and_destroy_finished_worker();
            update_terminal_state();
        }
        return CaptureHandleResult::ignored_inactive;
    }

    const CaptureEnd end = worker_->terminal_reason();
    if (result == CaptureWorker::Result::failure || end != CaptureEnd::none || worker_->finished()) {
        raw_guard.wipe_and_release();
        if (pending_frame_.has_value()) {
            missing_frame_ = true;
            pending_frame_.reset();
        }
        worker_end_ = end != CaptureEnd::none ? end : CaptureEnd::internal;
        halt_internal(stop_reason_for_capture_end(worker_end_), false, true);
        return CaptureHandleResult::worker_failed;
    }

    if (result == CaptureWorker::Result::none) {
        return CaptureHandleResult::none;
    }

    if (!pending_frame_.has_value()) {
        raw_guard.wipe_and_release();
        return CaptureHandleResult::unexpected_result;
    }

    if (retained_buffer_.has_value() || !unclosed_buffers_.empty()) {
        raw_guard.wipe_and_release();
        missing_frame_ = true;
        pending_frame_.reset();
        halt_internal(StopReason::frame_delivery_failed, false, true);
        return CaptureHandleResult::delivery_failed;
    }

    const PinnedContext pinned = capture_pin();
    const PendingFrame pending = *pending_frame_;

    const auto map_failure = [this, &pinned](const AccessCheck& access, bool mark_missing_on_fatal) -> CaptureHandleResult {
        switch (access.status) {
        case CheckStatus::inactive:
            if (generation_ == pinned.generation && state_epoch_ == pinned.state_epoch) {
                pending_frame_.reset();
            }
            return CaptureHandleResult::ignored_inactive;
        case CheckStatus::clock_invalid:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::clock_invalid, false, true);
            return CaptureHandleResult::rejected_clock;
        case CheckStatus::worker_failed:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            worker_end_ = access.worker_end;
            halt_internal(stop_reason_for_capture_end(access.worker_end), false, true);
            return CaptureHandleResult::worker_failed;
        case CheckStatus::owner_stopped:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::local_stop, false, true);
            return CaptureHandleResult::rejected_owner;
        case CheckStatus::generation_mismatch:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::generation_mismatch, false, true);
            return CaptureHandleResult::rejected_generation;
        case CheckStatus::stop_not_visible:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::stop_not_visible, false, true);
            return CaptureHandleResult::rejected_stop_visibility;
        case CheckStatus::consent_lost:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::consent_lost, false, true);
            return CaptureHandleResult::rejected_consent;
        case CheckStatus::grant_expired:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::grant_expired, false, true);
            return CaptureHandleResult::rejected_grant_expired;
        case CheckStatus::desktop_unavailable:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::desktop_unavailable, false, true);
            return CaptureHandleResult::rejected_desktop;
        case CheckStatus::display_changed:
            if (mark_missing_on_fatal) missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::display_changed, false, true);
            return CaptureHandleResult::rejected_display;
        case CheckStatus::cutoff_expired:
            pending_frame_.reset();
            return CaptureHandleResult::rejected_cutoff_expired;
        case CheckStatus::crossed_grant:
            pending_frame_.reset();
            if (access.owner.grant_sequence == 0 || access.owner.grant_sequence < active_grant_.sequence) {
                if (mark_missing_on_fatal) missing_frame_ = true;
                halt_internal(StopReason::crossed_grant, false, true);
            }
            return CaptureHandleResult::rejected_crossed_grant;
        case CheckStatus::not_painted:
        case CheckStatus::ok:
            break;
        }
        return CaptureHandleResult::none;
    };

    // Checkpoint 2: Validate worker result (with fresh post-desktop nonpumping checks) before any work.
    const AccessCheck worker_access = check_access(pinned, &pending, /*require_exact_grant=*/true, /*require_painted=*/false);
    if (worker_access.status != CheckStatus::ok) {
        raw_guard.wipe_and_release();
        return map_failure(worker_access, true);
    }

    const std::uint32_t src_w = static_cast<std::uint32_t>(pinned.screen.width());
    const std::uint32_t src_h = static_cast<std::uint32_t>(pinned.screen.height());

    if (result == CaptureWorker::Result::idle) {
        // Static desktop: forward idle metadata without fabricating or buffering pixels.
        raw_guard.wipe_and_release();
        FrameMetadata meta{};
        meta.kind = FrameKind::idle;
        meta.generation = pending.generation;
        meta.grant_sequence = pending.grant_sequence;
        meta.frame_id = 0;
        meta.source_width = src_w;
        meta.source_height = src_h;
        meta.width = 0;
        meta.height = 0;
        meta.stride = 0;
        meta.byte_size = 0;
        meta.captured_monotonic_ms = worker_access.now.monotonic_ms;
        meta.captured_wall_ms = worker_access.now.wall_ms;
        meta.downscaled = false;

        if (!valid_frame_metadata(meta)) {
            missing_frame_ = true;
            pending_frame_.reset();
            halt_internal(StopReason::missing_frame, false, true);
            return CaptureHandleResult::missing_frame;
        }

        pending_frame_.reset();
        bool sent = false;
        {
            DepthGuard flight(frame_flight_depth_);
            sent = deps_.frame_sink->on_idle(meta);
        }
        if (!sent) {
            if (state_matches_pin(pinned)) {
                halt_internal(StopReason::frame_delivery_failed, false, true);
            }
            return CaptureHandleResult::delivery_failed;
        }
        return CaptureHandleResult::forwarded_idle;
    }

    // Result::pixels path.
    const std::uint64_t expected_src_bytes = pinned.screen.bytes();
    if (expected_src_bytes == 0 || expected_src_bytes > max_frame_bytes ||
        raw_pixels.size() != static_cast<std::size_t>(expected_src_bytes)) {
        raw_guard.wipe_and_release();
        missing_frame_ = true;
        pending_frame_.reset();
        halt_internal(StopReason::missing_frame, false, true);
        return CaptureHandleResult::missing_frame;
    }

    const auto dims = compute_output_dimensions(src_w, src_h);
    if (!dims) {
        raw_guard.wipe_and_release();
        missing_frame_ = true;
        pending_frame_.reset();
        halt_internal(StopReason::missing_frame, false, true);
        return CaptureHandleResult::missing_frame;
    }

    const std::uint64_t out_stride = std::uint64_t{dims->width} * 4ull;
    const std::uint64_t out_bytes = out_stride * std::uint64_t{dims->height};
    if (out_bytes == 0 || out_bytes > max_output_bytes) {
        raw_guard.wipe_and_release();
        missing_frame_ = true;
        pending_frame_.reset();
        halt_internal(StopReason::missing_frame, false, true);
        return CaptureHandleResult::missing_frame;
    }

    if (next_frame_id_ == std::numeric_limits<std::uint64_t>::max()) {
        raw_guard.wipe_and_release();
        missing_frame_ = true;
        pending_frame_.reset();
        halt_internal(StopReason::frame_delivery_failed, false, true);
        return CaptureHandleResult::delivery_failed;
    }

    FrameMetadata meta{};
    meta.kind = FrameKind::rgba;
    meta.generation = pending.generation;
    meta.grant_sequence = pending.grant_sequence;
    meta.frame_id = next_frame_id_;
    meta.source_width = src_w;
    meta.source_height = src_h;
    meta.width = dims->width;
    meta.height = dims->height;
    meta.stride = static_cast<std::uint32_t>(out_stride);
    meta.byte_size = static_cast<std::uint32_t>(out_bytes);
    meta.captured_monotonic_ms = worker_access.now.monotonic_ms;
    meta.captured_wall_ms = worker_access.now.wall_ms;
    meta.downscaled = dims->downscaled;

    if (!valid_frame_metadata(meta)) {
        raw_guard.wipe_and_release();
        missing_frame_ = true;
        pending_frame_.reset();
        halt_internal(StopReason::missing_frame, false, true);
        return CaptureHandleResult::missing_frame;
    }

    DepthGuard flight(frame_flight_depth_);

    std::optional<AcquiredBuffer> acquired;
    {
        BoolGuard acquiring(acquiring_buffer_);
        acquired = deps_.frame_sink->acquire_buffer(static_cast<std::size_t>(out_bytes));
        if (acquired && acquired->data && acquired->size >= static_cast<std::size_t>(out_bytes)) {
            ++in_flight_buffers_;
        }
    }

    if (!acquired || !acquired->data || acquired->size < static_cast<std::size_t>(out_bytes)) {
        raw_guard.wipe_and_release();
        if (acquired && acquired->data && acquired->size > 0) {
            secure_zero(acquired->data, acquired->size);
        }
        missing_buffer_ = true;
        missing_frame_ = true;
        if (generation_ == pinned.generation && state_epoch_ == pinned.state_epoch) {
            pending_frame_.reset();
        }
        halt_internal(StopReason::missing_buffer, false, true);
        if (acquired && (acquired->data != nullptr || acquired->token != 0)) {
            ++in_flight_buffers_;
            const bool closed_ok = deps_.frame_sink->close_buffer(*acquired);
            if (!closed_ok) {
                unclosed_buffers_.push_back(*acquired);
            }
            --in_flight_buffers_;
        }
        return CaptureHandleResult::missing_buffer;
    }

    bool committed = false;
    bool wiped = false;
    bool closed = false;
    bool close_succeeded = true;
    const auto wipe_buffer = [&] {
        if (wiped || committed) return;
        wiped = true;
        if (acquired->data && acquired->size > 0) {
            secure_zero(acquired->data, acquired->size);
        }
    };
    const auto close_buffer = [&]() -> bool {
        if (closed) return close_succeeded;
        closed = true;
        wipe_buffer();
        close_succeeded = deps_.frame_sink->close_buffer(*acquired);
        if (!close_succeeded) {
            unclosed_buffers_.push_back(*acquired);
        }
        --in_flight_buffers_;
        if (!close_succeeded) {
            halt_internal(StopReason::frame_delivery_failed, false, true);
        }
        return close_succeeded;
    };
    struct BufferCloseGuard {
        const decltype(close_buffer)& close;
        explicit BufferCloseGuard(const decltype(close_buffer)& fn) noexcept : close(fn) {}
        ~BufferCloseGuard() { (void)close(); }
        BufferCloseGuard(const BufferCloseGuard&) = delete;
        BufferCloseGuard& operator=(const BufferCloseGuard&) = delete;
    } close_guard(close_buffer);

    // Re-check directly before copying pixels (acquire_buffer may have triggered STA callbacks).
    const AccessCheck pre_copy = check_access(pinned, &pending, /*require_exact_grant=*/true, /*require_painted=*/false);
    if (pre_copy.status != CheckStatus::ok) {
        raw_guard.wipe_and_release();
        wipe_buffer();
        const auto outcome = map_failure(pre_copy, true);
        const bool closed_ok = close_buffer();
        if (!closed_ok && (outcome == CaptureHandleResult::rejected_cutoff_expired ||
                           outcome == CaptureHandleResult::rejected_crossed_grant)) {
            return CaptureHandleResult::delivery_failed;
        }
        return outcome;
    }

    const bool converted = downscale_rgba(raw_pixels.data(), src_w, src_h,
                                          acquired->data, dims->width, dims->height);
    // Zeroize raw worker pixels as soon as conversion completes.
    raw_guard.wipe_and_release();
    if (!converted) {
        wipe_buffer();
        missing_frame_ = true;
        pending_frame_.reset();
        halt_internal(StopReason::missing_frame, false, true);
        (void)close_buffer();
        return CaptureHandleResult::missing_frame;
    }

    // Checkpoint 3: Final pixel issue recheck directly before commit (with fresh post-desktop checks).
    const AccessCheck final_access = check_access(pinned, &pending, /*require_exact_grant=*/true, /*require_painted=*/false);
    if (final_access.status != CheckStatus::ok) {
        wipe_buffer();
        const auto outcome = map_failure(final_access, true);
        const bool closed_ok = close_buffer();
        if (!closed_ok && (outcome == CaptureHandleResult::rejected_cutoff_expired ||
                           outcome == CaptureHandleResult::rejected_crossed_grant)) {
            return CaptureHandleResult::delivery_failed;
        }
        return outcome;
    }

    pending_frame_.reset();
    const CommitResult commit = deps_.frame_sink->commit_frame(*acquired, meta);
    if (commit == CommitResult::failed) {
        wipe_buffer();
        if (state_matches_pin(pinned) || (generation_ == pinned.generation && !sharing_enabled_)) {
            missing_frame_ = true;
            halt_internal(StopReason::frame_delivery_failed, false, true);
        }
        (void)close_buffer();
        return CaptureHandleResult::delivery_failed;
    }

    committed = true;
    last_issued_pixel_frame_id_ = meta.frame_id;
    last_issued_pixel_grant_sequence_ = meta.grant_sequence;
    ++next_frame_id_;
    if (commit == CommitResult::committed_retained) {
        retained_buffer_ = RetainedBuffer{meta.generation, meta.frame_id};
    }
    if (!close_buffer()) {
        return CaptureHandleResult::delivery_failed;
    }
    return CaptureHandleResult::issued_pixels;
}

bool StaffDesktopAdapter::painted_matches(const OwnerSnapshot& owner) const noexcept {
    const PaintedFrameState& painted = owner.painted;
    if (painted.ack != FrameAck::painted) return false;
    if (!painted.encrypted_verified || !painted.live_matching) return false;
    if (painted.generation == 0 || painted.generation != generation_) return false;
    if (last_issued_pixel_frame_id_ == 0) return false;
    if (painted.frame_id == 0 || painted.frame_id > last_issued_pixel_frame_id_) return false;
    if (painted.grant_sequence == 0 || painted.grant_sequence > active_grant_.sequence) return false;
    if (painted.frame_id == last_issued_pixel_frame_id_ &&
        painted.grant_sequence != last_issued_pixel_grant_sequence_) {
        return false;
    }
    return true;
}

InputResult StaffDesktopAdapter::inject_input(const InputRequest& request) {
    if (request.packet.type == PacketType::release) {
        const auto result = release_input();
        switch (result) {
        case managed::Release::settled:
            return InputResult::released;
        case managed::Release::busy:
            return InputResult::release_busy;
        case managed::Release::desktop_lost:
            return InputResult::release_desktop_lost;
        case managed::Release::blocked:
            return InputResult::release_blocked;
        }
        return InputResult::release_blocked;
    }

    if (!valid_input_packet(request.packet)) {
        return InputResult::rejected_invalid_packet;
    }

    const bool is_up_release = managed::releases_input(request.packet);

    if (has_reentrant_operation()) {
        if (is_up_release) {
            const auto result = release_held_and_enforce();
            switch (result) {
            case managed::Release::settled:
                return InputResult::released;
            case managed::Release::busy:
                return InputResult::release_busy;
            case managed::Release::desktop_lost:
                return InputResult::release_desktop_lost;
            case managed::Release::blocked:
                return InputResult::release_blocked;
            }
            return InputResult::release_blocked;
        }
        return InputResult::rejected_reentrant;
    }

    if (!sharing_enabled_ || state_ != AdapterState::active || !worker_ || !screen_ || !dependencies_valid()) {
        if (is_up_release) {
            (void)release_held_and_enforce();
        }
        return InputResult::rejected_inactive;
    }

    const PinnedContext pinned = capture_pin();

    const auto map_input_failure = [this, is_up_release](const AccessCheck& access) -> InputResult {
        switch (access.status) {
        case CheckStatus::inactive:
            if (is_up_release) (void)release_held_and_enforce();
            return InputResult::rejected_inactive;
        case CheckStatus::clock_invalid:
            halt_internal(StopReason::clock_invalid, false, true);
            return InputResult::rejected_clock;
        case CheckStatus::worker_failed:
            worker_end_ = access.worker_end;
            halt_internal(stop_reason_for_capture_end(access.worker_end), false, true);
            return access.worker_end == CaptureEnd::deadline
                ? InputResult::rejected_grant_expired
                : InputResult::rejected_worker;
        case CheckStatus::owner_stopped:
            halt_internal(StopReason::local_stop, false, true);
            return InputResult::rejected_owner;
        case CheckStatus::generation_mismatch:
            halt_internal(StopReason::generation_mismatch, false, true);
            return InputResult::rejected_generation;
        case CheckStatus::stop_not_visible:
            halt_internal(StopReason::stop_not_visible, false, true);
            return InputResult::rejected_stop_visibility;
        case CheckStatus::consent_lost:
            halt_internal(StopReason::consent_lost, false, true);
            return InputResult::rejected_consent;
        case CheckStatus::grant_expired:
            halt_internal(StopReason::grant_expired, false, true);
            return InputResult::rejected_grant_expired;
        case CheckStatus::desktop_unavailable:
            halt_internal(StopReason::desktop_unavailable, false, true);
            return InputResult::rejected_desktop;
        case CheckStatus::display_changed:
            halt_internal(StopReason::display_changed, false, true);
            return InputResult::rejected_display;
        case CheckStatus::crossed_grant:
        case CheckStatus::cutoff_expired:
            if (access.owner.grant_sequence == 0 || access.owner.grant_sequence < active_grant_.sequence) {
                halt_internal(StopReason::crossed_grant, false, true);
            } else if (is_up_release) {
                (void)release_held_and_enforce();
            }
            return InputResult::rejected_crossed_grant;
        case CheckStatus::not_painted:
            if (is_up_release) (void)release_held_and_enforce();
            return InputResult::rejected_not_painted;
        case CheckStatus::ok:
            break;
        }
        return InputResult::rejected_inactive;
    };

    const AccessCheck access = check_access(pinned, nullptr, /*require_exact_grant=*/true, /*require_painted=*/false);
    if (access.status != CheckStatus::ok) {
        return map_input_failure(access);
    }

    if (request.generation != generation_) {
        if (is_up_release) (void)release_held_and_enforce();
        return InputResult::rejected_generation;
    }
    if (request.grant_sequence != active_grant_.sequence) {
        if (is_up_release) (void)release_held_and_enforce();
        return InputResult::rejected_crossed_grant;
    }
    if (!painted_matches(access.owner)) {
        if (is_up_release) (void)release_held_and_enforce();
        return InputResult::rejected_not_painted;
    }

    // Explicit desktop and primary mapping recheck directly before SendInput.
    const bool desktop_ok = deps_.desktop->desktop_available(pinned.console_session);
    if (!state_matches_pin(pinned)) {
        if (is_up_release) (void)release_held_and_enforce();
        return InputResult::rejected_inactive;
    }
    if (!desktop_ok) {
        halt_internal(StopReason::desktop_unavailable, false, true);
        return InputResult::rejected_desktop;
    }

    const bool unchanged_ok = deps_.desktop->screen_unchanged(pinned.screen);
    if (!state_matches_pin(pinned)) {
        if (is_up_release) (void)release_held_and_enforce();
        return InputResult::rejected_inactive;
    }
    if (!unchanged_ok) {
        halt_internal(StopReason::display_changed, false, true);
        return InputResult::rejected_display;
    }

    // Final fresh nonpumping validation strictly AFTER all desktop checks, immediately before dispatch.
    const AccessCheck final_access = check_nonpumping_state(
        pinned, nullptr, /*require_exact_grant=*/true, /*require_painted=*/true);
    if (final_access.status != CheckStatus::ok) {
        return map_input_failure(final_access);
    }
    if (request.generation != generation_) {
        if (is_up_release) (void)release_held_and_enforce();
        return InputResult::rejected_generation;
    }
    if (request.grant_sequence != active_grant_.sequence) {
        if (is_up_release) (void)release_held_and_enforce();
        return InputResult::rejected_crossed_grant;
    }

    bool dispatched = false;
    {
        DepthGuard dispatching(in_input_dispatch_);
        dispatched = release_guard_.inject(
            [this, &request, pinned_screen = pinned.screen] {
                return deps_.input->dispatch(request.packet, pinned_screen);
            },
            [this] { perform_owed_release(); });
    }

    if (!dispatched) {
        if (state_matches_pin(pinned)) {
            halt_internal(StopReason::input_failed, false, true);
        }
        return InputResult::dispatch_failed;
    }
    return InputResult::injected;
}

managed::Release StaffDesktopAdapter::release_held_now() {
    if (!deps_.input) {
        last_release_ = managed::Release::settled;
        owed_release_pending_ = false;
        return last_release_;
    }
    DepthGuard releasing(in_release_);
    const auto result = release_guard_.release(*deps_.input, [this] {
        return deps_.desktop && console_session_ != 0 && console_session_ != MAXDWORD &&
               deps_.desktop->desktop_available(console_session_);
    });
    last_release_ = result;
    owed_release_pending_ = (result == managed::Release::busy);
    return result;
}

managed::Release StaffDesktopAdapter::release_held_and_enforce() {
    const auto result = release_held_now();
    if (sharing_enabled_) {
        if (result == managed::Release::desktop_lost) {
            halt_internal(StopReason::desktop_unavailable, false, false);
        } else if (result == managed::Release::blocked) {
            halt_internal(StopReason::release_failed, false, false);
        }
    } else {
        update_terminal_state();
    }
    return result;
}

void StaffDesktopAdapter::perform_owed_release() {
    (void)release_held_and_enforce();
}

managed::Release StaffDesktopAdapter::release_input() {
    return release_held_and_enforce();
}

bool StaffDesktopAdapter::notify_buffer_released(std::uint64_t generation, std::uint64_t frame_id) {
    if (!retained_buffer_ ||
        retained_buffer_->generation != generation ||
        retained_buffer_->frame_id != frame_id) {
        return false;
    }
    retained_buffer_.reset();
    update_terminal_state();
    return true;
}

void StaffDesktopAdapter::invoke_disable_com_if_safe() {
    if (com_disabled_for_generation_ || !deps_.disable_com) return;
    if (worker_creating_ > 0 || in_input_dispatch_ > 0 || in_release_ > 0 ||
        frame_flight_depth_ > 0 || result_processing_depth_ > 0) {
        return;
    }
    com_disabled_for_generation_ = true;
    deps_.disable_com();
}

void StaffDesktopAdapter::retry_close_unclosed_buffers() {
    if (!deps_.frame_sink || unclosed_buffers_.empty()) return;
    if (worker_creating_ > 0 || in_input_dispatch_ > 0 || in_release_ > 0 ||
        frame_flight_depth_ > 0 || result_processing_depth_ > 0 || pumping_ || closing_unclosed_) {
        return;
    }
    BoolGuard closing(closing_unclosed_);
    std::size_t index = 0;
    while (index < unclosed_buffers_.size()) {
        const AcquiredBuffer buffer = unclosed_buffers_[index];
        const bool closed_ok = deps_.frame_sink->close_buffer(buffer);
        if (closed_ok) {
            if (index < unclosed_buffers_.size()) {
                unclosed_buffers_.erase(unclosed_buffers_.begin() + static_cast<std::ptrdiff_t>(index));
            }
        } else {
            ++index;
        }
    }
}

void StaffDesktopAdapter::halt_internal(StopReason reason, bool pause_mode, bool attempt_release) {
    // 1. Disable sharing before any COM call or message pumping and invalidate pinned epochs.
    ++state_epoch_;
    sharing_enabled_ = false;
    if (reason_ == StopReason::none && reason != StopReason::none) {
        reason_ = reason;
    }
    if (pause_mode) {
        if (state_ == AdapterState::idle || state_ == AdapterState::active ||
            (state_ == AdapterState::paused && (worker_creating_ > 0 || worker_ != nullptr))) {
            state_ = AdapterState::pausing;
        }
    } else {
        if (state_ != AdapterState::stopped) {
            state_ = AdapterState::stopping;
        }
    }
    if (pending_frame_.has_value()) {
        missing_frame_ = true;
        pending_frame_.reset();
    }

    // 2. Stop worker immediately (non-blocking).
    if (worker_) {
        if (worker_end_ == CaptureEnd::none) {
            const CaptureEnd recorded = worker_->terminal_reason();
            if (recorded != CaptureEnd::none) worker_end_ = recorded;
        }
        worker_->stop();
        worker_stopped_ = true;
        if (worker_end_ == CaptureEnd::none) {
            const CaptureEnd recorded = worker_->terminal_reason();
            if (recorded != CaptureEnd::none) worker_end_ = recorded;
        }
    }

    // 3. Release held keys/buttons immediately (or arm owed release if busy), no target switch.
    if (attempt_release) {
        (void)release_held_now();
    }

    // 4. Notify COM teardown hook strictly after sharing is disabled, worker stopped, and release attempted.
    invoke_disable_com_if_safe();

    // 5. Reap worker immediately only if already finished and not inside a nested callback.
    if (can_reap_finished_worker()) {
        drain_and_destroy_finished_worker();
    }
    update_terminal_state();
}

void StaffDesktopAdapter::drain_and_destroy_finished_worker() {
    if (!worker_ || !worker_->finished()) return;
    if (worker_end_ == CaptureEnd::none) {
        worker_end_ = worker_->terminal_reason();
    }
    std::vector<std::uint8_t> residual;
    ZeroizeVectorGuard wipe_residual(residual);
    (void)worker_->take_result(residual);
    wipe_residual.wipe();
    worker_.reset();
    worker_joined_ = true;
}

void StaffDesktopAdapter::pump_until_worker_finished() {
    if (!worker_ || worker_->finished()) return;
    if (worker_creating_ > 0 || in_input_dispatch_ > 0 || in_release_ > 0 ||
        frame_flight_depth_ > 0 || result_processing_depth_ > 0 || pumping_ || !deps_.pump) {
        return;
    }

    BoolGuard pump_guard(pumping_);
    const DualTime start = read_clock_raw();
    const std::uint64_t budget = deps_.stop_pump_budget_ms;
    const std::uint64_t budget_end = (start.monotonic_ms != 0 && budget != 0 &&
        budget <= std::numeric_limits<std::uint64_t>::max() - start.monotonic_ms)
        ? start.monotonic_ms + budget
        : std::numeric_limits<std::uint64_t>::max();

    for (std::uint32_t step = 0; step < deps_.max_stop_pump_steps && worker_ && !worker_->finished(); ++step) {
        if (budget != 0 && start.monotonic_ms != 0) {
            const DualTime current = read_clock_raw();
            if (current.monotonic_ms < start.monotonic_ms || current.monotonic_ms >= budget_end) break;
        }
        if (!deps_.pump()) break;
        if (worker_ && !worker_->finished()) {
            const auto current_settlement = settlement();
            if (!current_settlement.release_settled() && !owed_release_pending_) {
                (void)release_held_now();
            }
        }
    }
}

void StaffDesktopAdapter::update_terminal_state() noexcept {
    if (sharing_enabled_) return;
    if (state_ == AdapterState::pausing) {
        if (settlement().drained()) {
            state_ = AdapterState::paused;
        }
    } else if (state_ == AdapterState::stopping) {
        if (settlement().drained()) {
            state_ = AdapterState::stopped;
        }
    }
}

Settlement StaffDesktopAdapter::finalize_stop_or_pause(bool pause_mode, StopReason reason) {
    halt_internal(reason, pause_mode, true);
    pump_until_worker_finished();
    if (can_reap_finished_worker()) {
        drain_and_destroy_finished_worker();
    }
    if (in_input_dispatch_ == 0 && in_release_ == 0) {
        const auto current_settlement = settlement();
        if (!current_settlement.release_settled()) {
            (void)release_held_now();
        }
        invoke_disable_com_if_safe();
    }
    retry_close_unclosed_buffers();
    update_terminal_state();
    return settlement();
}

Settlement StaffDesktopAdapter::pause() {
    return finalize_stop_or_pause(true, StopReason::paused);
}

Settlement StaffDesktopAdapter::stop(StopReason reason) {
    if (reason == StopReason::none) reason = StopReason::local_stop;
    return finalize_stop_or_pause(false, reason);
}

Settlement StaffDesktopAdapter::settle() {
    if (sharing_enabled_) return settlement();
    if (state_ == AdapterState::idle) {
        if (!worker_ || worker_creating_ > 0) return settlement();
        pump_until_worker_finished();
        if (can_reap_finished_worker()) {
            drain_and_destroy_finished_worker();
        }
        return settlement();
    }
    if (in_input_dispatch_ == 0 && in_release_ == 0) {
        invoke_disable_com_if_safe();
        if (!settlement().release_settled()) {
            (void)release_held_now();
        }
    }
    pump_until_worker_finished();
    if (can_reap_finished_worker()) {
        drain_and_destroy_finished_worker();
    }
    if (in_input_dispatch_ == 0 && in_release_ == 0 && !settlement().release_settled()) {
        (void)release_held_now();
    }
    retry_close_unclosed_buffers();
    update_terminal_state();
    return settlement();
}

Settlement StaffDesktopAdapter::settlement() const noexcept {
    Settlement out;
    out.sharing_disabled = !sharing_enabled_;
    const bool creating = worker_creating_ > 0;
    out.worker_stopped = !creating && (!worker_ || worker_stopped_);
    out.worker_finished = !creating && (!worker_ || worker_->finished());
    out.worker_joined = !creating && !worker_ && (worker_joined_ || !worker_stopped_);
    out.worker_blocked = !creating && worker_ && worker_stopped_ && !worker_->finished();
    out.release = last_release_;
    out.held_input_remaining = deps_.input && !deps_.input->empty();
    out.owed_release_pending = owed_release_pending_;
    out.missing_frame = missing_frame_;
    out.missing_buffer = missing_buffer_;
    const std::uint32_t retained = retained_buffer_.has_value() ? 1u : 0u;
    const auto unclosed = static_cast<std::uint32_t>(
        std::min<std::size_t>(unclosed_buffers_.size(), std::numeric_limits<std::uint32_t>::max()));
    const std::uint64_t active_buffers = std::max<std::uint64_t>(
        std::uint64_t{in_flight_buffers_} + std::uint64_t{acquiring_buffer_ ? 1u : 0u},
        std::uint64_t{result_processing_depth_});
    const std::uint64_t total =
        active_buffers +
        std::uint64_t{retained} +
        std::uint64_t{unclosed};
    out.outstanding_buffers = static_cast<std::uint32_t>(
        std::min<std::uint64_t>(total, std::numeric_limits<std::uint32_t>::max()));
    out.buffer_outstanding = out.outstanding_buffers != 0;
    out.reason = reason_;
    out.worker_end = worker_end_;
    return out;
}

} // namespace frontera::staff_desktop
