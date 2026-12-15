#include "staff_panel_link.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace {

using namespace frontera::staff_panel;
namespace fg = frontera::tunnel_foreground;
namespace media = frontera::staff_media;

constexpr std::string_view kAttempt = "11111111111111111111111111111111";
constexpr std::string_view kOtherAttempt = "11111111111111111111111111111112";
constexpr std::string_view kRendezvous = "22222222222222222222222222222222";
constexpr std::string_view kRun = "33333333333333333333333333333333";
constexpr std::string_view kOtherRun = "33333333333333333333333333333334";
constexpr std::string_view kBeginNonce = "44444444444444444444444444444444";
constexpr std::string_view kOtherBeginNonce = "44444444444444444444444444444445";
constexpr std::string_view kKxKey = "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY";
constexpr std::string_view kSignKey = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
constexpr Time kEpochUnix = 1'700'000'000'000;
constexpr std::uint32_t kHelperProcess = 4242;
constexpr std::uint32_t kConsoleSession = 5;

int g_checks = 0;

void check(bool condition, std::string_view message) {
    if (!condition) {
        throw std::runtime_error(std::string("staff_panel_link test failed: ") + std::string(message));
    }
    ++g_checks;
}

std::string make_nonce(unsigned id) {
    constexpr std::string_view hex = "0123456789abcdef";
    std::string out(32, '0');
    out[0] = 'a';
    for (std::size_t idx = out.size(); id != 0 && idx > 1; --idx, id >>= 4) {
        out[idx - 1] = hex[id & 0xFu];
    }
    return out;
}

std::string make_begin_wire(
    std::string_view begin_nonce,
    std::string_view attempt,
    Time expires_unix) {
    const std::string payload =
        "HOST " + std::string(attempt)
        + " AQEBAQEBAQEBAQEBAQEBAQ"
        + " AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
        + " AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM "
        + std::to_string(expires_unix)
        + " https://127.0.0.1:19443 wss://127.0.0.1:18443"
        + " BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"
        + " BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU";
    const auto wire = fg::encode(fg::Kind::begin, begin_nonce, payload);
    check(!wire.empty(), "test BEGIN wire encodes canonically");
    return wire;
}

std::string make_stage_wire(
    std::string_view attempt,
    std::string_view run,
    std::string_view begin_nonce,
    Time snapshot,
    Clocks observed,
    Time begin_ms = 1'500) {
    std::string wire = "FRONTERA-MEDIA-2 STAGE ";
    wire.append(attempt).push_back(' ');
    wire.append(run).push_back(' ');
    wire.append(begin_nonce).push_back(' ');
    wire.append(std::to_string(snapshot)).push_back(' ');
    wire.append(std::to_string(observed.mono)).push_back(' ');
    wire.append(std::to_string(observed.unix_ms)).push_back(' ');
    wire.append("10000 15000 30000 60000 2000 8000 ");
    wire.append(std::to_string(begin_ms)).push_back('\n');
    return wire;
}

std::string make_active_wire(
    std::string_view attempt,
    std::string_view run,
    std::string_view begin_nonce,
    Time snapshot,
    Clocks observed,
    Time grant_seq = 0,
    Time transport_ms = 0,
    Time transport_unix = 0) {
    const Time join_ms = grant_seq == 0 ? 8'000 : 0;
    std::string wire = "FRONTERA-MEDIA-2 ACTIVE ";
    wire.append(attempt).push_back(' ');
    wire.append(run).push_back(' ');
    wire.append(begin_nonce).push_back(' ');
    wire.append(std::to_string(snapshot)).push_back(' ');
    wire.append(std::to_string(observed.mono)).push_back(' ');
    wire.append(std::to_string(observed.unix_ms)).push_back(' ');
    wire.append("10000 15000 30000 60000 2000 ");
    wire.append(std::to_string(join_ms)).push_back(' ');
    wire.append(std::to_string(grant_seq)).push_back(' ');
    wire.append(std::to_string(transport_ms)).push_back(' ');
    wire.append(std::to_string(transport_unix)).push_back('\n');
    return wire;
}

std::string make_revoke_wire(
    std::string_view attempt,
    std::string_view run,
    std::string_view begin_nonce) {
    std::string wire = "FRONTERA-MEDIA-2 REVOKE ";
    wire.append(attempt).push_back(' ');
    wire.append(run).push_back(' ');
    wire.append(begin_nonce).push_back('\n');
    return wire;
}

struct FakeReadChunk {
    Transport::ReadStatus status = Transport::ReadStatus::data;
    std::string data;
};

struct FakeWritePolicy {
    enum class Mode {
        complete_now,
        partial_now,
        partial_on_release,
        stall_until_cancel_or_release,
        broken_now,
        error_now,
    };

    Mode mode = Mode::complete_now;
    std::size_t partial_bytes = 8;
    Transport::WriteStatus cancel_status = Transport::WriteStatus::partial_or_ambiguous;
};

struct FakeTransportState {
    std::mutex mutex;
    std::condition_variable cv;

    Clocks clock{1'000, kEpochUnix + 1'000};
    bool clock_missing = false;
    bool advance_clock_on_timeout = false;
    bool waiting_for_io = false;
    Time connect_delay_ms = 5;
    bool connect_ok = true;
    bool connect_trust_failed = false;

    frontera::foreground::PipePeer initial_service{700, 0};
    frontera::foreground::PipePeer current_service{700, 0};
    std::uint32_t console_session = kConsoleSession;
    std::size_t peer_checks = 0;

    bool pause_next_peer_verify = false;
    bool peer_verify_paused = false;
    bool resume_peer_verify = false;
    Time peer_verify_advance_mono = 0;
    Time peer_verify_advance_unix = 0;
    bool peer_verify_advance_once = true;

    bool wake_signaled = false;
    bool last_wait_was_woke = false;
    std::uint32_t last_wait_timeout_ms = 0;
    std::size_t wait_io_calls = 0;
    std::size_t wait_io_timeouts = 0;

    bool closed = false;
    std::size_t close_and_drain_calls = 0;
    bool block_close_and_drain = false;
    bool close_and_drain_entered = false;
    bool release_close_and_drain = false;
    bool close_and_drain_exited = false;
    bool transport_destroyed = false;

    bool read_pending = false;
    bool read_canceled = false;
    char* read_buffer = nullptr;
    std::size_t read_capacity = 0;
    std::deque<FakeReadChunk> read_queue;

    bool write_pending = false;
    bool write_ready = false;
    bool write_canceled = false;
    std::string active_write_bytes;
    FakeWritePolicy active_write_policy{};
    std::deque<FakeWritePolicy> write_policies;
    std::vector<std::string> write_attempts;
    std::vector<std::string> completed_writes;

    Clocks current_clock() {
        std::lock_guard lock(mutex);
        return clock;
    }

    void advance_clock(Time delta_ms) {
        {
            std::lock_guard lock(mutex);
            clock.mono += delta_ms;
            clock.unix_ms += delta_ms;
            wake_signaled = true;
        }
        cv.notify_all();
    }

    void advance_clock_silent(Time delta_ms) {
        std::lock_guard lock(mutex);
        clock.mono += delta_ms;
        clock.unix_ms += delta_ms;
    }

    void set_clock_silent(Clocks next) {
        std::lock_guard lock(mutex);
        clock = next;
    }

    void push_bytes(std::string bytes) {
        {
            std::lock_guard lock(mutex);
            read_queue.push_back(FakeReadChunk{Transport::ReadStatus::data, std::move(bytes)});
        }
        cv.notify_all();
    }

    void push_fragmented(std::string_view wire, std::size_t step = 1) {
        std::lock_guard lock(mutex);
        for (std::size_t pos = 0; pos < wire.size(); pos += step) {
            const std::size_t count = std::min(step, wire.size() - pos);
            read_queue.push_back(FakeReadChunk{
                Transport::ReadStatus::data,
                std::string(wire.substr(pos, count)),
            });
        }
        cv.notify_all();
    }

    void push_eof() {
        {
            std::lock_guard lock(mutex);
            read_queue.push_back(FakeReadChunk{Transport::ReadStatus::eof, {}});
        }
        cv.notify_all();
    }

    void queue_write_policy(FakeWritePolicy policy) {
        std::lock_guard lock(mutex);
        write_policies.push_back(policy);
    }

    void release_stalled_write() {
        {
            std::lock_guard lock(mutex);
            if (write_pending) {
                write_ready = true;
            }
        }
        cv.notify_all();
    }

    void advance_and_release_stalled_write(Time delta_ms) {
        {
            std::lock_guard lock(mutex);
            clock.mono += delta_ms;
            clock.unix_ms += delta_ms;
            if (write_pending) {
                write_ready = true;
            }
        }
        cv.notify_all();
    }

    void push_bytes_and_release_stalled_write(std::string bytes) {
        {
            std::lock_guard lock(mutex);
            read_queue.push_back(FakeReadChunk{Transport::ReadStatus::data, std::move(bytes)});
            if (write_pending) {
                write_ready = true;
            }
        }
        cv.notify_all();
    }

    void arm_pause_next_peer_verify() {
        std::lock_guard lock(mutex);
        pause_next_peer_verify = true;
        peer_verify_paused = false;
        resume_peer_verify = false;
    }

    void unpause_peer_verify() {
        {
            std::lock_guard lock(mutex);
            resume_peer_verify = true;
        }
        cv.notify_all();
    }

    void set_peer_verify_clock_delta(Time mono_delta, Time unix_delta, bool once = true) {
        std::lock_guard lock(mutex);
        peer_verify_advance_mono = mono_delta;
        peer_verify_advance_unix = unix_delta;
        peer_verify_advance_once = once;
    }

    void set_service_peer(frontera::foreground::PipePeer peer) {
        std::lock_guard lock(mutex);
        current_service = peer;
    }

    void set_console_session(std::uint32_t session) {
        std::lock_guard lock(mutex);
        console_session = session;
    }

    template <class Pred>
    bool wait_until(Pred&& pred) {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, std::chrono::seconds(5), std::forward<Pred>(pred));
    }
};

class FakeTransport final : public Transport {
public:
    explicit FakeTransport(std::shared_ptr<FakeTransportState> state)
        : state_(std::move(state)) {}

    ~FakeTransport() override {
        {
            std::lock_guard lock(state_->mutex);
            state_->transport_destroyed = true;
        }
        state_->cv.notify_all();
    }

    std::optional<Clocks> now() override {
        std::lock_guard lock(state_->mutex);
        if (state_->clock_missing) {
            return std::nullopt;
        }
        return state_->clock;
    }

    ConnectResult connect_and_verify(
        std::string_view rendezvous,
        std::uint32_t expected_session,
        Time dispatched_at,
        const std::atomic<bool>& stop_requested) override {
        std::lock_guard lock(state_->mutex);
        if (stop_requested.load(std::memory_order_acquire)
            || !fg::nonce_valid(rendezvous)
            || expected_session == 0
            || expected_session == MAXDWORD) {
            return {};
        }
        if (!state_->connect_ok) {
            return ConnectResult{false, state_->connect_trust_failed, {}, {}, {}};
        }
        if (state_->console_session != expected_session
            || !frontera::tunnel_panel::same_service(state_->initial_service, state_->current_service)) {
            return ConnectResult{false, true, {}, {}, {}};
        }
        const Clocks connected = state_->clock;
        state_->clock.mono += state_->connect_delay_ms;
        state_->clock.unix_ms += state_->connect_delay_ms;
        const Clocks authenticated = state_->clock;
        if (authenticated.mono <= dispatched_at) {
            return {};
        }
        return ConnectResult{
            true,
            false,
            connected,
            authenticated,
            PeerSnapshot{state_->current_service, state_->console_session},
        };
    }

    std::optional<PeerSnapshot> verify_peer_and_console(std::uint32_t expected_session) override {
        std::unique_lock lock(state_->mutex);
        if (state_->pause_next_peer_verify) {
            state_->pause_next_peer_verify = false;
            state_->peer_verify_paused = true;
            state_->cv.notify_all();
            state_->cv.wait(lock, [&] { return state_->resume_peer_verify; });
            state_->peer_verify_paused = false;
            state_->resume_peer_verify = false;
        }
        if (state_->peer_verify_advance_mono != 0 || state_->peer_verify_advance_unix != 0) {
            state_->clock.mono += state_->peer_verify_advance_mono;
            state_->clock.unix_ms += state_->peer_verify_advance_unix;
            if (state_->peer_verify_advance_once) {
                state_->peer_verify_advance_mono = 0;
                state_->peer_verify_advance_unix = 0;
            }
        }
        ++state_->peer_checks;
        state_->cv.notify_all();
        if (state_->closed || expected_session == 0 || expected_session == MAXDWORD) {
            return std::nullopt;
        }
        if (state_->console_session != expected_session
            || !frontera::tunnel_panel::same_service(state_->initial_service, state_->current_service)) {
            return std::nullopt;
        }
        return PeerSnapshot{state_->current_service, state_->console_session};
    }

    bool start_read(char* buffer, std::size_t capacity) override {
        std::lock_guard lock(state_->mutex);
        if (state_->closed || state_->read_pending || buffer == nullptr || capacity == 0 || capacity > max_wire_bytes) {
            return false;
        }
        state_->read_pending = true;
        state_->read_canceled = false;
        state_->read_buffer = buffer;
        state_->read_capacity = capacity;
        state_->cv.notify_all();
        return true;
    }

    bool read_pending() const override {
        std::lock_guard lock(state_->mutex);
        return state_->read_pending;
    }

    bool read_ready() const override {
        std::lock_guard lock(state_->mutex);
        return state_->read_pending && (state_->read_canceled || !state_->read_queue.empty());
    }

    ReadCompletion finish_read() override {
        std::lock_guard lock(state_->mutex);
        if (!state_->read_pending) {
            return {ReadStatus::error, 0};
        }
        state_->read_pending = false;
        if (state_->read_canceled) {
            state_->read_canceled = false;
            return {ReadStatus::canceled, 0};
        }
        if (state_->read_queue.empty()) {
            return {ReadStatus::error, 0};
        }
        auto& front = state_->read_queue.front();
        if (front.status != ReadStatus::data) {
            const auto status = front.status;
            state_->read_queue.pop_front();
            state_->cv.notify_all();
            return {status, 0};
        }
        const std::size_t count = std::min(front.data.size(), state_->read_capacity);
        std::copy_n(front.data.data(), count, state_->read_buffer);
        if (count == front.data.size()) {
            state_->read_queue.pop_front();
        } else {
            front.data.erase(0, count);
        }
        state_->cv.notify_all();
        return {ReadStatus::data, count};
    }

    void cancel_read() override {
        std::lock_guard lock(state_->mutex);
        if (state_->read_pending) {
            state_->read_canceled = true;
            state_->cv.notify_all();
        }
    }

    bool start_write(const char* buffer, std::size_t size) override {
        std::lock_guard lock(state_->mutex);
        if (state_->closed || state_->write_pending || buffer == nullptr || size == 0 || size > max_wire_bytes) {
            return false;
        }
        state_->write_pending = true;
        state_->write_canceled = false;
        state_->active_write_bytes.assign(buffer, size);
        state_->write_attempts.push_back(state_->active_write_bytes);
        if (!state_->write_policies.empty()) {
            state_->active_write_policy = state_->write_policies.front();
            state_->write_policies.pop_front();
        } else {
            state_->active_write_policy = FakeWritePolicy{};
        }
        state_->write_ready =
            state_->active_write_policy.mode != FakeWritePolicy::Mode::stall_until_cancel_or_release
            && state_->active_write_policy.mode != FakeWritePolicy::Mode::partial_on_release;
        state_->cv.notify_all();
        return true;
    }

    bool write_pending() const override {
        std::lock_guard lock(state_->mutex);
        return state_->write_pending;
    }

    bool write_ready() const override {
        std::lock_guard lock(state_->mutex);
        return state_->write_pending && state_->write_ready;
    }

    WriteCompletion finish_write() override {
        std::lock_guard lock(state_->mutex);
        if (!state_->write_pending) {
            return {WriteStatus::error, 0};
        }
        state_->write_pending = false;
        state_->write_ready = false;
        const bool canceled = state_->write_canceled;
        state_->write_canceled = false;
        const FakeWritePolicy policy = state_->active_write_policy;
        const std::string bytes = std::move(state_->active_write_bytes);
        state_->active_write_bytes.clear();

        WriteCompletion out{};
        switch (policy.mode) {
            case FakeWritePolicy::Mode::complete_now:
                out.status = WriteStatus::completed;
                out.bytes = bytes.size();
                break;
            case FakeWritePolicy::Mode::partial_on_release:
            case FakeWritePolicy::Mode::partial_now: {
                const std::size_t max_partial = bytes.size() > 1 ? bytes.size() - 1 : 0;
                out.status = WriteStatus::partial_or_ambiguous;
                out.bytes = std::min(policy.partial_bytes, max_partial);
                break;
            }
            case FakeWritePolicy::Mode::stall_until_cancel_or_release:
                if (canceled) {
                    out.status = policy.cancel_status;
                    out.bytes = policy.cancel_status == WriteStatus::completed ? bytes.size() : 0;
                } else {
                    out.status = WriteStatus::completed;
                    out.bytes = bytes.size();
                }
                break;
            case FakeWritePolicy::Mode::broken_now:
                out.status = WriteStatus::broken;
                break;
            case FakeWritePolicy::Mode::error_now:
                out.status = WriteStatus::error;
                break;
        }

        if (out.status == WriteStatus::completed) {
            state_->completed_writes.push_back(bytes);
        }
        state_->cv.notify_all();
        return out;
    }

    void cancel_write() override {
        std::lock_guard lock(state_->mutex);
        if (state_->write_pending) {
            state_->write_canceled = true;
            state_->write_ready = true;
            state_->cv.notify_all();
        }
    }

    void signal_wake() override {
        {
            std::lock_guard lock(state_->mutex);
            state_->wake_signaled = true;
        }
        state_->cv.notify_all();
    }

    IoWaitResult wait_io(std::uint32_t timeout_ms) override {
        std::unique_lock lock(state_->mutex);
        state_->last_wait_timeout_ms = timeout_ms;
        ++state_->wait_io_calls;
        state_->cv.notify_all();

        const auto has_ready = [&] {
            return state_->closed
                || state_->wake_signaled
                || (state_->write_pending && state_->write_ready)
                || (state_->read_pending && (state_->read_canceled || !state_->read_queue.empty()));
        };
        state_->waiting_for_io = true;
        const bool ready = state_->cv.wait_for(
            lock,
            std::chrono::milliseconds(timeout_ms),
            has_ready);
        state_->waiting_for_io = false;
        if (!ready) {
            state_->last_wait_was_woke = false;
            ++state_->wait_io_timeouts;
            if (state_->advance_clock_on_timeout) {
                const Time step = static_cast<Time>(timeout_ms);
                state_->clock.mono += step;
                state_->clock.unix_ms += step;
            }
            state_->cv.notify_all();
            return IoWaitResult::timeout;
        }

        const bool can_write = state_->write_pending && state_->write_ready;
        const bool can_read = state_->read_pending && (state_->read_canceled || !state_->read_queue.empty());
        if (state_->last_wait_was_woke) {
            if (can_write) {
                state_->last_wait_was_woke = false;
                return IoWaitResult::write_ready;
            }
            if (can_read) {
                state_->last_wait_was_woke = false;
                return IoWaitResult::read_ready;
            }
            if (state_->wake_signaled) {
                state_->wake_signaled = false;
                state_->last_wait_was_woke = true;
                return IoWaitResult::woke;
            }
            if (state_->closed) {
                state_->last_wait_was_woke = false;
                return IoWaitResult::woke;
            }
        } else {
            if (state_->wake_signaled) {
                state_->wake_signaled = false;
                state_->last_wait_was_woke = true;
                return IoWaitResult::woke;
            }
            if (state_->closed) {
                state_->last_wait_was_woke = false;
                return IoWaitResult::woke;
            }
            if (can_write) {
                state_->last_wait_was_woke = false;
                return IoWaitResult::write_ready;
            }
            if (can_read) {
                state_->last_wait_was_woke = false;
                return IoWaitResult::read_ready;
            }
        }
        state_->last_wait_was_woke = false;
        return IoWaitResult::timeout;
    }

    void close_and_drain() override {
        std::unique_lock lock(state_->mutex);
        ++state_->close_and_drain_calls;
        if (state_->block_close_and_drain) {
            state_->close_and_drain_entered = true;
            state_->cv.notify_all();
            state_->cv.wait(lock, [&] { return state_->release_close_and_drain; });
        }
        state_->closed = true;
        state_->read_pending = false;
        state_->write_pending = false;
        state_->write_ready = false;
        state_->close_and_drain_exited = true;
        state_->cv.notify_all();
    }

private:
    std::shared_ptr<FakeTransportState> state_;
};

struct WakeRecorder {
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<std::pair<std::uint64_t, WakeKind>> history;

    WakeCallback callback() {
        return [this](std::uint64_t gen, WakeKind kind) {
            {
                std::lock_guard lock(mutex);
                history.emplace_back(gen, kind);
            }
            cv.notify_all();
        };
    }

    std::size_t count() {
        std::lock_guard lock(mutex);
        return history.size();
    }

    bool has_priority(std::uint64_t gen) {
        // The I/O thread publishes the stop latch before invoking the wake callback.
        return wait_until([&] {
            return std::any_of(history.begin(), history.end(), [gen](const auto& item) {
                return item.first == gen && item.second == WakeKind::priority;
            });
        });
    }

    template <class Pred>
    bool wait_until(Pred&& pred) {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, std::chrono::seconds(5), std::forward<Pred>(pred));
    }
};

struct Harness {
    std::shared_ptr<FakeTransportState> transport = std::make_shared<FakeTransportState>();
    WakeRecorder wakes;
    LinkConfig config;
    std::unique_ptr<StaffPanelLink> link;
    std::deque<LinkEvent> inbox;
    std::unique_ptr<fg::Host> host;
    std::unique_ptr<media::ServiceDeadlineValidator> validator;
    std::optional<ConnectedEvent> connected;
    WriteCookie last_cookie = 0;

    explicit Harness(std::uint64_t generation = 1, std::size_t max_in = 64, std::size_t max_out = 64) {
        config.generation = generation;
        config.attempt = std::string(kAttempt);
        config.rendezvous = std::string(kRendezvous);
        config.process = kHelperProcess;
        config.session = kConsoleSession;
        config.dispatched_at = 900;
        config.startup_deadline_mono = 5'900;
        config.max_inbound_queue = max_in;
        config.max_outbound_queue = max_out;
        config.max_cleanup_queue = 64;
        config.write_timeout_ms = 2'000;
        config.cleanup_timeout_ms = 2'500;
    }

    ~Harness() {
        if (link) {
            link->shutdown();
        }
    }

    void start_link() {
        link = StaffPanelLink::create_with_transport(
            config, wakes.callback(), std::make_unique<FakeTransport>(transport));
        check(link != nullptr, "create_with_transport succeeds");
        check(link->start(), "start launches single I/O thread");
    }

    LinkEvent next_event(std::string_view label) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        for (;;) {
            if (!inbox.empty()) {
                auto ev = std::move(inbox.front());
                inbox.pop_front();
                return ev;
            }
            auto drained = link->drain_events();
            if (!drained.empty()) {
                for (auto& item : drained) {
                    inbox.push_back(std::move(item));
                }
                continue;
            }
            const std::size_t seen = wakes.count();
            if (std::chrono::steady_clock::now() >= deadline) {
                throw std::runtime_error("Timed out waiting for event: " + std::string(label));
            }
            std::unique_lock lock(wakes.mutex);
            wakes.cv.wait_for(lock, std::chrono::milliseconds(20), [&] {
                return wakes.history.size() > seen;
            });
        }
    }

    template <class T>
    T expect_event(std::string_view label) {
        auto ev = next_event(label);
        check(ev.generation() == config.generation, "event carries exact session generation");
        auto* typed = std::get_if<T>(&ev.payload);
        check(typed != nullptr, label);
        return std::move(*typed);
    }

    WriteCookie check_cookie(WriteCookie cookie, std::string_view label) {
        check(cookie > last_cookie, label);
        last_cookie = cookie;
        return cookie;
    }

    void wait_stopped(std::string_view label) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!link->stopped()) {
            if (std::chrono::steady_clock::now() >= deadline) {
                throw std::runtime_error("Timed out waiting for stop latch: " + std::string(label));
            }
            std::unique_lock lock(wakes.mutex);
            wakes.cv.wait_for(lock, std::chrono::milliseconds(10));
        }
    }

    fg::Peer peer_from(const PeerSnapshot& snapshot, bool visible = true) const {
        const auto p = link->make_peer(snapshot, visible, visible);
        check(p.has_value(), "make_peer builds trusted foreground Peer");
        return *p;
    }

    void connect_and_show(Time offer_expires = 90'900) {
        start_link();
        connected = expect_event<ConnectedEvent>("ConnectedEvent");
        fg::Launch launch(config.attempt, config.process, config.session, config.dispatched_at, offer_expires);
        const auto peer = peer_from(connected->peer, true);
        host = fg::Host::bind(launch, peer, transport->current_clock().mono);
        check(host != nullptr, "STA binds tunnel_foreground::Host");
        const auto cookie = check_cookie(link->send_panel_visible(), "panel visible cookie");
        const auto done = expect_event<WriteCompletedEvent>("panel visible write completion");
        check(done.cookie == cookie && done.kind == OutboundKind::panel_visible
              && done.outcome == WriteOutcome::completed, "panel visible completed");
    }

    void do_hello(std::string_view nonce = "") {
        const std::string n = nonce.empty() ? make_nonce(1) : std::string(nonce);
        transport->advance_clock(10);
        transport->push_bytes(fg::encode(fg::Kind::hello, n));
        const auto cmd = expect_event<ForegroundCommandEvent>("HELLO command");
        check(cmd.kind == fg::Kind::hello && cmd.nonce == n, "HELLO decoded");
        const auto peer = peer_from(cmd.peer, true);
        const auto reply = host->receive(cmd.wire, peer, cmd.arrived_at.mono, cmd.arrived_at.unix_ms);
        check(reply == fg::encode(fg::Kind::hello_ack, n), "Host produces HELLO_ACK");
        const auto cookie = check_cookie(
            link->send_foreground_reply(reply, fg::Kind::hello, n), "HELLO_ACK cookie");
        const auto done = expect_event<WriteCompletedEvent>("HELLO_ACK write completion");
        check(done.cookie == cookie && done.outcome == WriteOutcome::completed
              && !done.visible_at.has_value(), "HELLO_ACK completed");
        check(host->commit_reply(done.nonce, peer_from(done.peer, true), done.completed_at.mono),
              "Host commits HELLO_ACK");
    }

    void do_check(unsigned id, fg::Kind expected_reply, Time inspect_delay = 5) {
        const std::string n = make_nonce(id);
        transport->advance_clock(10);
        transport->push_bytes(fg::encode(fg::Kind::check, n));
        const auto cmd = expect_event<ForegroundCommandEvent>("CHECK command");
        check(cmd.kind == fg::Kind::check && cmd.nonce == n, "CHECK decoded");
        const auto peer = peer_from(cmd.peer, true);
        const auto reply = host->receive(cmd.wire, peer, cmd.arrived_at.mono, cmd.arrived_at.unix_ms);
        const auto decoded = fg::decode(reply);
        check(decoded && decoded->kind == expected_reply, "Host produces expected CHECK reply");
        transport->advance_clock(inspect_delay);
        const Time checked_visible_at = transport->current_clock().mono;
        transport->advance_clock(5);
        const auto cookie = check_cookie(
            link->send_foreground_reply(reply, fg::Kind::check, n, checked_visible_at), "CHECK reply cookie");
        const auto done = expect_event<WriteCompletedEvent>("CHECK reply write completion");
        check(done.cookie == cookie
              && done.outcome == WriteOutcome::completed
              && done.foreground_command == fg::Kind::check
              && done.visible_at == checked_visible_at,
              "CHECK completion preserves original checked visibility time");
        check(host->commit_reply(done.nonce, peer_from(done.peer, true), done.completed_at.mono, done.visible_at),
              "Host commits CHECK with original visible_at");
        link->set_live_deadline(checked_visible_at + fg::visibility_ms);
    }

    void do_prepare(std::string_view run_nonce = kRun) {
        transport->advance_clock(10);
        transport->push_bytes(fg::encode(fg::Kind::prepare, run_nonce));
        const auto cmd = expect_event<ForegroundCommandEvent>("PREPARE command");
        check(cmd.kind == fg::Kind::prepare && cmd.nonce == run_nonce, "PREPARE decoded");
        const auto peer = peer_from(cmd.peer, true);
        const auto reply = host->receive(cmd.wire, peer, cmd.arrived_at.mono, cmd.arrived_at.unix_ms);
        check(reply == fg::encode(fg::Kind::prepare_ack, run_nonce), "Host produces PREPARE_ACK");
        const auto cookie = check_cookie(
            link->send_foreground_reply(reply, fg::Kind::prepare, std::string(run_nonce)), "PREPARE_ACK cookie");
        const auto done = expect_event<WriteCompletedEvent>("PREPARE_ACK write completion");
        check(done.cookie == cookie && done.outcome == WriteOutcome::completed, "PREPARE_ACK completed");
        check(host->commit_reply(done.nonce, peer_from(done.peer, true), done.completed_at.mono),
              "Host commits PREPARE_ACK");
        validator = std::make_unique<media::ServiceDeadlineValidator>(config.attempt, std::string(run_nonce));
    }

    void complete_prep_and_report(unsigned check_id = 3) {
        transport->advance_clock(10);
        const auto peer = peer_from(connected->peer, true);
        check(host->complete_preparation(kRun, kKxKey, kSignKey, peer, transport->current_clock().mono),
              "Host completes preparation");
        do_check(check_id, fg::Kind::prepared);
    }

    void do_stage_and_begin(bool coalesced = true, Time snapshot = 1) {
        transport->advance_clock(10);
        const Clocks obs = transport->current_clock();
        const std::string stage_wire = make_stage_wire(kAttempt, kRun, kBeginNonce, snapshot, obs);
        const std::string begin_wire = make_begin_wire(kBeginNonce, kAttempt, obs.unix_ms + 60'000);
        if (coalesced) {
            transport->push_bytes(stage_wire + begin_wire);
        } else {
            transport->push_bytes(stage_wire);
            transport->push_bytes(begin_wire);
        }

        const auto stage_ev = expect_event<MediaStageEvent>("MediaStageEvent");
        check(stage_ev.wire == stage_wire && stage_ev.stage.scope.begin_nonce == kBeginNonce, "STAGE preserved");
        const auto projected = validator->accept(stage_ev.stage, stage_ev.arrived_at);
        check(projected.has_value(), "ServiceDeadlineValidator accepts STAGE");

        const auto begin_ev = expect_event<ForegroundCommandEvent>("BEGIN command");
        check(begin_ev.kind == fg::Kind::begin && begin_ev.nonce == kBeginNonce && begin_ev.wire == begin_wire,
              "BEGIN matches provisional STAGE");
        check(validator->confirm_foreground_begin(begin_ev.wire, begin_ev.arrived_at),
              "ServiceDeadlineValidator confirms foreground BEGIN");
        const auto peer = peer_from(begin_ev.peer, true);
        const auto reply = host->receive(begin_ev.wire, peer, begin_ev.arrived_at.mono, begin_ev.arrived_at.unix_ms);
        check(reply == fg::encode(fg::Kind::begun, kBeginNonce), "Host produces BEGUN");
        const auto cookie = check_cookie(
            link->send_foreground_reply(reply, fg::Kind::begin, std::string(kBeginNonce)), "BEGUN cookie");
        const auto done = expect_event<WriteCompletedEvent>("BEGUN write completion");
        check(done.cookie == cookie && done.outcome == WriteOutcome::completed, "BEGUN completed");
        check(host->commit_reply(done.nonce, peer_from(done.peer, true), done.completed_at.mono),
              "Host commits BEGUN and enters active");
        check(host->phase() == fg::Phase::active, "Host is active");
    }

    void reach_active() {
        connect_and_show();
        do_hello();
        do_check(2, fg::Kind::visible);
        do_prepare();
        complete_prep_and_report(3);
        do_stage_and_begin(true, 1);
    }
};

void test_local_identity_and_utc_boundaries() {
    Harness h(160);
    auto pid = kHelperProcess;
    auto session = kConsoleSession;
    auto console = kConsoleSession;
    bool mapped = true;
    const LocalIdentityProbe probe{
        [&] { return pid; },
        [&](std::uint32_t queried, std::uint32_t& result) {
            check(queried == pid, "session lookup must use actual process");
            result = session;
            return mapped;
        },
        [&] { return console; }
    };
    auto create = [&] { return StaffPanelLink::create_with_identity_probe(h.config, h.wakes.callback(), probe); };
    check(create() != nullptr, "matching process and console");
    ++pid;
    check(!create(), "caller cannot substitute PID");
    pid = kHelperProcess;
    ++session;
    check(!create(), "caller cannot substitute process session");
    session = kConsoleSession;
    mapped = false;
    check(!create(), "failed process mapping");
    mapped = true;
    ++console;
    check(!create(), "inactive console");
    h.connect_and_show();
    const auto peer = h.connected->peer;
    h.link->shutdown();
    check(!h.link->make_peer(peer, true, true), "cached peer invalid after shutdown");

    for (int phase = 0; phase < 3; ++phase) {
        Harness run(161 + phase);
        run.connect_and_show();
        run.do_hello();
        run.do_check(2, fg::Kind::visible);
        run.do_prepare();
        run.complete_prep_and_report(3);
        if (phase == 2) run.do_stage_and_begin();
        const auto observed = run.transport->current_clock();
        const auto stage = make_stage_wire(kAttempt, kRun, kBeginNonce, 1, observed, 500);
        if (phase == 1) {
            run.transport->push_bytes(stage + make_begin_wire(kBeginNonce, kAttempt, observed.unix_ms + 60'000));
            run.expect_event<MediaStageEvent>("stage before UTC jump");
            const auto begin = run.expect_event<ForegroundCommandEvent>("begin before UTC jump");
            const auto reply = run.host->receive(begin.wire, run.peer_from(begin.peer),
                begin.arrived_at.mono, begin.arrived_at.unix_ms);
            run.transport->set_clock_silent({observed.mono, observed.unix_ms + 500});
            (void)run.link->send_foreground_reply(reply, fg::Kind::begin, std::string(kBeginNonce));
        } else {
            run.transport->set_peer_verify_clock_delta(0, phase == 0 ? 500 : 2'000, true);
            run.transport->push_bytes(phase == 0 ? stage :
                make_active_wire(kAttempt, kRun, kBeginNonce, 2, observed));
        }
        run.wait_stopped("flat QPC must not extend UTC lease");
        check(run.link->stop_info()->reason == StopReason::deadline_expired, "UTC expiry stops live dispatch");
    }
}

void test_full_sta_lifecycle_and_active_independent_of_check() {
    Harness h(10);
    h.connect_and_show();
    h.do_hello();
    h.do_check(2, fg::Kind::visible);
    h.do_prepare();

    // Prove legacy prepare+2s hard cutoff is NOT reused: advance > 3 seconds across CHECK->PENDING refreshes.
    for (unsigned i = 0; i < 4; ++i) {
        h.transport->advance_clock(900);
        h.do_check(10 + i, fg::Kind::pending, 15);
    }
    check(!h.link->stopped(), "preparing survives past legacy prepare+2s limit via CHECK refreshes");

    h.complete_prep_and_report(20);
    h.do_stage_and_begin(true, 1);

    // Send initial ungranted ACTIVE.
    h.transport->advance_clock(20);
    const Clocks t1 = h.transport->current_clock();
    h.transport->push_bytes(make_active_wire(kAttempt, kRun, kBeginNonce, 2, t1));
    const auto active1 = h.expect_event<MediaActiveEvent>("ungranted ACTIVE");
    check(h.validator->accept(active1.active, active1.arrived_at).has_value(), "validator accepts ungranted ACTIVE");

    // Outbound GRANT and MANIFEST evidence while live.
    const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
    const auto grant_cookie = h.check_cookie(
        h.link->send_media_grant(media::GrantMessage{scope, 1, 50, t1.unix_ms + 1'500, 1'500}),
        "GRANT cookie");
    const auto grant_done = h.expect_event<WriteCompletedEvent>("GRANT write completion");
    check(grant_done.cookie == grant_cookie && grant_done.outcome == WriteOutcome::completed, "GRANT written");

    const std::vector<std::uint8_t> manifest_bytes{'m', 'a', 'n', 'i', 'f', 'e', 's', 't'};
    const auto manifest_cookie = h.check_cookie(
        h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::manifest, manifest_bytes}),
        "MANIFEST cookie");
    const auto manifest_done = h.expect_event<WriteCompletedEvent>("MANIFEST write completion");
    check(manifest_done.cookie == manifest_cookie && manifest_done.outcome == WriteOutcome::completed, "MANIFEST written");

    // Outbound over max_wire_bytes must be rejected.
    check(h.link->send_media_evidence(std::string(max_wire_bytes + 1, 'a') + "\n") == 0,
          "outbound over media protocol max rejected");

    // ACTIVE independent of CHECK round-trips: send CHECK, and BEFORE replying VISIBLE, deliver ACTIVE!
    h.transport->advance_clock(20);
    const std::string check_nonce = make_nonce(30);
    h.transport->push_bytes(fg::encode(fg::Kind::check, check_nonce));
    const auto chk = h.expect_event<ForegroundCommandEvent>("active CHECK");
    check(chk.kind == fg::Kind::check && chk.nonce == check_nonce, "active CHECK received");

    h.transport->advance_clock(10);
    const Clocks t2 = h.transport->current_clock();
    h.transport->push_bytes(make_active_wire(kAttempt, kRun, kBeginNonce, 3, t2, 1, 1'200, t2.unix_ms + 1'200));
    const auto active2 = h.expect_event<MediaActiveEvent>("ACTIVE during outstanding CHECK");
    check(active2.active.transport.has_value() && active2.active.transport->grant_sequence == 1,
          "granted ACTIVE arrived independently during CHECK round-trip");
    check(h.validator->accept(active2.active, active2.arrived_at).has_value(), "validator accepts granted ACTIVE");

    // Now complete the original CHECK with its distinct checked visibility time.
    const auto reply = h.host->receive(chk.wire, h.peer_from(chk.peer), chk.arrived_at.mono, chk.arrived_at.unix_ms);
    h.transport->advance_clock(25);
    const Time original_visible = h.transport->current_clock().mono;
    h.transport->advance_clock(40);
    const auto chk_cookie = h.check_cookie(
        h.link->send_foreground_reply(reply, fg::Kind::check, check_nonce, original_visible),
        "active CHECK reply cookie");
    const auto chk_done = h.expect_event<WriteCompletedEvent>("active CHECK write completion");
    check(chk_done.cookie == chk_cookie
          && chk_done.outcome == WriteOutcome::completed
          && chk_done.visible_at == original_visible
          && chk_done.completed_at.mono > original_visible,
          "full write completion reports original checked visibility time separately from write time");
    check(h.host->commit_reply(chk_done.nonce, h.peer_from(chk_done.peer), chk_done.completed_at.mono, chk_done.visible_at),
          "Host commits active CHECK with original visibility timestamp");
}

void test_fragmented_coalesced_and_crossed_reads() {
    // 1. Fragmented 1-byte reads + split coalesced STAGE+BEGIN across awkward chunk boundaries.
    {
        Harness h(20);
        h.connect_and_show();
        const std::string hello_n = make_nonce(1);
        h.transport->advance_clock(10);
        h.transport->push_fragmented(fg::encode(fg::Kind::hello, hello_n), 1);
        const auto cmd = h.expect_event<ForegroundCommandEvent>("1-byte fragmented HELLO");
        check(cmd.kind == fg::Kind::hello && cmd.nonce == hello_n, "reassembled fragmented HELLO");
        const auto reply = h.host->receive(cmd.wire, h.peer_from(cmd.peer), cmd.arrived_at.mono, cmd.arrived_at.unix_ms);
        h.check_cookie(h.link->send_foreground_reply(reply, fg::Kind::hello, hello_n), "frag hello reply");
        const auto done = h.expect_event<WriteCompletedEvent>("frag hello done");
        check(h.host->commit_reply(done.nonce, h.peer_from(done.peer), done.completed_at.mono), "frag hello commit");

        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);

        h.transport->advance_clock(10);
        const Clocks obs = h.transport->current_clock();
        const std::string stage = make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs);
        const std::string begin = make_begin_wire(kBeginNonce, kAttempt, obs.unix_ms + 60'000);
        const std::string combined = stage + begin;
        // Split right in the middle of STAGE, then across the STAGE/BEGIN boundary, then tail of BEGIN.
        const std::size_t cut1 = stage.size() / 2;
        const std::size_t cut2 = stage.size() + begin.size() / 3;
        h.transport->push_bytes(combined.substr(0, cut1));
        h.transport->push_bytes(combined.substr(cut1, cut2 - cut1));
        h.transport->push_bytes(combined.substr(cut2));

        const auto stage_ev = h.expect_event<MediaStageEvent>("split coalesced STAGE");
        const auto begin_ev = h.expect_event<ForegroundCommandEvent>("split coalesced BEGIN");
        check(stage_ev.wire == stage && begin_ev.wire == begin, "Line::next split STAGE+BEGIN cleanly");

        const auto begun = h.host->receive(begin_ev.wire, h.peer_from(begin_ev.peer), begin_ev.arrived_at.mono, begin_ev.arrived_at.unix_ms);
        h.check_cookie(h.link->send_foreground_reply(begun, fg::Kind::begin, std::string(kBeginNonce)), "begun cookie");
        const auto begun_done = h.expect_event<WriteCompletedEvent>("begun done");
        check(h.host->commit_reply(begun_done.nonce, h.peer_from(begun_done.peer), begun_done.completed_at.mono), "begun commit");

        // Coalesced CHECK + ACTIVE in one read chunk.
        h.transport->advance_clock(10);
        const Clocks act_clk = h.transport->current_clock();
        const std::string c_nonce = make_nonce(44);
        h.transport->push_bytes(fg::encode(fg::Kind::check, c_nonce)
            + make_active_wire(kAttempt, kRun, kBeginNonce, 2, act_clk));
        const auto chk_ev = h.expect_event<ForegroundCommandEvent>("coalesced CHECK");
        const auto act_ev = h.expect_event<MediaActiveEvent>("coalesced ACTIVE after CHECK");
        check(chk_ev.nonce == c_nonce && act_ev.active.snapshot == 2, "coalesced CHECK+ACTIVE both delivered");
    }

    // 2. Pipelined second N2 command must be rejected immediately.
    {
        Harness h(21);
        h.reach_active();
        h.transport->advance_clock(10);
        h.transport->push_bytes(fg::encode(fg::Kind::check, make_nonce(50))
            + fg::encode(fg::Kind::check, make_nonce(51)));
        h.wait_stopped("pipelined CHECK stops link");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "pipelined N2 -> protocol_violation");
        check(h.wakes.has_priority(21), "priority wake on pipelined N2");
        const auto closed = h.expect_event<LinkClosedEvent>("pipelined N2 closes transport");
        check(closed.reason == StopReason::protocol_violation, "no live CHECK dispatched after coalesced pipeline fault");
    }

    // 3. Invalid CRLF framing rejected immediately.
    {
        Harness h(22);
        h.connect_and_show();
        h.transport->push_bytes("FRONTERA-TUNNEL-2 HELLO " + make_nonce(1) + "\r\n");
        h.wait_stopped("CRLF stops link");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "CRLF -> protocol_violation");
        check(h.wakes.has_priority(22), "priority wake on CRLF");
    }
}

void test_provisional_stale_scope_and_stage_interleaving() {
    // A. STAGE before PREPARE frozen.
    {
        Harness h(30);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs));
        h.wait_stopped("STAGE before PREPARE");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "STAGE before PREPARE rejected");
    }

    // B. STAGE with stale/wrong attempt.
    {
        Harness h(31);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kOtherAttempt, kRun, kBeginNonce, 1, obs));
        h.wait_stopped("STAGE stale attempt");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "stale attempt STAGE rejected");
    }

    // C. STAGE with stale/wrong PREPARE run.
    {
        Harness h(32);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kOtherRun, kBeginNonce, 1, obs));
        h.wait_stopped("STAGE stale run");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "stale run STAGE rejected");
    }

    // D. STAGE followed by interleaved CHECK instead of BEGIN.
    {
        Harness h(33);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs)
            + fg::encode(fg::Kind::check, make_nonce(99)));
        h.wait_stopped("STAGE interleaved with CHECK");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "CHECK after STAGE rejected");
        const auto closed = h.expect_event<LinkClosedEvent>("STAGE+CHECK suppresses live STAGE");
        check(closed.reason == StopReason::protocol_violation, "STAGE suppressed on interleaving fault");
    }

    // E. STAGE followed by BEGIN with mismatched begin nonce.
    {
        Harness h(34);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs)
            + make_begin_wire(kOtherBeginNonce, kAttempt, obs.unix_ms + 60'000));
        h.wait_stopped("STAGE mismatched BEGIN");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "mismatched BEGIN nonce rejected");
    }

    // F. STAGE followed immediately by terminal REVOKE matching provisional scope: allowed terminal exception!
    {
        Harness h(35);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs)
            + make_revoke_wire(kAttempt, kRun, kBeginNonce));
        h.wait_stopped("STAGE+REVOKE terminal exception");
        check(h.link->stop_info()->reason == StopReason::service_revoked, "STAGE+REVOKE latches service_revoked");
        check(h.wakes.has_priority(35), "priority wake on STAGE+REVOKE");
        // Live STAGE suppressed, terminal REVOKE delivered!
        const auto rev = h.expect_event<ServiceRevokeEvent>("REVOKE after STAGE delivered");
        check(rev.revoke.scope.begin_nonce == kBeginNonce, "REVOKE matches provisional scope");
        // Cleanup SETTLED still allowed using provisional scope!
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const auto settled_cookie = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "SETTLED after STAGE+REVOKE");
        const auto settled_done = h.expect_event<WriteCompletedEvent>("SETTLED done after STAGE+REVOKE");
        check(settled_done.cookie == settled_cookie && settled_done.outcome == WriteOutcome::completed,
              "cleanup preserved after STAGE+REVOKE");
    }

    // G. STAGE followed by REVOKE with WRONG provisional begin_nonce -> rejected as protocol_violation.
    {
        Harness h(36);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs)
            + make_revoke_wire(kAttempt, kRun, kOtherBeginNonce));
        h.wait_stopped("STAGE+wrong REVOKE");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "wrong-scope REVOKE after STAGE rejected");
    }
}

void test_premature_active() {
    // A. ACTIVE before PREPARE.
    {
        Harness h(40);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.transport->push_bytes(make_active_wire(kAttempt, kRun, kBeginNonce, 1, h.transport->current_clock()));
        h.wait_stopped("ACTIVE before PREPARE");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "ACTIVE before PREPARE rejected");
    }

    // B. ACTIVE between STAGE and BEGIN.
    {
        Harness h(41);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs)
            + make_active_wire(kAttempt, kRun, kBeginNonce, 2, obs));
        h.wait_stopped("ACTIVE between STAGE and BEGIN");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "ACTIVE before BEGIN rejected");
    }

    // C. Coalesced STAGE + BEGIN + ACTIVE before BEGUN write completes!
    {
        Harness h(42);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);
        const Clocks obs = h.transport->current_clock();
        h.transport->push_bytes(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs)
            + make_begin_wire(kBeginNonce, kAttempt, obs.unix_ms + 60'000)
            + make_active_wire(kAttempt, kRun, kBeginNonce, 2, obs));
        h.wait_stopped("ACTIVE before BEGUN write");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "premature ACTIVE before BEGUN rejected");
        const auto closed = h.expect_event<LinkClosedEvent>("premature ACTIVE suppresses STAGE+BEGIN");
        check(closed.reason == StopReason::protocol_violation, "no live STAGE/BEGIN dispatched on premature ACTIVE");
    }

    // D. ACTIVE with wrong begin_nonce after active.
    {
        Harness h(43);
        h.reach_active();
        h.transport->push_bytes(make_active_wire(kAttempt, kRun, kOtherBeginNonce, 2, h.transport->current_clock()));
        h.wait_stopped("wrong-scope ACTIVE");
        check(h.link->stop_info()->reason == StopReason::protocol_violation, "stale begin_nonce ACTIVE rejected");
    }
}

void test_revoke_suppresses_live_and_preserves_cleanup_after_ack() {
    Harness h(50);
    h.reach_active();

    // Queue live CHECK + ACTIVE (coalesced with REVOKE) so live items sit in queue when REVOKE hits.
    h.transport->advance_clock(10);
    const Clocks t = h.transport->current_clock();
    h.transport->push_bytes(
        fg::encode(fg::Kind::check, make_nonce(60))
        + make_active_wire(kAttempt, kRun, kBeginNonce, 2, t)
        + make_revoke_wire(kAttempt, kRun, kBeginNonce));

    h.wait_stopped("REVOKE latches stop immediately");
    check(h.link->stop_info()->reason == StopReason::service_revoked, "first stop cause is service_revoked");
    check(h.wakes.has_priority(50), "REVOKE triggers priority wake");

    // Draining MUST return zero live events (CHECK + ACTIVE suppressed!) and MUST deliver ServiceRevokeEvent.
    const auto rev = h.expect_event<ServiceRevokeEvent>("only ServiceRevokeEvent delivered");
    check(rev.revoke.scope.begin_nonce == kBeginNonce, "matching REVOKE scope");

    // Live sends after revoke must be rejected.
    const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
    check(h.link->send_media_grant(media::GrantMessage{scope, 1, 20, t.unix_ms + 1'000, 1'000}) == 0,
          "live GRANT rejected after revoke");

    // Cleanup STOP -> STOP_ACK -> EVIDENCE -> SETTLED MUST ALL SUCCEED (loop MUST NOT exit on STOP_ACK!).
    const std::string stop_n = make_nonce(61);
    const std::string stop_wire = h.host->local_stop(stop_n, h.peer_from(rev.peer, false), h.transport->current_clock().mono);
    check(!stop_wire.empty(), "Host encodes STOP after revoke");
    const auto stop_cookie = h.check_cookie(h.link->send_foreground_stop(stop_wire), "STOP cookie");
    const auto stop_done = h.expect_event<WriteCompletedEvent>("STOP write completed");
    check(stop_done.cookie == stop_cookie && stop_done.outcome == WriteOutcome::completed, "STOP written cleanly");

    h.transport->advance_clock(10);
    h.transport->push_bytes(fg::encode(fg::Kind::stop_ack, stop_n));
    const auto ack = h.expect_event<StopAckEvent>("STOP_ACK delivered");
    check(ack.nonce == stop_n, "STOP_ACK nonce matches");
    check(h.host->accept_stop_ack(ack.wire, h.peer_from(ack.peer, false), ack.arrived_at.mono),
          "Host accepts STOP_ACK");

    // Now send EVIDENCE STOP, EVIDENCE ENDED, and SETTLED AFTER STOP_ACK!
    const std::vector<std::uint8_t> stop_ev{'s', 't', 'o', 'p'};
    const std::vector<std::uint8_t> end_ev{'e', 'n', 'd'};
    const auto c1 = h.check_cookie(
        h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::stop, stop_ev}),
        "EVIDENCE STOP cookie");
    const auto c2 = h.check_cookie(
        h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::ended, end_ev}),
        "EVIDENCE ENDED cookie");
    const auto c3 = h.check_cookie(
        h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
        "SETTLED cookie");

    const auto d1 = h.expect_event<WriteCompletedEvent>("EVIDENCE STOP completed after STOP_ACK");
    const auto d2 = h.expect_event<WriteCompletedEvent>("EVIDENCE ENDED completed after STOP_ACK");
    const auto d3 = h.expect_event<WriteCompletedEvent>("SETTLED completed after STOP_ACK");
    check(d1.cookie == c1 && d1.outcome == WriteOutcome::completed, "EVIDENCE STOP written");
    check(d2.cookie == c2 && d2.outcome == WriteOutcome::completed, "EVIDENCE ENDED written");
    check(d3.cookie == c3 && d3.outcome == WriteOutcome::completed, "SETTLED written");
}

void test_crossed_stop_ack_and_revoke() {
    Harness h(60);
    h.reach_active();

    // Hold a live GRANT in flight that cancels cleanly (0 bytes) when local STOP fires,
    // plus a second queued live GRANT that must be dropped silently!
    h.transport->queue_write_policy(FakeWritePolicy{
        FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
    const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
    const Time now_unix = h.transport->current_clock().unix_ms;
    const auto g1 = h.check_cookie(
        h.link->send_media_grant(media::GrantMessage{scope, 1, 10, now_unix + 1'000, 1'000}),
        "in-flight live GRANT");
    check(h.transport->wait_until([&] { return h.transport->write_pending; }), "GRANT submitted to transport");
    const auto g2 = h.check_cookie(
        h.link->send_media_grant(media::GrantMessage{scope, 2, 20, now_unix + 1'000, 1'000}),
        "queued live GRANT");
    check(g2 > g1, "unique write cookies");

    // Local STOP latches immediately synchronously, cancels live GRANT 1, drops queued GRANT 2, enqueues STOP.
    const std::string stop_n = make_nonce(70);
    const std::string stop_wire = h.host->local_stop(stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
    const auto stop_cookie = h.check_cookie(h.link->send_foreground_stop(stop_wire), "local STOP cookie");
    check(h.link->stopped() && h.link->stop_info()->reason == StopReason::local_cancel,
          "send_foreground_stop latches local_cancel synchronously");
    check(h.wakes.has_priority(60), "local STOP fires priority wake");

    // Wait for GRANT 1 suppressed and STOP completed.
    const auto g1_done = h.expect_event<WriteCompletedEvent>("in-flight GRANT suppressed");
    check(g1_done.cookie == g1 && g1_done.outcome == WriteOutcome::suppressed_after_stop,
          "canceled live GRANT reported suppressed_after_stop");
    const auto stop_done = h.expect_event<WriteCompletedEvent>("STOP written after clean cancel");
    check(stop_done.cookie == stop_cookie && stop_done.outcome == WriteOutcome::completed, "STOP written");

    // Service had crossed CHECK + ACTIVE in flight before reading STOP, then coalesced STOP_ACK + REVOKE!
    h.transport->advance_clock(10);
    const Clocks t = h.transport->current_clock();
    h.transport->push_bytes(
        fg::encode(fg::Kind::check, make_nonce(71))
        + make_active_wire(kAttempt, kRun, kBeginNonce, 2, t)
        + fg::encode(fg::Kind::stop_ack, stop_n)
        + make_revoke_wire(kAttempt, kRun, kBeginNonce));

    // Crossed CHECK & ACTIVE are suppressed; BOTH STOP_ACK and REVOKE are delivered!
    const auto ack = h.expect_event<StopAckEvent>("STOP_ACK delivered past crossed live frames");
    const auto rev = h.expect_event<ServiceRevokeEvent>("REVOKE coalesced after STOP_ACK delivered");
    check(ack.nonce == stop_n && rev.revoke.scope == scope, "crossed STOP_ACK + REVOKE preserved");
    check(h.host->accept_stop_ack(ack.wire, h.peer_from(ack.peer, false), ack.arrived_at.mono),
          "Host accepts crossed STOP_ACK");

    // Verify queued live GRANT 2 was NEVER written to transport!
    {
        std::lock_guard lock(h.transport->mutex);
        check(std::none_of(h.transport->write_attempts.begin(), h.transport->write_attempts.end(),
            [](const std::string& w) { return w.find("GRANT ") != std::string::npos && w.find(" 2 20 ") != std::string::npos; }),
            "queued live GRANT 2 was suppressed and never written");
    }

    // Cleanup evidence & settled still succeed after both STOP_ACK and REVOKE!
    const auto sc = h.check_cookie(
        h.link->send_media_settled(media::SettledMessage{scope, true, true, true}), "post-ack SETTLED");
    const auto sd = h.expect_event<WriteCompletedEvent>("post-ack SETTLED done");
    check(sd.cookie == sc && sd.outcome == WriteOutcome::completed, "SETTLED succeeded after crossed STOP+ACK+REVOKE");
}

void test_partial_writes_never_resent() {
    // A. Partial write on live CHECK reply -> NEVER resent, NEVER committed, stream tainted!
    {
        Harness h(70);
        h.reach_active();
        h.transport->advance_clock(10);
        const std::string c_nonce = make_nonce(80);
        h.transport->push_bytes(fg::encode(fg::Kind::check, c_nonce));
        const auto chk = h.expect_event<ForegroundCommandEvent>("CHECK before partial write");
        const auto reply = h.host->receive(chk.wire, h.peer_from(chk.peer), chk.arrived_at.mono, chk.arrived_at.unix_ms);

        h.transport->queue_write_policy(FakeWritePolicy{FakeWritePolicy::Mode::partial_now, 10});
        const Time vis = chk.arrived_at.mono + 5;
        const auto cookie = h.check_cookie(
            h.link->send_foreground_reply(reply, fg::Kind::check, c_nonce, vis), "partial reply cookie");

        h.wait_stopped("partial write latches stop");
        check(h.link->stop_info()->reason == StopReason::ambiguous_write, "partial write -> ambiguous_write");
        check(h.wakes.has_priority(70), "partial write fires priority wake");

        const auto done = h.expect_event<WriteCompletedEvent>("partial write outcome");
        check(done.cookie == cookie && done.outcome == WriteOutcome::ambiguous_partial,
              "partial write reported as ambiguous_partial (never completed for commit_reply)");

        // Verify exact single attempt (never resent!).
        {
            std::lock_guard lock(h.transport->mutex);
            const auto attempts = std::count(h.transport->write_attempts.begin(), h.transport->write_attempts.end(), reply);
            check(attempts == 1, "ambiguous partial write is NEVER resent");
        }

        // Subsequent writes are refused because byte stream framing is tainted!
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        check(h.link->send_media_settled(media::SettledMessage{scope, true, true, true}) == 0,
              "tainted outbound stream refuses follow-up writes");
    }

    // B. Partial write on cleanup EVIDENCE after revoke -> NEVER resent, fails queued SETTLED cleanly!
    {
        Harness h(71);
        h.reach_active();
        h.link->revoke_local(StopReason::local_cancel);
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        h.transport->queue_write_policy(FakeWritePolicy{FakeWritePolicy::Mode::partial_on_release, 12});

        const std::vector<std::uint8_t> ev{'x', 'y', 'z'};
        const auto c_ev = h.check_cookie(
            h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::stop, ev}),
            "partial evidence cookie");
        const auto c_set = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "queued settled behind partial evidence");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "evidence in flight");
        h.transport->release_stalled_write();

        const auto d_ev = h.expect_event<WriteCompletedEvent>("partial evidence outcome");
        const auto d_set = h.expect_event<WriteCompletedEvent>("settled failed on tainted stream");
        check(d_ev.cookie == c_ev && d_ev.outcome == WriteOutcome::ambiguous_partial, "evidence ambiguous_partial");
        check(d_set.cookie == c_set && d_set.outcome == WriteOutcome::failed, "queued settled fails without corrupting pipe");

        std::lock_guard lock(h.transport->mutex);
        const auto settled_attempts = std::count_if(
            h.transport->write_attempts.begin(), h.transport->write_attempts.end(),
            [](const std::string& s) { return s.find("SETTLED ") != std::string::npos; });
        check(settled_attempts == 0, "SETTLED never concatenated onto half-written EVIDENCE");
    }
}

void test_stalled_peer_deadlines_and_cancel() {
    // A. Stalled peer on live write hits write timeout -> cancels write, latches deadline_expired, reports ambiguous_partial.
    {
        Harness h(80);
        h.reach_active();
        h.transport->advance_clock(10);
        const std::string c_nonce = make_nonce(90);
        h.transport->push_bytes(fg::encode(fg::Kind::check, c_nonce));
        const auto chk = h.expect_event<ForegroundCommandEvent>("CHECK for stalled write");
        const auto reply = h.host->receive(chk.wire, h.peer_from(chk.peer), chk.arrived_at.mono, chk.arrived_at.unix_ms);

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::partial_or_ambiguous});
        const auto cookie = h.check_cookie(
            h.link->send_foreground_reply(reply, fg::Kind::check, c_nonce, chk.arrived_at.mono + 5),
            "stalled CHECK reply");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "write stalled on peer");

        h.transport->advance_clock(2'000);
        h.wait_stopped("stalled live write triggers deadline_expired");
        check(h.link->stop_info()->reason == StopReason::deadline_expired, "stalled write -> deadline_expired");
        check(h.wakes.has_priority(80), "priority wake on stalled write deadline");

        const auto done = h.expect_event<WriteCompletedEvent>("canceled stalled write reports ambiguous_partial");
        check(done.cookie == cookie && done.outcome == WriteOutcome::ambiguous_partial,
              "aborted stalled write is ambiguous_partial and never resent");
    }

    // B. Stalled peer during cleanup write hits cleanup deadline -> closes transport cleanly without hanging.
    {
        Harness h(81);
        h.reach_active();
        h.link->revoke_local(StopReason::local_cancel);
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::partial_or_ambiguous});
        const auto sc = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "stalled cleanup SETTLED");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "cleanup write stalled");

        // Advance past cleanup_timeout_ms (2500ms) -> transport closes and emits LinkClosedEvent.
        h.transport->advance_clock(2'500);
        const auto closed_wait = h.transport->wait_until([&] { return h.transport->closed; });
        check(closed_wait, "cleanup deadline closes stalled transport");
        bool saw_failed_write = false;
        bool saw_closed = false;
        while (!saw_closed) {
            const auto ev = h.next_event("cleanup deadline teardown events");
            if (const auto* w = std::get_if<WriteCompletedEvent>(&ev.payload)) {
                if (w->cookie == sc && (w->outcome == WriteOutcome::failed || w->outcome == WriteOutcome::ambiguous_partial)) {
                    saw_failed_write = true;
                }
            } else if (std::holds_alternative<LinkClosedEvent>(ev.payload)) {
                saw_closed = true;
            }
        }
        check(saw_failed_write && saw_closed, "stalled cleanup write failed and LinkClosedEvent emitted");
    }
}

void test_overflow_eof_trust_loss_and_console_checks() {
    // A. Inbound live queue overflow -> atomic stop latch + priority wake + purge live + preserve cleanup!
    {
        Harness h(90, /*max_in=*/2, /*max_out=*/16);
        h.reach_active();
        h.transport->advance_clock(10);
        const Clocks t = h.transport->current_clock();
        // Push 3 ACTIVE frames without draining STA (max_inbound_queue == 2).
        h.transport->push_bytes(
            make_active_wire(kAttempt, kRun, kBeginNonce, 2, t)
            + make_active_wire(kAttempt, kRun, kBeginNonce, 3, t)
            + make_active_wire(kAttempt, kRun, kBeginNonce, 4, t));
        h.wait_stopped("inbound overflow stops link");
        check(h.link->stop_info()->reason == StopReason::inbound_overflow, "inbound_overflow recorded");
        check(h.wakes.has_priority(90), "priority wake on inbound overflow");
        check(h.link->drain_events().empty(), "all queued live events suppressed on inbound overflow");
        // Cleanup SETTLED still works on the framed pipe after live overflow!
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const auto sc = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "cleanup SETTLED after inbound overflow");
        const auto sd = h.expect_event<WriteCompletedEvent>("SETTLED after inbound overflow");
        check(sd.cookie == sc && sd.outcome == WriteOutcome::completed, "cleanup preserved after inbound overflow");
    }

    // B. Outbound live queue overflow -> returns 0 + latches outbound_overflow + priority wake!
    {
        Harness h(91, /*max_in=*/16, /*max_out=*/1);
        h.reach_active();
        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const Time unix_now = h.transport->current_clock().unix_ms;
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'000, 1'000}) != 0, "first grant");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "first grant in flight");
        check(h.link->send_media_grant(media::GrantMessage{scope, 2, 20, unix_now + 1'000, 1'000}) != 0, "queued grant fills max_out=1");
        check(h.link->send_media_grant(media::GrantMessage{scope, 3, 30, unix_now + 1'000, 1'000}) == 0, "overflow grant rejected");
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::outbound_overflow, "outbound_overflow latched");
        check(h.wakes.has_priority(91), "priority wake on outbound overflow");
    }

    // C. Peer EOF -> immediate atomic stop latch + priority wake + LinkClosedEvent.
    {
        Harness h(92);
        h.reach_active();
        h.transport->push_eof();
        h.wait_stopped("EOF stops link");
        check(h.link->stop_info()->reason == StopReason::peer_eof, "peer_eof recorded");
        check(h.wakes.has_priority(92), "priority wake on EOF");
        const auto closed = h.expect_event<LinkClosedEvent>("LinkClosedEvent on EOF");
        check(closed.reason == StopReason::peer_eof, "closed reason is peer_eof");
    }

    // D. Peer service identity changed (same_service fails on arrival).
    {
        Harness h(93);
        h.reach_active();
        h.transport->set_service_peer({701, 0});
        h.transport->push_bytes(fg::encode(fg::Kind::check, make_nonce(95)));
        h.wait_stopped("changed service PID stops link");
        check(h.link->stop_info()->reason == StopReason::peer_trust_lost, "changed service PID -> peer_trust_lost");
        check(h.wakes.has_priority(93), "priority wake on peer trust loss");
        const auto closed = h.expect_event<LinkClosedEvent>("no CHECK dispatched on service PID change");
        check(closed.reason == StopReason::peer_trust_lost, "closed with peer_trust_lost");
    }

    // E. Active console session changed before outbound write -> fails closed without writing!
    {
        Harness h(94);
        h.reach_active();
        const std::size_t attempts_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->write_attempts.size();
        }();
        h.transport->set_console_session(kConsoleSession + 1);
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const Time unix_now = h.transport->current_clock().unix_ms;
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'000, 1'000}) != 0,
              "grant queued before I/O console check");
        h.wait_stopped("console mismatch on write stops link");
        check(h.link->stop_info()->reason == StopReason::peer_trust_lost, "console mismatch -> peer_trust_lost");
        const std::size_t attempts_after = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->write_attempts.size();
        }();
        check(attempts_after == attempts_before, "untrusted console prevents writing bytes to pipe");
    }

    // F. Initial verify_service failure -> peer_trust_lost, zero writes.
    {
        Harness h(95);
        h.transport->connect_ok = false;
        h.transport->connect_trust_failed = true;
        h.start_link();
        h.wait_stopped("initial trust failure stops link");
        check(h.link->stop_info()->reason == StopReason::peer_trust_lost, "initial verify_service failure -> peer_trust_lost");
        check(h.wakes.has_priority(95), "priority wake on initial trust failure");
    }
}

void test_io_teardown_and_stale_callbacks() {
    // 1. Teardown while read and stalled write are both pending: joins cleanly, drains, zero callbacks after shutdown!
    {
        Harness h(100);
        h.reach_active();
        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::partial_or_ambiguous});
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const Time unix_now = h.transport->current_clock().unix_ms;
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'000, 1'000}) != 0, "stalled grant");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "write pending before shutdown");

        // Capture any queued wake from gen 100 in a mock STA mailbox BEFORE shutdown.
        const std::pair<std::uint64_t, WakeKind> stale_mailbox_notice{100, WakeKind::normal};

        h.link->shutdown();
        const std::size_t wakes_at_shutdown = h.wakes.count();
        check(h.transport->closed && h.transport->close_and_drain_calls >= 1, "shutdown drained and closed transport");

        // Push more data into the dead fake transport state; I/O thread is joined so zero callbacks can fire.
        h.transport->push_bytes(fg::encode(fg::Kind::check, make_nonce(101)));
        h.link->revoke_local();
        check(h.wakes.count() == wakes_at_shutdown, "zero callbacks invoked after shutdown()");

        // Start a brand-new session generation (101) and prove stale generation 100 callback is rejected.
        Harness h2(101);
        h2.connect_and_show();
        check(!h2.link->matches_generation(stale_mailbox_notice.first), "stale generation 100 rejected by generation 101");
        check(h2.link->matches_generation(101), "current generation 101 accepted");
    }

    // 2. Mid-batch dispatch_events suppression when STA revokes inside handler for event #1!
    {
        Harness h(102);
        h.reach_active();
        h.transport->advance_clock(10);
        const Clocks t = h.transport->current_clock();
        h.transport->push_bytes(
            make_active_wire(kAttempt, kRun, kBeginNonce, 2, t)
            + make_active_wire(kAttempt, kRun, kBeginNonce, 3, t));

        // Wait until both ACTIVE events have arrived in the link's queue.
        check(h.wakes.wait_until([&] { return h.wakes.history.size() >= 1; }), "wait for ACTIVE wake");
        // Ensure read chunk was fully processed by waiting for read_pending to re-arm with empty read_queue.
        check(h.transport->wait_until([&] { return h.transport->read_pending && h.transport->read_queue.empty(); }),
              "both coalesced ACTIVE frames queued");

        unsigned live_dispatched = 0;
        h.link->dispatch_events([&](const LinkEvent& ev) {
            if (std::holds_alternative<MediaActiveEvent>(ev.payload)) {
                ++live_dispatched;
                // Revoke mid-batch on the first ACTIVE -> second ACTIVE in the same drained batch MUST be suppressed!
                h.link->revoke_local(StopReason::local_cancel);
            }
        });
        check(live_dispatched == 1, "dispatch_events suppresses remaining live events immediately on mid-batch revoke");
    }

    // 3. Config validation rejects invalid launch/queue settings.
    {
        LinkConfig bad;
        bad.generation = 0;
        bad.attempt = std::string(kAttempt);
        bad.rendezvous = std::string(kRendezvous);
        bad.process = kHelperProcess;
        bad.session = kConsoleSession;
        check(StaffPanelLink::create(bad, {}) == nullptr, "zero generation rejected");

        bad.generation = 1;
        bad.rendezvous = std::string(kAttempt);
        check(StaffPanelLink::create(bad, {}) == nullptr, "attempt == rendezvous rejected");

        bad.rendezvous = std::string(kRendezvous);
        bad.session = 0;
        check(StaffPanelLink::create(bad, {}) == nullptr, "Session 0 helper rejected");

        bad.session = kConsoleSession;
        bad.max_inbound_queue = 0;
        check(StaffPanelLink::create(bad, {}) == nullptr, "zero inbound queue bound rejected");
    }
}

void test_issue_linearization_and_live_deadline_renewal() {
    // 1. Paused peer verification after live dequeue + local revoke -> zero new live bytes.
    {
        Harness h(110);
        h.reach_active();
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const std::size_t attempts_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->write_attempts.size();
        }();
        const std::size_t checks_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->peer_checks;
        }();

        h.transport->arm_pause_next_peer_verify();
        const Time unix_now = h.transport->current_clock().unix_ms;
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'000, 1'000}) != 0,
              "live GRANT enqueued before paused verification");
        check(h.transport->wait_until([&] { return h.transport->peer_verify_paused; }),
              "I/O thread paused inside peer verification after dequeue");

        // Revoke while paused: must not deadlock (no transport op under Stop lock).
        h.link->revoke_local(StopReason::local_cancel);
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::local_cancel,
              "local revoke latched while peer verification paused");

        const std::size_t waits_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->wait_io_calls;
        }();
        h.transport->unpause_peer_verify();
        check(h.transport->wait_until([&] {
                  return !h.transport->peer_verify_paused
                      && h.transport->peer_checks > checks_before
                      && h.transport->wait_io_calls > waits_before;
              }),
              "I/O thread resumed past paused verification");

        std::lock_guard lock(h.transport->mutex);
        check(h.transport->write_attempts.size() == attempts_before,
              "zero new live bytes written after local revoke during peer verification");
    }

    // 2. Paused peer verification after live dequeue + send_foreground_stop -> zero live bytes, STOP sent.
    {
        Harness h(111);
        h.reach_active();
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const std::size_t attempts_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->write_attempts.size();
        }();

        h.transport->arm_pause_next_peer_verify();
        const Time unix_now = h.transport->current_clock().unix_ms;
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'000, 1'000}) != 0,
              "live GRANT dequeued before STOP");
        check(h.transport->wait_until([&] { return h.transport->peer_verify_paused; }),
              "paused during peer verification for live GRANT");

        const std::string stop_n = make_nonce(111);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto stop_cookie = h.check_cookie(h.link->send_foreground_stop(stop_wire), "priority STOP during verify");
        h.transport->unpause_peer_verify();

        const auto stop_done = h.expect_event<WriteCompletedEvent>("STOP written instead of suppressed live GRANT");
        check(stop_done.cookie == stop_cookie && stop_done.outcome == WriteOutcome::completed,
              "priority STOP completed cleanly");

        std::lock_guard lock(h.transport->mutex);
        check(h.transport->write_attempts.size() == attempts_before + 1
              && h.transport->write_attempts.back() == stop_wire,
              "only STOP written and zero live GRANT bytes emitted");
    }

    // 3. Paused peer verification after live dequeue + deadline expiry while paused -> zero new live bytes.
    {
        Harness h(112);
        h.reach_active();
        const Time base = h.transport->current_clock().mono;
        h.link->set_live_deadline(base + 500);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms == 500 && !h.transport->wake_signaled;
              }),
              "I/O loop observed live deadline");

        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const std::size_t attempts_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->write_attempts.size();
        }();
        const std::size_t checks_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->peer_checks;
        }();

        h.transport->arm_pause_next_peer_verify();
        const Time unix_now = h.transport->current_clock().unix_ms;
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'000, 1'000}) != 0,
              "live GRANT dequeued before expiry");
        check(h.transport->wait_until([&] { return h.transport->peer_verify_paused; }),
              "paused during peer verification before expiry");

        // Advance clock silently past deadline while paused (no revoke call).
        h.transport->advance_clock_silent(600);
        const std::size_t waits_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->wait_io_calls;
        }();
        h.transport->unpause_peer_verify();

        h.wait_stopped("fresh post-verification clock catches deadline expiry");
        check(h.link->stop_info()->reason == StopReason::deadline_expired,
              "deadline_expired latched at post-verification linearization point");
        check(h.wakes.has_priority(112), "priority wake fired on post-verification deadline expiry");
        check(h.transport->wait_until([&] {
                  return !h.transport->peer_verify_paused
                      && h.transport->peer_checks > checks_before
                      && h.transport->wait_io_calls > waits_before;
              }),
              "I/O loop settled after suppressing expired live write");

        std::lock_guard lock(h.transport->mutex);
        check(h.transport->write_attempts.size() == attempts_before,
              "zero new live bytes written when deadline expired during peer verification");
    }

    // 4. set_live_deadline: advancing past old deadline while waiting and immediately renewing must fail closed.
    {
        Harness h(113);
        h.reach_active();
        const Time base = h.transport->current_clock().mono;
        h.link->set_live_deadline(base + 500);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms == 500 && !h.transport->wake_signaled;
              }),
              "I/O thread waiting on old live deadline");

        // Advance clock past old deadline while waiting, then immediately attempt renewal.
        h.transport->advance_clock_silent(600);
        h.link->set_live_deadline(base + 5'000);
        check(h.link->stopped(), "renewing after prior deadline expired latches stop synchronously");
        check(h.link->stop_info()->reason == StopReason::deadline_expired,
              "prior-expired renewal records deadline_expired");
        check(h.wakes.has_priority(113), "priority wake on prior-expired renewal");

        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const Time unix_now = h.transport->current_clock().unix_ms;
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'000, 1'000}) == 0,
              "rejected renewal prevents any subsequent live grant");
    }

    // 5. set_live_deadline rejects missing clock, QPC rollback, and backward UTC with increasing QPC.
    {
        Harness h(114);
        h.reach_active();
        const Time future = h.transport->current_clock().mono + 5'000;
        {
            std::lock_guard lock(h.transport->mutex);
            h.transport->clock_missing = true;
        }
        h.link->set_live_deadline(future);
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::transport_error,
              "missing clock rejected by set_live_deadline");
        check(h.wakes.has_priority(114), "priority wake on missing clock in set_live_deadline");
    }
    {
        Harness h(115);
        h.reach_active();
        const Clocks c = h.transport->current_clock();
        h.transport->set_clock_silent(Clocks{c.mono - 1, c.unix_ms + 10});
        h.link->set_live_deadline(c.mono + 5'000);
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::transport_error,
              "QPC rollback rejected by set_live_deadline");
        check(h.wakes.has_priority(115), "priority wake on QPC rollback in set_live_deadline");
    }
    {
        Harness h(116);
        h.reach_active();
        const Clocks c = h.transport->current_clock();
        h.transport->set_clock_silent(Clocks{c.mono + 10, c.unix_ms - 5});
        h.link->set_live_deadline(c.mono + 5'000);
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::transport_error,
              "backward UTC with increasing QPC rejected by set_live_deadline");
        check(h.wakes.has_priority(116), "priority wake on UTC rollback in set_live_deadline");
    }
}

void test_boundary_completions_delayed_verify_utc_rollback_and_late_cleanup() {
    // 1. Late BEGUN write completion at STAGE/BEGIN boundary with BOTH write_ready and timeout due.
    {
        Harness h(120);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);

        h.transport->advance_clock(10);
        const Clocks obs = h.transport->current_clock();
        const std::string stage_wire = make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs, /*begin_ms=*/500);
        const std::string begin_wire = make_begin_wire(kBeginNonce, kAttempt, obs.unix_ms + 60'000);
        h.transport->push_bytes(stage_wire + begin_wire);

        const auto stage_ev = h.expect_event<MediaStageEvent>("STAGE before late BEGUN");
        check(h.validator->accept(stage_ev.stage, stage_ev.arrived_at).has_value(), "validator accepts STAGE");
        const auto begin_ev = h.expect_event<ForegroundCommandEvent>("BEGIN before late BEGUN");
        check(h.validator->confirm_foreground_begin(begin_ev.wire, begin_ev.arrived_at), "validator confirms BEGIN");
        const auto reply = h.host->receive(
            begin_ev.wire, h.peer_from(begin_ev.peer), begin_ev.arrived_at.mono, begin_ev.arrived_at.unix_ms);

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const auto begun_cookie = h.check_cookie(
            h.link->send_foreground_reply(reply, fg::Kind::begin, std::string(kBeginNonce)), "stalled BEGUN");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "BEGUN in flight");

        // Advance to exact STAGE begin_ms cutoff AND signal write_ready simultaneously.
        h.transport->advance_and_release_stalled_write(500);

        h.wait_stopped("late BEGUN at boundary latches deadline_expired");
        check(h.link->stop_info()->reason == StopReason::deadline_expired, "late BEGUN -> deadline_expired");
        check(h.wakes.has_priority(120), "priority wake on late BEGUN");
        const auto done = h.expect_event<WriteCompletedEvent>("late BEGUN outcome");
        check(done.cookie == begun_cookie && done.outcome == WriteOutcome::suppressed_after_stop,
              "late BEGUN must never report completed or enable ACTIVE");

        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, obs.unix_ms + 1'500, 1'000}) == 0,
              "ACTIVE/GRANT not enabled by late BEGUN");
    }

    // 2. Late CHECK completion at arrived_mono + visibility_ms boundary where outstanding_n2_ is the ONLY expired deadline.
    {
        Harness h(121);
        h.config.write_timeout_ms = 5'000;
        h.reach_active();
        h.link->set_live_deadline(h.transport->current_clock().mono + 10'000);

        const std::string c_nonce = make_nonce(121);
        h.transport->advance_clock(10);
        h.transport->push_bytes(fg::encode(fg::Kind::check, c_nonce));
        const auto chk = h.expect_event<ForegroundCommandEvent>("CHECK before late boundary");
        const auto reply = h.host->receive(
            chk.wire, h.peer_from(chk.peer), chk.arrived_at.mono, chk.arrived_at.unix_ms);

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const auto ck = h.check_cookie(
            h.link->send_foreground_reply(reply, fg::Kind::check, c_nonce, chk.arrived_at.mono), "stalled CHECK reply");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "CHECK reply in flight");

        // Advance to exact arrived_mono + visibility_ms (2000ms) while write_ready is also true.
        h.transport->advance_and_release_stalled_write(fg::visibility_ms);

        h.wait_stopped("late CHECK at arrival boundary latches deadline_expired");
        check(h.link->stop_info()->reason == StopReason::deadline_expired, "late CHECK -> deadline_expired");
        const auto done = h.expect_event<WriteCompletedEvent>("late CHECK suppressed");
        check(done.cookie == ck && done.outcome == WriteOutcome::suppressed_after_stop,
              "late CHECK must not succeed and erase the only expired deadline");
    }

    // 3. Late write completion at started_mono + write_timeout_ms boundary (shorter than live lease).
    {
        Harness h(122);
        h.config.write_timeout_ms = 400;
        h.reach_active();
        h.link->set_live_deadline(h.transport->current_clock().mono + 5'000);

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const Time unix_now = h.transport->current_clock().unix_ms;
        const auto gc = h.check_cookie(
            h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 2'000, 1'500}),
            "stalled GRANT for write_timeout boundary");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "GRANT in flight");

        h.transport->advance_and_release_stalled_write(400);
        h.wait_stopped("late GRANT at write_timeout_ms boundary stops link");
        check(h.link->stop_info()->reason == StopReason::deadline_expired, "write_timeout boundary -> deadline_expired");
        const auto done = h.expect_event<WriteCompletedEvent>("late GRANT outcome");
        check(done.cookie == gc && done.outcome == WriteOutcome::suppressed_after_stop,
              "started_mono write timeout enforced before commit");
    }

    // 4. Delayed read verification preserves original arrival time separately from post-verification time.
    {
        Harness h(123);
        h.config.write_timeout_ms = 5'000;
        h.reach_active();
        h.link->set_live_deadline(h.transport->current_clock().mono + 10'000);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms > 5'000 && !h.transport->wake_signaled;
              }),
              "live deadline settled");

        const Time arrived_expected = h.transport->current_clock().mono;
        h.transport->set_peer_verify_clock_delta(300, 300, true);
        const std::string c_nonce = make_nonce(123);
        h.transport->push_bytes(fg::encode(fg::Kind::check, c_nonce));

        const auto chk = h.expect_event<ForegroundCommandEvent>("CHECK with delayed verification");
        check(chk.arrived_at.mono == arrived_expected,
              "delivered CHECK preserves true arrival timestamp separately from verification time");
        check(h.transport->current_clock().mono == arrived_expected + 300,
              "verification actually advanced clock by 300ms");

        const auto reply = h.host->receive(
            chk.wire, h.peer_from(chk.peer), chk.arrived_at.mono, chk.arrived_at.unix_ms);
        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const auto ck = h.check_cookie(
            h.link->send_foreground_reply(reply, fg::Kind::check, c_nonce, chk.arrived_at.mono),
            "CHECK reply after delayed read verification");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "CHECK reply pending");

        // Advance +1700ms -> now == arrived_expected + 2000 (exact original arrival deadline,
        // even though verified_at + 2000 would have been arrived_expected + 2300).
        h.transport->advance_and_release_stalled_write(1'700);
        h.wait_stopped("original arrival deadline enforced without stretching by verify delay");
        check(h.link->stop_info()->reason == StopReason::deadline_expired, "arrival deadline enforced");
        const auto done = h.expect_event<WriteCompletedEvent>("stretched CHECK rejected");
        check(done.cookie == ck && done.outcome == WriteOutcome::suppressed_after_stop,
              "CHECK reply past original arrival+visibility_ms rejected");
    }

    // 5. Delayed read verification past live deadline suppresses live dispatch completely.
    {
        Harness h(124);
        h.reach_active();
        h.link->set_live_deadline(h.transport->current_clock().mono + 400);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms == 400 && !h.transport->wake_signaled;
              }),
              "live deadline settled before delayed read verify");

        h.transport->set_peer_verify_clock_delta(500, 500, true);
        h.transport->push_bytes(fg::encode(fg::Kind::check, make_nonce(124)));
        h.wait_stopped("delayed read verification past deadline latches stop");
        check(h.link->stop_info()->reason == StopReason::deadline_expired, "delayed read verify -> deadline_expired");
        check(h.wakes.has_priority(124), "priority wake on delayed read verification expiry");
        check(h.link->drain_events().empty(), "zero live events dispatched after delayed read verification expiry");
    }

    // 6. Delayed post-write verification past live deadline prevents commit.
    {
        Harness h(125);
        h.reach_active();
        h.link->set_live_deadline(h.transport->current_clock().mono + 400);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms == 400 && !h.transport->wake_signaled;
              }),
              "live deadline settled before delayed write verify");

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const Time unix_now = h.transport->current_clock().unix_ms;
        const auto gc = h.check_cookie(
            h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 2'000, 1'500}),
            "stalled GRANT for delayed post-write verification");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "GRANT pending");

        // Post-write verify_peer_and_console advances past live_deadline.
        h.transport->set_peer_verify_clock_delta(500, 500, true);
        h.transport->release_stalled_write();
        h.wait_stopped("delayed post-write verification catches deadline expiry");
        check(h.link->stop_info()->reason == StopReason::deadline_expired, "delayed write verify -> deadline_expired");
        const auto done = h.expect_event<WriteCompletedEvent>("delayed post-write outcome");
        check(done.cookie == gc && done.outcome == WriteOutcome::suppressed_after_stop,
              "delayed post-write verification suppresses commit");
    }

    // 7. Backward UTC with increasing QPC rejected on I/O thread (both direct and during verification).
    {
        Harness h(126);
        h.reach_active();
        const Clocks c = h.transport->current_clock();
        const std::string active_wire = make_active_wire(kAttempt, kRun, kBeginNonce, 2, c);
        h.transport->set_clock_silent(Clocks{c.mono + 25, c.unix_ms - 10});
        h.transport->push_bytes(active_wire);
        h.wait_stopped("backward UTC with increasing QPC stops link");
        check(h.link->stop_info()->reason == StopReason::transport_error,
              "UTC rollback with increasing QPC -> transport_error");
        check(h.wakes.has_priority(126), "priority wake on UTC rollback");
        const auto closed = h.expect_event<LinkClosedEvent>("UTC rollback closes transport without live dispatch");
        check(closed.reason == StopReason::transport_error, "LinkClosedEvent reports transport_error on UTC rollback");
    }
    {
        Harness h(136);
        h.reach_active();
        const Clocks c = h.transport->current_clock();
        h.transport->set_peer_verify_clock_delta(20, -10, true);
        h.transport->push_bytes(make_active_wire(kAttempt, kRun, kBeginNonce, 2, c));
        h.wait_stopped("backward UTC during verification stops link");
        check(h.link->stop_info()->reason == StopReason::transport_error,
              "post-verification UTC rollback with increasing QPC -> transport_error");
        const auto closed = h.expect_event<LinkClosedEvent>("post-verification UTC rollback closes transport");
        check(closed.reason == StopReason::transport_error, "zero live ACTIVE dispatched on post-verify UTC rollback");
    }

    // 8. No positive late cleanup result: STA-supplied cleanup cutoff at write_ready boundary,
    //    delayed cleanup write verification, and delayed STOP_ACK verification.
    {
        Harness h(127);
        h.reach_active();
        h.link->revoke_local(StopReason::local_cancel);
        const Time base = h.transport->current_clock().mono;
        h.link->set_cleanup_deadline(base + 300);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms == 300 && !h.transport->wake_signaled;
              }),
              "STA cleanup cutoff active");

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const std::string stop_n = make_nonce(127);
        const std::string stop_wire = h.host->local_stop(stop_n, h.peer_from(h.connected->peer, false), base);
        const auto sc = h.check_cookie(h.link->send_foreground_stop(stop_wire), "stalled cleanup STOP");
        check(h.transport->wait_until([&] {
            return h.transport->write_pending && h.transport->waiting_for_io && !h.transport->wake_signaled;
        }), "cleanup STOP pending at the I/O wait");

        // Hit STA cleanup cutoff AND write_ready simultaneously.
        h.transport->advance_and_release_stalled_write(300);
        check(h.transport->wait_until([&] { return h.transport->closed; }), "late cleanup write closes transport");

        const auto done = h.expect_event<WriteCompletedEvent>("late cleanup STOP outcome");
        check(done.cookie == sc && done.outcome == WriteOutcome::failed,
              "no positive late cleanup STOP completion at STA cutoff");
        const auto closed = h.expect_event<LinkClosedEvent>("LinkClosedEvent after late cleanup STOP");
        check(closed.reason == StopReason::local_cancel, "preserves original stop reason on late cleanup close");
    }
    {
        Harness h(128);
        h.reach_active();
        h.link->revoke_local(StopReason::local_cancel);
        const Time base = h.transport->current_clock().mono;
        h.link->set_cleanup_deadline(base + 300);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms == 300 && !h.transport->wake_signaled;
              }),
              "STA cleanup cutoff active before delayed cleanup verify");

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const auto sc = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "stalled cleanup SETTLED");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "cleanup SETTLED pending");

        h.transport->set_peer_verify_clock_delta(400, 400, true);
        h.transport->release_stalled_write();
        check(h.transport->wait_until([&] { return h.transport->closed; }), "delayed cleanup verify closes transport");

        const auto done = h.expect_event<WriteCompletedEvent>("delayed cleanup SETTLED outcome");
        check(done.cookie == sc && done.outcome == WriteOutcome::failed,
              "no positive late cleanup SETTLED after delayed post-write verification");
        (void)h.expect_event<LinkClosedEvent>("LinkClosedEvent after delayed cleanup SETTLED");
    }
    {
        Harness h(129);
        h.reach_active();
        const std::string stop_n = make_nonce(129);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto sc = h.check_cookie(h.link->send_foreground_stop(stop_wire), "STOP before late ACK");
        const auto done = h.expect_event<WriteCompletedEvent>("STOP written before late ACK");
        check(done.cookie == sc && done.outcome == WriteOutcome::completed, "STOP written");

        const Time base = h.transport->current_clock().mono;
        h.link->set_cleanup_deadline(base + 200);
        check(h.transport->wait_until([&] {
                  return h.transport->last_wait_timeout_ms == 200 && !h.transport->wake_signaled;
              }),
              "STA cleanup cutoff settled before late STOP_ACK");

        h.transport->set_peer_verify_clock_delta(250, 250, true);
        h.transport->push_bytes(fg::encode(fg::Kind::stop_ack, stop_n));
        check(h.transport->wait_until([&] { return h.transport->closed; }), "late STOP_ACK closes transport");
        const auto closed = h.expect_event<LinkClosedEvent>("late STOP_ACK never delivered");
        check(closed.reason == StopReason::local_cancel, "unconfirmed late STOP_ACK delivers only LinkClosedEvent");
    }
}

void test_read_priority_anti_starvation_and_begun_before_crossed_active() {
    // 1. Live write burst must not starve ready REVOKE.
    {
        Harness h(130);
        h.reach_active();
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const Time unix_now = h.transport->current_clock().unix_ms;

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        check(h.link->send_media_grant(media::GrantMessage{scope, 1, 10, unix_now + 1'500, 1'000}) != 0,
              "initial in-flight GRANT");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "initial GRANT in flight");

        for (Time seq = 2; seq <= 16; ++seq) {
            check(h.link->send_media_grant(media::GrantMessage{scope, seq, 10 + seq, unix_now + 1'500, 1'000}) != 0,
                  "burst GRANT queued");
        }
        const std::size_t attempts_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->write_attempts.size();
        }();

        // Release initial write AND make REVOKE ready simultaneously.
        h.transport->push_bytes_and_release_stalled_write(make_revoke_wire(kAttempt, kRun, kBeginNonce));

        h.wait_stopped("ready REVOKE preempts queued live write burst");
        check(h.link->stop_info()->reason == StopReason::service_revoked, "burst preempted by service_revoked");
        check(h.wakes.has_priority(130), "priority wake on burst REVOKE");
        const auto rev = h.expect_event<ServiceRevokeEvent>("ServiceRevokeEvent delivered past burst");
        check(rev.revoke.scope == scope, "REVOKE scope matches");

        std::lock_guard lock(h.transport->mutex);
        check(h.transport->write_attempts.size() == attempts_before,
              "zero queued burst GRANTs written once REVOKE was ready");
    }

    // 2. Continuous repeated wakes must not starve ready REVOKE.
    {
        Harness h(131);
        h.reach_active();
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};

        std::atomic<bool> stop_spam{false};
        std::atomic<std::size_t> spam_count{0};
        std::thread spammer([&] {
            while (!stop_spam.load(std::memory_order_relaxed)) {
                {
                    std::lock_guard lock(h.transport->mutex);
                    h.transport->wake_signaled = true;
                }
                h.transport->cv.notify_all();
                spam_count.fetch_add(1, std::memory_order_relaxed);
                std::this_thread::yield();
            }
        });

        const auto spin_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (spam_count.load(std::memory_order_relaxed) < 10
            && std::chrono::steady_clock::now() < spin_deadline) {
            std::this_thread::yield();
        }

        h.transport->push_bytes(make_revoke_wire(kAttempt, kRun, kBeginNonce));
        h.wait_stopped("REVOKE processed despite continuous repeated wakes");
        stop_spam.store(true, std::memory_order_relaxed);
        spammer.join();

        check(h.link->stop_info()->reason == StopReason::service_revoked, "repeated wakes did not starve REVOKE");
        check(h.wakes.has_priority(131), "priority wake on REVOKE under wake spam");
        const auto rev = h.expect_event<ServiceRevokeEvent>("ServiceRevokeEvent delivered under wake spam");
        check(rev.revoke.scope == scope, "REVOKE preserved under repeated wakes");
    }

    // 3. Prior completed BEGUN must be accounted for BEFORE crossed ACTIVE ready simultaneously.
    {
        Harness h(132);
        h.connect_and_show();
        h.do_hello();
        h.do_check(2, fg::Kind::visible);
        h.do_prepare();
        h.complete_prep_and_report(3);

        h.transport->advance_clock(10);
        const Clocks obs = h.transport->current_clock();
        const std::string stage_wire = make_stage_wire(kAttempt, kRun, kBeginNonce, 1, obs);
        const std::string begin_wire = make_begin_wire(kBeginNonce, kAttempt, obs.unix_ms + 60'000);
        h.transport->push_bytes(stage_wire + begin_wire);

        const auto stage_ev = h.expect_event<MediaStageEvent>("STAGE before BEGUN+ACTIVE race");
        check(h.validator->accept(stage_ev.stage, stage_ev.arrived_at).has_value(), "validator accepts STAGE");
        const auto begin_ev = h.expect_event<ForegroundCommandEvent>("BEGIN before BEGUN+ACTIVE race");
        check(h.validator->confirm_foreground_begin(begin_ev.wire, begin_ev.arrived_at), "validator confirms BEGIN");
        const auto reply = h.host->receive(
            begin_ev.wire, h.peer_from(begin_ev.peer), begin_ev.arrived_at.mono, begin_ev.arrived_at.unix_ms);

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        const auto begun_cookie = h.check_cookie(
            h.link->send_foreground_reply(reply, fg::Kind::begin, std::string(kBeginNonce)),
            "stalled BEGUN before crossed ACTIVE");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "BEGUN pending");

        // Complete BEGUN AND deliver crossed ACTIVE in the read queue simultaneously.
        h.transport->push_bytes_and_release_stalled_write(make_active_wire(kAttempt, kRun, kBeginNonce, 2, obs));

        const auto begun_done = h.expect_event<WriteCompletedEvent>("completed BEGUN accounted for first");
        check(begun_done.cookie == begun_cookie && begun_done.outcome == WriteOutcome::completed,
              "BEGUN committed cleanly");
        check(h.host->commit_reply(begun_done.nonce, h.peer_from(begun_done.peer), begun_done.completed_at.mono),
              "Host commits BEGUN");

        const auto active_ev = h.expect_event<MediaActiveEvent>("crossed ACTIVE accepted after completed BEGUN");
        check(active_ev.active.snapshot == 2, "ACTIVE snapshot 2 delivered without false protocol_violation");
        check(h.validator->accept(active_ev.active, active_ev.arrived_at).has_value(), "validator accepts ACTIVE");
        check(!h.link->stopped(), "link remains live after completed BEGUN + crossed ACTIVE");
    }
}

void test_malformed_stop_priority_stop_and_ack_matching() {
    // 1. Malformed or missing STOP bytes still latch local_cancel synchronously before validation,
    //    and do not burn stop_enqueued_ so a valid STOP can still follow.
    const std::array<std::string, 4> bad_stops{
        std::string{},
        std::string("BAD STOP LINE\n"),
        fg::encode(fg::Kind::check, make_nonce(140)),
        fg::encode(fg::Kind::stop, kAttempt),
    };
    for (std::size_t i = 0; i < bad_stops.size(); ++i) {
        const std::uint64_t gen = 140u + static_cast<std::uint64_t>(i);
        Harness h(gen);
        h.reach_active();
        const std::size_t attempts_before = [&] {
            std::lock_guard lock(h.transport->mutex);
            return h.transport->write_attempts.size();
        }();
        check(h.link->send_foreground_stop(bad_stops[i]) == 0, "malformed/missing STOP returns 0");
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::local_cancel,
              "malformed/missing STOP still latches local_cancel synchronously");
        check(h.wakes.has_priority(gen), "priority wake fired on malformed/missing STOP");

        // Follow-up valid STOP still succeeds on the clean pipe.
        const std::string stop_n = make_nonce(150 + static_cast<unsigned>(i));
        const std::string valid_stop = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto stop_cookie = h.check_cookie(
            h.link->send_foreground_stop(valid_stop), "valid STOP succeeds after malformed attempt");
        const auto done = h.expect_event<WriteCompletedEvent>("valid STOP completed");
        check(done.cookie == stop_cookie && done.outcome == WriteOutcome::completed, "valid STOP written");

        std::lock_guard lock(h.transport->mutex);
        check(h.transport->write_attempts.size() == attempts_before + 1
              && h.transport->write_attempts.back() == valid_stop,
              "malformed STOP bytes were never written to transport");
    }

    // 2. Priority STOP dispatches ahead of a full cleanup queue, and fails explicitly when impossible.
    {
        Harness h(145);
        h.config.max_cleanup_queue = 2;
        h.reach_active();
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const std::vector<std::uint8_t> ev0{'m', '0'};
        const std::vector<std::uint8_t> ev1{'s', '1'};

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        h.transport->queue_write_policy(FakeWritePolicy{FakeWritePolicy::Mode::complete_now});

        const auto c0 = h.check_cookie(
            h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::manifest, ev0}),
            "in-flight initial evidence");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "c0 in flight");

        const auto c1 = h.check_cookie(
            h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::stop, ev1}),
            "queued cleanup 1/2");
        const auto c2 = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "queued cleanup 2/2 (full)");

        // Even with cleanup queue 2/2 full, reserved priority STOP succeeds and jumps ahead of c1/c2.
        const std::string stop_n = make_nonce(160);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto c_stop = h.check_cookie(
            h.link->send_foreground_stop(stop_wire), "priority STOP reserved ahead of full cleanup queue");
        check(h.link->send_foreground_stop(fg::encode(fg::Kind::stop, make_nonce(161))) == 0,
              "duplicate STOP fails explicitly");

        h.transport->release_stalled_write();
        const auto d0 = h.expect_event<WriteCompletedEvent>("c0 done");
        check(d0.cookie == c0 && d0.outcome == WriteOutcome::completed, "c0 completed");

        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "priority STOP started next");
        h.transport->release_stalled_write();
        const auto ds = h.expect_event<WriteCompletedEvent>("priority STOP done ahead of queued cleanup");
        check(ds.cookie == c_stop && ds.outcome == WriteOutcome::completed, "priority STOP completed");

        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "c1 started after STOP");
        h.transport->release_stalled_write();
        const auto d1 = h.expect_event<WriteCompletedEvent>("c1 done");
        const auto d2 = h.expect_event<WriteCompletedEvent>("c2 done");
        check(d1.cookie == c1 && d1.outcome == WriteOutcome::completed, "c1 completed");
        check(d2.cookie == c2 && d2.outcome == WriteOutcome::completed, "c2 completed");

        std::lock_guard lock(h.transport->mutex);
        const auto& attempts = h.transport->write_attempts;
        check(attempts.size() >= 4, "all 4 writes attempted");
        const std::size_t n = attempts.size();
        check(attempts[n - 3] == stop_wire
              && attempts[n - 2].find("EVIDENCE ") != std::string::npos
              && attempts[n - 1].find("SETTLED ") != std::string::npos,
              "priority STOP dispatched strictly ahead of queued cleanup items");
    }
    {
        // Priority STOP fails explicitly when STA-supplied cleanup cutoff already expired,
        // while still latching local_cancel synchronously.
        Harness h(148);
        h.reach_active();
        const Time base = h.transport->current_clock().mono;
        h.link->set_cleanup_deadline(base + 100);
        h.transport->advance_clock_silent(150);
        const std::string stop_wire = h.host->local_stop(
            make_nonce(165), h.peer_from(h.connected->peer, false), base + 150);
        check(h.link->send_foreground_stop(stop_wire) == 0,
              "STOP fails explicitly when cleanup cutoff already expired");
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::local_cancel,
              "expired cleanup STOP still latches local_cancel synchronously");
        check(h.wakes.has_priority(148), "priority wake on expired cleanup STOP");
    }

    // 3. Mismatched STOP_ACK (even coalesced with matching STOP_ACK) and duplicate STOP_ACK rejected,
    //    preserving unconfirmed consequence.
    {
        Harness h(146);
        h.reach_active();
        const std::string stop_n = make_nonce(162);
        const std::string wrong_n = make_nonce(163);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto sc = h.check_cookie(h.link->send_foreground_stop(stop_wire), "STOP before bad ACK");
        const auto sd = h.expect_event<WriteCompletedEvent>("STOP done before bad ACK");
        check(sd.cookie == sc && sd.outcome == WriteOutcome::completed, "STOP written");

        // Coalesced mismatched STOP_ACK followed by matching STOP_ACK: mismatch closes link and
        // preserves unconfirmed consequence (zero StopAckEvent delivered).
        h.transport->push_bytes(fg::encode(fg::Kind::stop_ack, wrong_n)
            + fg::encode(fg::Kind::stop_ack, stop_n));
        check(h.transport->wait_until([&] { return h.transport->closed; }), "mismatched STOP_ACK closes transport");
        const auto closed = h.expect_event<LinkClosedEvent>("no StopAckEvent delivered on mismatched ACK");
        check(closed.reason == StopReason::local_cancel && h.link->stop_info()->transport_closed,
              "mismatched STOP_ACK preserves unconfirmed Stop consequence");
    }
    {
        Harness h(147);
        h.reach_active();
        const std::string stop_n = make_nonce(164);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto sc = h.check_cookie(h.link->send_foreground_stop(stop_wire), "STOP before duplicate ACK");
        const auto sd = h.expect_event<WriteCompletedEvent>("STOP done before duplicate ACK");
        check(sd.cookie == sc && sd.outcome == WriteOutcome::completed, "STOP written");

        h.transport->push_bytes(fg::encode(fg::Kind::stop_ack, stop_n));
        const auto ack = h.expect_event<StopAckEvent>("first matching STOP_ACK delivered once");
        check(ack.nonce == stop_n, "first STOP_ACK nonce matches stop_nonce_");

        // Duplicate STOP_ACK must be rejected and close the transport without delivering a second ACK.
        h.transport->push_bytes(fg::encode(fg::Kind::stop_ack, stop_n));
        check(h.transport->wait_until([&] { return h.transport->closed; }), "duplicate STOP_ACK closes transport");
        const auto closed = h.expect_event<LinkClosedEvent>("zero second StopAckEvent on duplicate");
        check(closed.reason == StopReason::local_cancel, "duplicate STOP_ACK closes link");
    }
}

void test_cleanup_overflow_reserved_closed_hung_drain_and_true_timeout() {
    // 1. Full ordered cleanup queue (max_cleanup_queue = 2) -> zero dropped events,
    //    affected receipt marked indeterminate, reserved LinkClosedEvent delivered strictly last.
    {
        Harness h(150);
        h.config.max_cleanup_queue = 2;
        h.reach_active();
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const std::vector<std::uint8_t> ev{'e', 'v'};

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        h.transport->queue_write_policy(FakeWritePolicy{FakeWritePolicy::Mode::complete_now});
        h.transport->queue_write_policy(FakeWritePolicy{FakeWritePolicy::Mode::complete_now});

        const std::string stop_n = make_nonce(170);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto c_stop = h.check_cookie(h.link->send_foreground_stop(stop_wire), "stalled STOP for overflow");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "STOP in flight");

        const auto c1 = h.check_cookie(
            h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::stop, ev}),
            "queued evidence 1/2");
        const auto c2 = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "queued settled 2/2");

        // Release without draining STA: c_stop (1/2), c1 (2/2), c2 overflows -> indeterminate + reserved close.
        h.transport->release_stalled_write();
        check(h.transport->wait_until([&] { return h.transport->closed; }), "cleanup overflow closes transport");

        const auto d_stop = h.expect_event<WriteCompletedEvent>("ordered 1: STOP");
        const auto d1 = h.expect_event<WriteCompletedEvent>("ordered 2: EVIDENCE");
        const auto d2 = h.expect_event<WriteCompletedEvent>("ordered 3: overflowed SETTLED indeterminate");
        const auto closed = h.expect_event<LinkClosedEvent>("ordered 4: reserved LinkClosedEvent");
        check(d_stop.cookie == c_stop && d_stop.outcome == WriteOutcome::completed && !d_stop.indeterminate,
              "STOP receipt ordered first and clean");
        check(d1.cookie == c1 && d1.outcome == WriteOutcome::completed && !d1.indeterminate,
              "EVIDENCE receipt ordered second and clean");
        check(d2.cookie == c2 && d2.outcome == WriteOutcome::ambiguous_partial && d2.indeterminate,
              "overflowed SETTLED receipt preserved and marked indeterminate");
        check(closed.reason == StopReason::local_cancel && closed.cleanup_overflow,
              "reserved LinkClosedEvent delivered last with cleanup_overflow flagged");
    }

    // 2. max_cleanup_queue = 1: overflowing STOP receipt marked indeterminate, remaining queued SETTLED
    //    not dropped (failed), and reserved LinkClosedEvent delivered strictly last.
    {
        Harness h(151);
        h.config.max_cleanup_queue = 1;
        h.reach_active();
        const media::Scope scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
        const std::vector<std::uint8_t> ev{'m', '1'};

        h.transport->queue_write_policy(FakeWritePolicy{
            FakeWritePolicy::Mode::stall_until_cancel_or_release, 0, Transport::WriteStatus::not_written});
        h.transport->queue_write_policy(FakeWritePolicy{FakeWritePolicy::Mode::complete_now});
        h.transport->queue_write_policy(FakeWritePolicy{FakeWritePolicy::Mode::complete_now});

        const auto c_ev = h.check_cookie(
            h.link->send_media_evidence(media::EvidenceMessage{scope, media::EvidenceKind::manifest, ev}),
            "in-flight evidence filling 1/1 queue");
        check(h.transport->wait_until([&] { return h.transport->write_pending; }), "c_ev in flight");

        const auto c_set = h.check_cookie(
            h.link->send_media_settled(media::SettledMessage{scope, true, true, true}),
            "queued settled 1/1");
        const std::string stop_n = make_nonce(171);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto c_stop = h.check_cookie(
            h.link->send_foreground_stop(stop_wire), "priority STOP ahead of settled");

        h.transport->release_stalled_write();
        check(h.transport->wait_until([&] { return h.transport->closed; }), "1/1 overflow closes transport");

        const auto d_ev = h.expect_event<WriteCompletedEvent>("1/1 ordered: manifest completed");
        const auto d_stop = h.expect_event<WriteCompletedEvent>("1/1 overflowed: STOP indeterminate");
        const auto d_set = h.expect_event<WriteCompletedEvent>("1/1 remaining: SETTLED failed");
        const auto closed = h.expect_event<LinkClosedEvent>("1/1 terminal: reserved LinkClosedEvent");
        check(d_ev.cookie == c_ev && d_ev.outcome == WriteOutcome::completed, "c_ev preserved first");
        check(d_stop.cookie == c_stop && d_stop.outcome == WriteOutcome::ambiguous_partial && d_stop.indeterminate,
              "overflowed STOP receipt marked indeterminate");
        check(d_set.cookie == c_set && d_set.outcome == WriteOutcome::failed,
              "remaining queued SETTLED failed without being dropped");
        check(closed.cleanup_overflow, "reserved LinkClosedEvent delivered last");
    }
    {
        // 2b. max_cleanup_queue = 1 filled by STOP receipt before peer EOF -> reserved LinkClosedEvent
        //     is still delivered strictly after the ordered STOP receipt with zero dropped events.
        Harness h(156);
        h.config.max_cleanup_queue = 1;
        h.reach_active();
        const std::string stop_n = make_nonce(172);
        const std::string stop_wire = h.host->local_stop(
            stop_n, h.peer_from(h.connected->peer, false), h.transport->current_clock().mono);
        const auto c_stop = h.check_cookie(h.link->send_foreground_stop(stop_wire), "STOP fills 1/1 queue");
        check(h.transport->wait_until([&] {
                  return !h.transport->write_pending
                      && !h.transport->completed_writes.empty()
                      && h.transport->completed_writes.back() == stop_wire;
              }),
              "STOP completed into 1/1 cleanup queue");

        // Without draining STA, close via peer EOF -> LinkClosedEvent uses reserved terminal slot.
        h.transport->push_eof();
        check(h.transport->wait_until([&] { return h.transport->closed; }), "peer EOF closes transport");

        const auto d_stop = h.expect_event<WriteCompletedEvent>("1/1 STOP preserved before EOF close");
        const auto closed = h.expect_event<LinkClosedEvent>("reserved LinkClosedEvent delivered after full 1/1 queue");
        check(d_stop.cookie == c_stop && d_stop.outcome == WriteOutcome::completed, "STOP receipt intact");
        check(closed.reason == StopReason::local_cancel && !closed.cleanup_overflow,
              "reserved terminal LinkClosedEvent delivered without dropping STOP receipt");
    }

    // 3. Intentionally hung close_and_drain(): priority wake and LinkClosedEvent arrive BEFORE drain returns,
    //    and STA shutdown()/destructor returns boundedly while keeping transport alive to genuine completion.
    {
        Harness h(152);
        h.config.shutdown_wait_ms = 60;
        h.reach_active();
        {
            std::lock_guard lock(h.transport->mutex);
            h.transport->block_close_and_drain = true;
        }
        h.transport->push_eof();
        check(h.transport->wait_until([&] { return h.transport->close_and_drain_entered; }),
              "I/O thread entered intentionally hung close_and_drain()");

        // Even while close_and_drain() is hung, stop latch, priority wake, and LinkClosedEvent are already delivered!
        check(h.link->stopped() && h.link->stop_info()->reason == StopReason::peer_eof,
              "stop latched before hung drain");
        check(h.wakes.has_priority(152), "priority wake notified BEFORE hung drain");
        const auto closed = h.expect_event<LinkClosedEvent>("LinkClosedEvent available during hung drain");
        check(closed.reason == StopReason::peer_eof, "LinkClosedEvent reports peer_eof");

        // STA shutdown() + destruction must NOT hang on the stuck drain.
        const auto t0 = std::chrono::steady_clock::now();
        h.link->shutdown();
        const std::size_t wakes_at_shutdown = h.wakes.count();
        h.link.reset();
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        check(elapsed < std::chrono::milliseconds(1'500),
              "bounded STA shutdown offloaded hung drain without stalling STA");
        {
            std::lock_guard lock(h.transport->mutex);
            check(!h.transport->close_and_drain_exited && !h.transport->transport_destroyed,
                  "transport and buffers kept alive while hung drain is still pending");
        }

        // Release hung drain and confirm offloaded teardown finishes cleanly.
        {
            std::lock_guard lock(h.transport->mutex);
            h.transport->release_close_and_drain = true;
        }
        h.transport->cv.notify_all();
        check(h.transport->wait_until([&] {
                  return h.transport->close_and_drain_exited && h.transport->transport_destroyed;
              }),
              "offloaded teardown completed and released transport after genuine drain completion");
        check(h.wakes.count() == wakes_at_shutdown, "zero callbacks fired after bounded shutdown");
    }

    // 4. True timeout-only tests with NO injected wake (fake wait_io honors timeout_ms).
    {
        // A. Startup deadline timeout with ZERO injected wakes after start().
        Harness h(153);
        h.config.startup_deadline_mono = h.transport->current_clock().mono + 40;
        {
            std::lock_guard lock(h.transport->mutex);
            h.transport->advance_clock_on_timeout = true;
        }
        h.start_link();
        (void)h.expect_event<ConnectedEvent>("ConnectedEvent before true timeout-only startup expiry");

        // Do NOT send panel_visible, advance_clock, or signal_wake: rely strictly on wait_io(timeout_ms).
        h.wait_stopped("startup deadline expires via true wait_io timeout with no injected wake");
        check(h.link->stop_info()->reason == StopReason::deadline_expired,
              "true timeout-only startup -> deadline_expired");
        check(h.wakes.has_priority(153), "priority wake on true timeout-only expiry");
        std::lock_guard lock(h.transport->mutex);
        check(h.transport->wait_io_timeouts >= 1, "FakeTransport::wait_io actually returned timeout");
    }
    {
        // B. Live deadline timeout with no injected wake after deadline update.
        Harness h(154);
        h.reach_active();
        {
            std::lock_guard lock(h.transport->mutex);
            h.transport->advance_clock_on_timeout = true;
        }
        const Time base = h.transport->current_clock().mono;
        h.link->set_live_deadline(base + 30);

        h.wait_stopped("live deadline expires via true wait_io timeout");
        check(h.link->stop_info()->reason == StopReason::deadline_expired,
              "true timeout-only live deadline -> deadline_expired");
        check(h.wakes.has_priority(154), "priority wake on true timeout-only live deadline");
        std::lock_guard lock(h.transport->mutex);
        check(h.transport->wait_io_timeouts >= 1, "live deadline used true wait_io timeout");
    }
    {
        // C. Cleanup deadline timeout with no injected wake after local revoke.
        Harness h(155);
        h.config.cleanup_timeout_ms = 30;
        h.reach_active();
        {
            std::lock_guard lock(h.transport->mutex);
            h.transport->advance_clock_on_timeout = true;
        }
        h.link->revoke_local(StopReason::local_cancel);
        check(h.transport->wait_until([&] { return h.transport->closed; }),
              "cleanup deadline closes transport via true wait_io timeout");
        const auto closed = h.expect_event<LinkClosedEvent>("LinkClosedEvent on true timeout-only cleanup expiry");
        check(closed.reason == StopReason::local_cancel, "true timeout-only cleanup preserves stop reason");
        std::lock_guard lock(h.transport->mutex);
        check(h.transport->wait_io_timeouts >= 1, "cleanup deadline used true wait_io timeout");
    }
}

} // namespace

int main() try {
    test_local_identity_and_utc_boundaries();
    test_full_sta_lifecycle_and_active_independent_of_check();
    test_fragmented_coalesced_and_crossed_reads();
    test_provisional_stale_scope_and_stage_interleaving();
    test_premature_active();
    test_revoke_suppresses_live_and_preserves_cleanup_after_ack();
    test_crossed_stop_ack_and_revoke();
    test_partial_writes_never_resent();
    test_stalled_peer_deadlines_and_cancel();
    test_overflow_eof_trust_loss_and_console_checks();
    test_io_teardown_and_stale_callbacks();
    test_issue_linearization_and_live_deadline_renewal();
    test_boundary_completions_delayed_verify_utc_rollback_and_late_cleanup();
    test_read_priority_anti_starvation_and_begun_before_crossed_active();
    test_malformed_stop_priority_stop_and_ack_matching();
    test_cleanup_overflow_reserved_closed_hung_drain_and_true_timeout();
    std::cout << "Passed " << g_checks << " staff panel link tests.\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
