#pragma once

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

} // namespace
