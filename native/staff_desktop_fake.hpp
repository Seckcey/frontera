#pragma once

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

} // namespace
