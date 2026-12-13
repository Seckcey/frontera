#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

#include "capture_state.hpp"
#include "protocol.hpp"

namespace frontera {

struct Screen {
    HMONITOR monitor = nullptr;
    RECT bounds{};

    unsigned width() const { return static_cast<unsigned>(bounds.right - bounds.left); }
    unsigned height() const { return static_cast<unsigned>(bounds.bottom - bounds.top); }
    std::uint64_t bytes() const { return std::uint64_t{width()} * height() * 4; }
};

std::optional<Screen> primary_screen();
bool desktop_available(DWORD session);
bool screen_unchanged(const Screen& screen);

class HeldInput {
public:
    bool dispatch(const Packet& packet, const Screen& screen);
    bool release();
    bool empty() const;

private:
    std::array<bool, 256> keys_{};
    std::array<bool, 3> buttons_{};
};

class CaptureWorker {
public:
    enum class Result { none, idle, pixels, failure };

    CaptureWorker(HWND window, UINT message, Screen screen, DWORD session, std::uint64_t deadline);
    ~CaptureWorker();
    CaptureWorker(const CaptureWorker&) = delete;
    CaptureWorker& operator=(const CaptureWorker&) = delete;

    void request_frame();
    bool renew(std::uint64_t deadline, std::uint64_t now);
    bool permitted(std::uint64_t now) const;
    CaptureEnd terminal_reason() const { return state_.recorded(); }
    void stop();
    bool finished() const { return finished_.load(); }
    Result take_result(std::vector<std::uint8_t>& pixels);

private:
    void run();

    HWND window_;
    UINT message_;
    Screen screen_;
    DWORD session_;
    CaptureState state_;
    std::atomic<bool> finished_{false};
    std::mutex lock_;
    std::condition_variable wake_;
    bool requested_ = false;
    Result result_ = Result::none;
    std::vector<std::uint8_t> pixels_;
    std::thread thread_;
};

} // namespace frontera
