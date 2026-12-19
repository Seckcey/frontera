#pragma once

// The peer's end of FPC1 on the pipe that FPL1 has verified. One thread reads and one writes, so a slow Agent never holds up
// the attempt, and both end at once when they are told to. It reads exactly up to Finish. What follows belongs to FPL1 again.

#include "staff_peer_control.hpp"

#include <deque>
#include <memory>
#include <mutex>
#include <thread>

namespace frontera::staff_peer::control {

class ControlPipe final : public Port {
public:
    static constexpr std::size_t max_waiting = 256; // Records in one direction that nobody has taken yet.

    ControlPipe(HANDLE pipe, const LaunchId& launch);
    ~ControlPipe() override; // Ends whatever is in progress. Nothing uses the pipe afterwards.
    ControlPipe(const ControlPipe&) = delete;
    ControlPipe& operator=(const ControlPipe&) = delete;

    HANDLE ready() const { return ready_.get(); } // Signaled while a message waits, and for good once the link has failed.
    std::optional<Message> next() override;
    // False when it may not be sent now, or when the Agent has stopped listening.
    bool send(const Message& message) override;
    bool failed() const override;
    void end() { fail(); } // From any thread. As if the Agent had gone.
    // Waits until everything that was accepted has left, and Finish was read. Then the pipe is free for FPL1.
    bool finished(DWORD wait_ms);
    const std::optional<Id>& attempt() const override { return attempt_; } // Known once Open was taken.

private:
    struct CloseLater { void operator()(HANDLE handle) const { if (handle) CloseHandle(handle); } };
    using Handle = std::unique_ptr<std::remove_pointer_t<HANDLE>, CloseLater>;

    void read();
    void write();
    void fail();

    HANDLE pipe_;
    LaunchId launch_;
    Handle abort_{CreateEventW(nullptr, TRUE, FALSE, nullptr)}, ready_{CreateEventW(nullptr, TRUE, FALSE, nullptr)}, wake_{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    mutable std::mutex lock_;
    std::deque<Message> received_;
    std::deque<std::vector<std::uint8_t>> waiting_;
    std::optional<Id> attempt_, from_; // Taken by the owner, and as the reader first saw it.
    Order order_;
    std::uint32_t sent_ = 0;
    bool failed_ = false, last_queued_ = false;
    std::thread reader_, writer_; // Last, so that everything above is there when they begin.
};

} // namespace frontera::staff_peer::control
