#pragma once

// Carries whole records over one local pipe. One thread reads and one writes, so nobody who uses it ever waits for the other
// process, and both end at once when they are told to. What the records mean, and which may come next, is for the caller to
// check. All our private records begin the same way: four letters, the kind, a zero byte and the whole size.

#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace frontera::records {

class RecordPipe {
public:
    static constexpr std::size_t max_waiting = 256; // In one direction, that nobody has taken yet.

    // Does not own the pipe, which has to be overlapped. Reading ends after a record of the kind `last`, if one is given.
    RecordPipe(HANDLE pipe, std::array<char, 4> magic, std::size_t header, std::size_t largest, std::optional<std::uint8_t> last = std::nullopt);
    ~RecordPipe(); // Ends whatever is in progress. Nothing uses the pipe afterwards.
    RecordPipe(const RecordPipe&) = delete;
    RecordPipe& operator=(const RecordPipe&) = delete;

    HANDLE ready() const { return ready_.get(); } // Signaled while a record waits, and for good once the pipe has failed.
    std::optional<std::vector<std::uint8_t>> next(); // What arrived before a failure is still given.
    bool send(std::vector<std::uint8_t> record);     // False once the other end does not listen any more.
    bool failed() const;
    bool sent(DWORD wait_ms); // Everything that was accepted has left.

private:
    struct CloseLater { void operator()(HANDLE handle) const { if (handle) CloseHandle(handle); } };
    using Handle = std::unique_ptr<std::remove_pointer_t<HANDLE>, CloseLater>;

    void read();
    void write();
    void fail();

    HANDLE pipe_;
    std::array<char, 4> magic_;
    std::size_t header_, largest_;
    std::optional<std::uint8_t> last_;
    Handle abort_{CreateEventW(nullptr, TRUE, FALSE, nullptr)}, ready_{CreateEventW(nullptr, TRUE, FALSE, nullptr)}, wake_{CreateEventW(nullptr, FALSE, FALSE, nullptr)}, empty_{CreateEventW(nullptr, TRUE, TRUE, nullptr)};
    mutable std::mutex lock_;
    std::deque<std::vector<std::uint8_t>> received_, waiting_;
    bool failed_ = false;
    std::thread reader_, writer_; // Last, so that everything above is there when they begin.
};

} // namespace frontera::records
