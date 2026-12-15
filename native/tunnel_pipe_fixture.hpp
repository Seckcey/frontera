#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include "tunnel_web_protocol.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <string_view>

namespace frontera::tunnel_pipe_fixture {

namespace n2 = tunnel_foreground;
namespace h2 = tunnel_web;
using n2::Time;

inline std::optional<h2::Clocks> clock_sample() {
    LARGE_INTEGER counter{}, frequency{};
    if (!QueryPerformanceCounter(&counter) || !QueryPerformanceFrequency(&frequency) || counter.QuadPart < 0
        || frequency.QuadPart <= 0 || frequency.QuadPart > std::numeric_limits<Time>::max() / 1000) return {};
    const auto quotient = counter.QuadPart / frequency.QuadPart;
    if (quotient > std::numeric_limits<Time>::max() / 1000) return {};
    const auto elapsed = h2::checked_add(quotient * 1000, (counter.QuadPart % frequency.QuadPart) * 1000 / frequency.QuadPart);
    FILETIME wall{};
    GetSystemTimePreciseAsFileTime(&wall);
    const auto ticks = (std::uint64_t{wall.dwHighDateTime} << 32) | wall.dwLowDateTime;
    constexpr auto epoch = 11'644'473'600'000ull;
    const auto millis = ticks / 10'000;
    if (!elapsed || millis <= epoch || millis - epoch > std::uint64_t{h2::maximum_wire_integer}) return {};
    return h2::Clocks{*elapsed, static_cast<Time>(millis - epoch)};
}

template<std::size_t Count>
std::optional<std::array<std::string_view, Count>> split(std::string_view wire) {
    if (wire.empty() || wire.back() != '\n') return {};
    wire.remove_suffix(1);
    std::array<std::string_view, Count> fields{};
    for (std::size_t i = 0; i < Count; ++i) {
        const auto space = wire.find(' ');
        if (wire.empty() || space == 0 || (space == wire.npos) != (i == Count - 1)) return {};
        fields[i] = wire.substr(0, space);
        if (i != Count - 1) wire.remove_prefix(space + 1);
    }
    return fields;
}

enum class FrameError { none, boundary_eof, timeout, malformed, io };

class Frames {
public:
    Frames(HANDLE read, HANDLE write) : read_(read), write_(write) {}

    bool valid() const {
        return read_ && write_ && read_ != INVALID_HANDLE_VALUE && write_ != INVALID_HANDLE_VALUE
            && read_ != write_ && GetFileType(read_) == FILE_TYPE_PIPE && GetFileType(write_) == FILE_TYPE_PIPE;
    }

    FrameError error() const { return error_; }

    std::optional<std::string> read(Time deadline) {
        error_ = FrameError::none;
        if (++received_ > 16) return fail(FrameError::malformed);
        for (;;) {
            const auto now = clock_sample();
            if (!now) return fail(FrameError::io);
            if (now->mono >= deadline) return fail(FrameError::timeout);
            const auto end = pending_.find('\n');
            if (end != pending_.npos) {
                if (end >= n2::maximum_frame ||
                    !std::all_of(pending_.begin(), pending_.begin() + end, [](char c) { return c >= ' ' && c <= '~'; }))
                    return fail(FrameError::malformed);
                auto wire = pending_.substr(0, end + 1);
                pending_.erase(0, end + 1);
                return wire;
            }
            if (pending_.size() >= n2::maximum_frame) return fail(FrameError::malformed);

            DWORD available = 0;
            if (!PeekNamedPipe(read_, nullptr, 0, nullptr, &available, nullptr)) return read_error();
            if (!available) {
                Sleep(2);
                continue;
            }
            std::array<char, 512> chunk{};
            DWORD size = 0;
            if (!ReadFile(read_, chunk.data(), std::min(available, static_cast<DWORD>(chunk.size())), &size, nullptr))
                return read_error();
            if (!size) return fail(FrameError::io);
            pending_.append(chunk.data(), size);
        }
    }

    bool write(std::string_view wire, Time deadline) {
        const auto before = clock_sample();
        if (!before || before->mono >= deadline || ++sent_ > 16 || wire.empty() || wire.size() > n2::maximum_frame
            || wire.back() != '\n') return false;
        DWORD sent = 0;
        // These synchronous writes occur only on the worker. The owner watchdog
        // closes the dedicated job if the pipe peer ever stalls.
        if (!WriteFile(write_, wire.data(), static_cast<DWORD>(wire.size()), &sent, nullptr) || sent != wire.size()) return false;
        const auto after = clock_sample();
        return after && after->mono < deadline && after->mono >= before->mono && after->unix_ms >= before->unix_ms;
    }

private:
    std::optional<std::string> fail(FrameError error) {
        error_ = error;
        return {};
    }

    std::optional<std::string> read_error() {
        const auto error = GetLastError();
        if (error != ERROR_BROKEN_PIPE && error != ERROR_PIPE_NOT_CONNECTED) return fail(FrameError::io);
        return fail(pending_.empty() ? FrameError::boundary_eof : FrameError::malformed);
    }

    HANDLE read_, write_;
    std::string pending_;
    FrameError error_ = FrameError::none;
    unsigned sent_ = 0, received_ = 0;
};

enum class SnapshotError { none, malformed, stale };

struct Snapshot {
    Time sequence, observed, unix_ms, native_until, poll_until, offer_until, hard_until, visible_until, join_until, begin_until;

    Time grant_bound() const {
        return std::min({native_until, hard_until, join_until, begin_until ? begin_until : join_until});
    }

    Time cutoff() const { return std::min({grant_bound(), poll_until, offer_until, visible_until}); }

    static std::optional<Snapshot> read(std::string_view wire, std::string_view attempt, std::string_view prepare,
        std::string_view begin, bool active, h2::Clocks now, SnapshotError& error) {
        error = SnapshotError::malformed;
        const auto fields = split<15>(wire);
        if (!fields || (*fields)[0] != "FTP2" || (*fields)[1] != (active ? "ACTIVE" : "STAGE")
            || (*fields)[2] != attempt || (*fields)[3] != prepare || !n2::nonce_valid((*fields)[4])
            || (!begin.empty() && (*fields)[4] != begin)) return {};
        std::array<Time, 10> numbers{};
        for (std::size_t i = 0; i < numbers.size(); ++i) {
            const auto value = h2::wire_number((*fields)[i + 5], active && i == 9);
            if (!value) return {};
            numbers[i] = *value;
        }
        const auto [sequence, observed, unix_ms, native, poll, offer, hard, visible, join, begin_until] = numbers;
        const Snapshot found{sequence, observed, unix_ms, native, poll, offer, hard, visible, join, begin_until};
        if (sequence != (active ? 2 : 1)
            || (active ? begin_until != 0 : begin_until > visible || begin_until == 0)
            || visible <= observed || visible - observed > n2::visibility_ms
            || join <= observed || join - observed > 12'000 || observed >= found.cutoff()) return {};

        error = SnapshotError::stale;
        if (observed > now.mono || now.mono - observed > n2::visibility_ms
            || unix_ms > now.unix_ms || now.unix_ms - unix_ms > n2::visibility_ms || now.mono >= found.cutoff()) return {};
        const auto drift = (now.mono - observed) - (now.unix_ms - unix_ms);
        if (drift < -50 || drift > 50) return {};
        error = SnapshotError::none;
        return found;
    }
};

} // namespace frontera::tunnel_pipe_fixture
