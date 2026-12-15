#pragma once

#include "foreground_trust.hpp"
#include "tunnel_panel_launch.hpp"

namespace frontera::tunnel_panel {

using tunnel_foreground::Time;

struct CloseHandleGuard {
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};
using Handle = std::unique_ptr<void, CloseHandleGuard>;

inline Time ticks() { return static_cast<Time>(GetTickCount64()); }

inline DWORD remaining(Time deadline) {
    return static_cast<DWORD>(std::clamp(deadline - ticks(), Time{0}, Time{MAXDWORD - 1}));
}

inline bool same_service(const foreground::PipePeer& first, const foreground::PipePeer& second) {
    return first.process != 0 && first.session == 0 && first == second;
}

inline foreground::PipePeer server_peer(HANDLE pipe) {
    foreground::PipePeer peer;
    if (!GetNamedPipeServerProcessId(pipe, &peer.process) || !GetNamedPipeServerSessionId(pipe, &peer.session)) return {};
    return peer;
}

class Line {
public:
    enum class State { partial, complete, invalid };

    State append(std::string_view chunk) {
        const auto state = next(chunk);
        return chunk.empty() ? state : State::invalid;
    }

    State next(std::string_view& chunk) {
        while (!complete_ && !chunk.empty()) {
            const auto byte = chunk.front();
            if (size_ == buffer_.size() || (byte != '\n' && (byte < ' ' || byte > '~'))) return State::invalid;
            buffer_[size_++] = byte;
            complete_ = byte == '\n';
            chunk.remove_prefix(1);
        }
        if (complete_) return State::complete;
        return size_ == buffer_.size() ? State::invalid : State::partial;
    }

    std::string_view wire() const { return {buffer_.data(), size_}; }
    void clear() { size_ = 0; complete_ = false; }

private:
    std::array<char, tunnel_foreground::maximum_frame> buffer_{};
    std::size_t size_ = 0;
    bool complete_ = false;
};

class Pipe {
public:
    explicit Pipe(HANDLE pipe) : pipe_(pipe == INVALID_HANDLE_VALUE ? nullptr : pipe) {}
    ~Pipe() {
        if (!pipe_) return;
        CancelIoEx(pipe_.get(), nullptr);
        pipe_.reset();
        read_.drain();
        write_.drain();
    }
    Pipe(const Pipe&) = delete;
    Pipe& operator=(const Pipe&) = delete;

    HANDLE get() const { return pipe_.get(); }
    bool valid() const { return pipe_ && read_.event() && write_.event(); }
    HANDLE read_event() const { return read_.event(); }
    HANDLE write_event() const { return write_.event(); }
    bool read_pending() const { return read_.active(); }
    bool write_pending() const { return write_.active(); }
    bool read() { return read_.begin(get(), read_bytes_.data(), static_cast<DWORD>(read_bytes_.size()), false); }

    std::optional<std::string_view> finish_read() {
        const auto bytes = read_.finish(get());
        if (!bytes || *bytes == 0 || *bytes > read_bytes_.size()) return std::nullopt;
        return std::string_view(read_bytes_.data(), *bytes);
    }

    bool write(std::string_view wire) {
        if (write_pending() || wire.empty() || wire.size() > write_bytes_.size()) return false;
        std::copy(wire.begin(), wire.end(), write_bytes_.begin());
        write_size_ = static_cast<DWORD>(wire.size());
        return write_.begin(get(), write_bytes_.data(), write_size_, true);
    }

    bool finish_write() { return write_.finish(get()) == write_size_; }

    bool end_write(Time deadline) {
        if (!write_pending()) return true;
        write_.cancel(get());
        if (WaitForSingleObject(write_event(), remaining(deadline)) != WAIT_OBJECT_0) return false;
        write_.finish(get());
        return !write_pending() && remaining(deadline) != 0;
    }

private:
    class Operation {
    public:
        HANDLE event() const { return event_.get(); }
        bool active() const { return active_; }

        bool begin(HANDLE pipe, char* buffer, DWORD size, bool write) {
            if (active_ || !event() || !ResetEvent(event())) return false;
            io_ = {};
            io_.hEvent = event();
            DWORD bytes = 0;
            const auto done = write ? WriteFile(pipe, buffer, size, &bytes, &io_)
                                    : ReadFile(pipe, buffer, size, &bytes, &io_);
            if (!done && GetLastError() != ERROR_IO_PENDING) return false;
            active_ = true;
            immediate_ = done ? std::optional(bytes) : std::nullopt;
            if (done) SetEvent(event());
            return true;
        }

        std::optional<DWORD> finish(HANDLE pipe) {
            if (!active_) return std::nullopt;
            auto result = immediate_;
            if (!result) {
                DWORD bytes = 0;
                if (GetOverlappedResult(pipe, &io_, &bytes, FALSE)) result = bytes;
                else if (GetLastError() == ERROR_IO_INCOMPLETE) return std::nullopt;
            }
            active_ = false;
            ResetEvent(event());
            return result;
        }

        void cancel(HANDLE pipe) { if (active_) CancelIoEx(pipe, &io_); }
        void drain() const { if (active_) WaitForSingleObject(event(), INFINITE); }

    private:
        const Handle event_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        OVERLAPPED io_{};
        std::optional<DWORD> immediate_;
        bool active_ = false;
    };

    Handle pipe_;
    Operation read_, write_;
    std::array<char, tunnel_foreground::maximum_frame> read_bytes_{}, write_bytes_{};
    DWORD write_size_ = 0;
};

} // namespace frontera::tunnel_panel
