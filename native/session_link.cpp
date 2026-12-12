#include "session_link.hpp"
#include "foreground_trust.hpp"

#include <mutex>
#include <thread>

namespace frontera::managed {
namespace {

struct CloseHandleGuard {
    void operator()(HANDLE value) const noexcept { CloseHandle(value); }
};
using Handle = std::unique_ptr<void, CloseHandleGuard>;

constexpr auto pipe_name = L"\\\\.\\pipe\\8WestIT.Frontera.Foreground.v1";

DWORD remaining(std::uint64_t deadline) {
    const auto now = GetTickCount64();
    return now < deadline ? static_cast<DWORD>(deadline - now) : 0;
}

bool wait_until(HANDLE cancel, HANDLE event, std::uint64_t deadline) {
    const HANDLE events[] = {cancel, event};
    const auto timeout = remaining(deadline);
    return timeout && WaitForMultipleObjects(ARRAYSIZE(events), events, FALSE, timeout) == WAIT_OBJECT_0 + 1
        && remaining(deadline);
}

foreground::PipePeer pipe_peer(HANDLE pipe) {
    foreground::PipePeer peer;
    if (!GetNamedPipeServerProcessId(pipe, &peer.process)
        || !GetNamedPipeServerSessionId(pipe, &peer.session)) return {};
    return peer;
}

bool trusted_pipe(HANDLE pipe, HANDLE canceled, std::uint64_t deadline) {
    struct Evidence {
        const Handle ready{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        std::atomic<bool> verified{false};
    };

    const auto peer = pipe_peer(pipe);
    if (!peer.process || peer.session != 0 || !remaining(deadline)) return false;
    auto evidence = std::make_shared<Evidence>();
    if (!evidence->ready) return false;
    // A slow trust provider cannot retain the pipe or delay cancellation.
    std::thread([evidence, peer] {
        try { evidence->verified.store(foreground::verify_service(peer)); } catch (...) {}
        SetEvent(evidence->ready.get());
    }).detach();
    return wait_until(canceled, evidence->ready.get(), deadline)
        && evidence->verified.load() && pipe_peer(pipe) == peer;
}

bool no_early_frame(HANDLE pipe) {
    DWORD waiting = 0;
    return PeekNamedPipe(pipe, nullptr, 0, nullptr, &waiting, nullptr) && waiting == 0;
}

class Operation {
public:
    DWORD run(HANDLE pipe, HANDLE canceled, std::uint64_t deadline, char* buffer, DWORD size, bool write) {
        if (WaitForSingleObject(canceled, 0) != WAIT_TIMEOUT || !remaining(deadline)
            || !event_ || !ResetEvent(event_.get())) return 0;
        io_ = {};
        io_.hEvent = event_.get();
        write_ = write;
        DWORD bytes = 0;
        const bool done = write ? WriteFile(pipe, buffer, size, &bytes, &io_) != FALSE
                                : ReadFile(pipe, buffer, size, &bytes, &io_) != FALSE;
        pending_ = !done && GetLastError() == ERROR_IO_PENDING;
        if (!done && !pending_) return 0;
        if (pending_) {
            if (!wait_until(canceled, event_.get(), deadline)) return 0;
            pending_ = false;
            if (!GetOverlappedResult(pipe, &io_, &bytes, FALSE)) return 0;
        }
        return WaitForSingleObject(canceled, 0) == WAIT_TIMEOUT && remaining(deadline) ? bytes : 0;
    }

    bool writing() const { return pending_ && write_; }

    void best_effort_stop(HANDLE pipe) {
        if (!event_) return;
        io_.hEvent = event_.get();
        DWORD bytes = 0;
        pending_ = !WriteFile(pipe, stop_frame.data(), static_cast<DWORD>(stop_frame.size()), &bytes, &io_)
            && GetLastError() == ERROR_IO_PENDING;
        if (pending_) WaitForSingleObject(event_.get(), 50);
    }

    // The kernel may still reference OVERLAPPED and its buffer after CancelIoEx.
    void drain() const {
        if (pending_) WaitForSingleObject(event_.get(), INFINITE);
    }

private:
    const Handle event_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED io_{};
    bool pending_ = false;
    bool write_ = false;
};

} // namespace

struct SessionLink::State {
    State(HWND window, UINT pending, UINT ended, Opening opening)
        : window_(window), pending_message_(pending), ended_message_(ended), owner_(GetCurrentThreadId()), opening_(opening) {}

    bool initialized() const { return canceled_ && approved_; }
    bool current() const { return ending_.load() == Ending::open && remaining(deadline_.load()); }

    void cancel(bool local) {
        auto open = Ending::open;
        ending_.compare_exchange_strong(open, local ? Ending::local_stop : Ending::failed);
        SetEvent(canceled_.get());
    }

    void detach() {
        cancel(true);
        const std::lock_guard guard(ui_);
        window_ = nullptr;
        clear_pending();
    }

    bool dispatch(const std::function<bool(const Command&)>& accept) {
        std::optional<Command> command;
        {
            const std::lock_guard guard(ui_);
            if (!current() || !window_ || GetCurrentThreadId() != owner_
                || GetWindowThreadProcessId(window_, nullptr) != owner_ || !pending_) {
                cancel(false);
                return false;
            }
            command.swap(pending_);
        }

        bool accepted = false;
        try { accepted = accept(*command); } catch (...) {}
        erase_ticket(*command);
        const std::lock_guard guard(ui_);
        if (!accepted || !current() || !window_ || GetWindowThreadProcessId(window_, nullptr) != owner_) {
            cancel(false);
            return false;
        }
        approved_at_.store(GetTickCount64());
        if (SetEvent(approved_.get())) return true;
        cancel(false);
        return false;
    }

    void run() {
        try {
            if (current()) {
                const auto raw = CreateFileW(pipe_name, 0x00100183, 0, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
                if (raw != INVALID_HANDLE_VALUE) {
                    Handle pipe(raw);
                    if (current() && trusted_pipe(pipe.get(), canceled_.get(), deadline_.load()) && current()) {
                        serve(std::move(pipe));
                        return;
                    }
                }
            }
        } catch (...) {
            // Failure to establish trust never sends protocol data.
        }
        finish();
    }

private:
    enum class Ending { open, local_stop, failed };

    bool post(UINT message) {
        return window_ && GetWindowThreadProcessId(window_, nullptr) == owner_
            && PostMessageW(window_, message, 0, 0);
    }

    void clear_pending() {
        if (pending_) erase_ticket(*pending_);
        pending_.reset();
    }

    void finish() {
        cancel(false);
        const std::lock_guard guard(ui_);
        clear_pending();
        post(ended_message_);
    }

    std::optional<std::uint64_t> ask_ui(const Request* request, std::uint64_t deadline) {
        {
            const std::lock_guard guard(ui_);
            if (!current() || !remaining(deadline) || pending_ || !ResetEvent(approved_.get())) return std::nullopt;
            pending_.emplace();
            if (request) {
                pending_->kind = request->kind;
                pending_->role = request->role;
                pending_->session.assign(request->session);
                pending_->host_key.assign(request->host_key);
            }
            if (!post(pending_message_)) return std::nullopt;
        }
        if (!wait_until(canceled_.get(), approved_.get(), deadline) || !current()) return std::nullopt;
        return approved_at_.load();
    }

    void serve(Handle pipe) {
        Lease lease(started_);
        std::array<char, max_frame> buffer{};
        Operation io;
        Operation ending;
        const auto send = [&](std::string_view text, std::uint64_t approval) {
            if (!current() || !no_early_frame(pipe.get())) return false;
            std::copy(text.begin(), text.end(), buffer.begin());
            return io.run(pipe.get(), canceled_.get(), std::min(lease.deadline(), approval + visibility_ms),
                          buffer.data(), static_cast<DWORD>(text.size()), true) == text.size();
        };
        bool sent_hello = false;
        try {
            const auto approved = ask_ui(nullptr, lease.deadline());
            sent_hello = approved && send(opening_frame(opening_), *approved);
            if (sent_hello && lease.greeted(GetTickCount64(), *approved)) {
                deadline_.store(lease.deadline());
                while (current()) {
                    Frame frame;
                    auto reading = Frame::State::partial;
                    while (reading == Frame::State::partial) {
                        const auto count = io.run(pipe.get(), canceled_.get(), lease.deadline(), buffer.data(),
                                                  static_cast<DWORD>(buffer.size()), false);
                        if (!count) break;
                        reading = frame.append({buffer.data(), count});
                        erase_bytes(buffer.data(), count);
                    }
                    if (reading != Frame::State::complete || !no_early_frame(pipe.get())) break;
                    const auto request = parse_request(frame.line());
                    if (!request || !lease.offer(*request, GetTickCount64())) break;
                    const auto visible = ask_ui(&*request, lease.deadline());
                    if (!visible || !send(reply_to(*request).line(), *visible)
                        || !lease.acknowledge(GetTickCount64(), *visible)) break;
                    deadline_.store(lease.deadline());
                }
            }
        } catch (...) {
            // Discard malformed or unapproved requests before relying on a receipt.
        }
        cancel(false);
        if (sent_hello && ending_.load() == Ending::local_stop && !io.writing())
            ending.best_effort_stop(pipe.get());
        CancelIoEx(pipe.get(), nullptr);
        pipe.reset();
        finish();
        io.drain();
        ending.drain();
        erase_bytes(buffer.data(), buffer.size());
    }

    HWND window_;
    const UINT pending_message_, ended_message_;
    const DWORD owner_;
    const Opening opening_;
    const Handle canceled_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    const Handle approved_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    const std::uint64_t started_{GetTickCount64()};
    std::atomic<std::uint64_t> deadline_{started_ + startup_ms};
    std::atomic<std::uint64_t> approved_at_{0};
    std::atomic<Ending> ending_{Ending::open};
    std::mutex ui_;
    std::optional<Command> pending_;
};

SessionLink::SessionLink() = default;

SessionLink::~SessionLink() {
    if (auto state = state_.load()) state->detach();
}

bool SessionLink::start(HWND window, UINT pending_message, UINT ended_message, Opening opening) {
    DWORD process = 0;
    if (started_ || !window || pending_message < WM_APP || ended_message < WM_APP || pending_message == ended_message
        || GetWindowThreadProcessId(window, &process) != GetCurrentThreadId() || process != GetCurrentProcessId()) return false;
    started_ = true;
    try {
        auto state = std::make_shared<State>(window, pending_message, ended_message, opening);
        if (!state->initialized()) return false;
        state_.store(state);
        std::thread([state] { state->run(); }).detach();
        return true;
    } catch (...) {
        if (auto state = state_.exchange({})) state->detach();
        return false;
    }
}

bool SessionLink::dispatch(const std::function<bool(const Command&)>& accept) {
    const auto state = state_.load();
    return state && state->dispatch(accept);
}

bool SessionLink::current() const {
    const auto state = state_.load();
    return state && state->current();
}

void SessionLink::stop() {
    if (auto state = state_.load()) state->cancel(true);
}

} // namespace frontera::managed
