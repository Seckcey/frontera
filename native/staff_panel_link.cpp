#include "staff_panel_link.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <source_location>
#include <utility>

namespace frontera::staff_panel {
namespace {

using tunnel_foreground::Kind;

std::optional<Clocks> read_win32_clocks() {
    LARGE_INTEGER frequency{};
    LARGE_INTEGER counter{};
    if (QueryPerformanceFrequency(&frequency) == FALSE
        || QueryPerformanceCounter(&counter) == FALSE
        || frequency.QuadPart <= 0
        || counter.QuadPart < 0) {
        return std::nullopt;
    }

    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER ticks100ns{};
    ticks100ns.LowPart = ft.dwLowDateTime;
    ticks100ns.HighPart = ft.dwHighDateTime;

    constexpr std::uint64_t unix_epoch_100ns = 116'444'736'000'000'000ULL;
    if (ticks100ns.QuadPart < unix_epoch_100ns) {
        return std::nullopt;
    }
    const std::uint64_t unix_ms = (ticks100ns.QuadPart - unix_epoch_100ns) / 10'000ULL;
    if (unix_ms == 0 || unix_ms > static_cast<std::uint64_t>(staff_media::max_wire_integer)) {
        return std::nullopt;
    }

    return staff_media::make_receipt_clocks(
        static_cast<Time>(counter.QuadPart),
        static_cast<Time>(frequency.QuadPart),
        static_cast<Time>(unix_ms));
}

bool valid_canonical_line(std::string_view wire) {
    if (wire.empty() || wire.size() > max_wire_bytes || wire.back() != '\n') {
        return false;
    }
    const std::string_view body = wire.substr(0, wire.size() - 1);
    if (body.empty() || body.front() == ' ' || body.back() == ' ') {
        return false;
    }
    bool prev_space = false;
    for (const char ch : body) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte < 0x20u || byte > 0x7Eu) {
            return false;
        }
        if (ch == ' ') {
            if (prev_space) {
                return false;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
    }
    return true;
}

template <std::size_t N>
std::optional<std::size_t> split_canonical_tokens(
    std::string_view wire,
    std::array<std::string_view, N>& tokens) {
    if (!valid_canonical_line(wire)) {
        return std::nullopt;
    }
    std::string_view body = wire.substr(0, wire.size() - 1);
    std::size_t count = 0;
    for (;;) {
        const auto space = body.find(' ');
        if (count == N || body.empty() || space == 0) {
            return std::nullopt;
        }
        tokens[count++] = body.substr(0, space);
        if (space == std::string_view::npos) {
            break;
        }
        body.remove_prefix(space + 1);
    }
    return count;
}

bool valid_outbound_grant(std::string_view wire, const staff_media::Scope& scope) {
    std::array<std::string_view, 10> tokens{};
    const auto count = split_canonical_tokens(wire, tokens);
    if (!count || *count != 9
        || tokens[0] != staff_media::protocol_prefix
        || tokens[1] != "GRANT"
        || tokens[2] != scope.attempt
        || tokens[3] != scope.run
        || tokens[4] != scope.begin_nonce) {
        return false;
    }
    const auto seq = staff_media::parse_wire_integer(tokens[5], false);
    const auto elapsed = staff_media::parse_wire_integer(tokens[6], true);
    const auto until_unix = staff_media::parse_wire_integer(tokens[7], false);
    const auto ttl = staff_media::parse_wire_integer(tokens[8], false);
    return seq.has_value()
        && elapsed.has_value()
        && until_unix.has_value()
        && ttl.has_value()
        && *ttl <= staff_media::max_grant_ttl_ms;
}

bool valid_outbound_evidence(std::string_view wire, const staff_media::Scope& scope) {
    std::array<std::string_view, 8> tokens{};
    const auto count = split_canonical_tokens(wire, tokens);
    if (!count || *count != 7
        || tokens[0] != staff_media::protocol_prefix
        || tokens[1] != "EVIDENCE"
        || tokens[2] != scope.attempt
        || tokens[3] != scope.run
        || tokens[4] != scope.begin_nonce) {
        return false;
    }
    if (tokens[5] != "MANIFEST" && tokens[5] != "STOP" && tokens[5] != "ENDED") {
        return false;
    }
    return staff_media::decode_base64url(tokens[6]).has_value();
}

bool valid_outbound_settled(std::string_view wire, const staff_media::Scope& scope) {
    std::array<std::string_view, 9> tokens{};
    const auto count = split_canonical_tokens(wire, tokens);
    if (!count || *count != 8
        || tokens[0] != staff_media::protocol_prefix
        || tokens[1] != "SETTLED"
        || tokens[2] != scope.attempt
        || tokens[3] != scope.run
        || tokens[4] != scope.begin_nonce) {
        return false;
    }
    const auto bit = [](std::string_view token) { return token == "0" || token == "1"; };
    return bit(tokens[5]) && bit(tokens[6]) && bit(tokens[7]);
}

bool valid_foreground_reply_pair(
    Kind command_kind,
    Kind reply_kind,
    const std::optional<Time>& visible_at) {
    switch (command_kind) {
        case Kind::hello:
            return reply_kind == Kind::hello_ack && !visible_at.has_value();
        case Kind::check:
            return (reply_kind == Kind::visible
                || reply_kind == Kind::pending
                || reply_kind == Kind::prepared)
                && visible_at.has_value()
                && *visible_at > 0;
        case Kind::prepare:
            return reply_kind == Kind::prepare_ack && !visible_at.has_value();
        case Kind::begin:
            return reply_kind == Kind::begun && !visible_at.has_value();
        default:
            return false;
    }
}

bool is_incoming_n2_command(Kind kind) {
    return kind == Kind::hello
        || kind == Kind::check
        || kind == Kind::prepare
        || kind == Kind::begin;
}

struct ResolvedLocalIdentity {
    std::uint32_t process = 0;
    std::uint32_t session = MAXDWORD;
    std::uint32_t console_session = MAXDWORD;
};

LocalIdentityProbe win32_local_identity_probe() {
    return LocalIdentityProbe{
        []() -> std::uint32_t {
            return static_cast<std::uint32_t>(GetCurrentProcessId());
        },
        [](std::uint32_t process_id, std::uint32_t& session_id) -> bool {
            DWORD mapped = MAXDWORD;
            if (ProcessIdToSessionId(static_cast<DWORD>(process_id), &mapped) == FALSE) {
                return false;
            }
            session_id = static_cast<std::uint32_t>(mapped);
            return true;
        },
        []() -> std::uint32_t {
            return static_cast<std::uint32_t>(WTSGetActiveConsoleSessionId());
        },
    };
}

std::optional<ResolvedLocalIdentity> query_and_verify_local_identity(
    const LocalIdentityProbe& probe,
    std::uint32_t expected_process,
    std::uint32_t expected_session) {
    if (!probe.current_process_id
        || !probe.process_id_to_session_id
        || !probe.active_console_session_id
        || expected_process == 0
        || expected_session == 0
        || expected_session == MAXDWORD) {
        return std::nullopt;
    }
    try {
        const std::uint32_t actual_process = probe.current_process_id();
        if (actual_process == 0 || actual_process != expected_process) {
            return std::nullopt;
        }
        std::uint32_t actual_session = MAXDWORD;
        if (!probe.process_id_to_session_id(actual_process, actual_session)
            || actual_session == 0
            || actual_session == MAXDWORD
            || actual_session != expected_session) {
            return std::nullopt;
        }
        const std::uint32_t console_session = probe.active_console_session_id();
        if (console_session == 0
            || console_session == MAXDWORD
            || console_session != actual_session) {
            return std::nullopt;
        }
        return ResolvedLocalIdentity{actual_process, actual_session, console_session};
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<Clocks> project_effective_cutoff(const staff_media::ProjectedDeadlines& projected) {
    const Time mono_cutoff = projected.effective_mono_cutoff();
    if (mono_cutoff <= projected.effective_receipt.mono) {
        return std::nullopt;
    }
    const Time remaining = mono_cutoff - projected.effective_receipt.mono;
    const auto utc_cutoff = tunnel_web::checked_add(projected.effective_receipt.unix_ms, remaining);
    if (!utc_cutoff) {
        return std::nullopt;
    }
    return Clocks{mono_cutoff, *utc_cutoff};
}

template <class MediaMessage>
std::optional<Clocks> project_live_media_cutoff(
    const MediaMessage& message,
    Clocks arrived_at,
    Clocks verified_at) {
    const auto projected_arrived = staff_media::project_service_deadlines(message, arrived_at);
    const auto projected_verified = staff_media::project_service_deadlines(message, verified_at);
    if (!projected_arrived || !projected_verified) {
        return std::nullopt;
    }
    const auto cutoff_arrived = project_effective_cutoff(*projected_arrived);
    const auto cutoff_verified = project_effective_cutoff(*projected_verified);
    if (!cutoff_arrived || !cutoff_verified) {
        return std::nullopt;
    }
    const Clocks combined{
        std::min(cutoff_arrived->mono, cutoff_verified->mono),
        std::min(cutoff_arrived->unix_ms, cutoff_verified->unix_ms),
    };
    if (verified_at.mono >= combined.mono || verified_at.unix_ms >= combined.unix_ms) {
        return std::nullopt;
    }
    return combined;
}

class Win32PipeTransport final : public Transport {
public:
    Win32PipeTransport(std::uint32_t expected_process, std::uint32_t expected_session)
        : expected_process_(expected_process),
          expected_session_(expected_session) {}
    ~Win32PipeTransport() override { close_and_drain(); }

    Win32PipeTransport(const Win32PipeTransport&) = delete;
    Win32PipeTransport& operator=(const Win32PipeTransport&) = delete;

    std::optional<Clocks> now() override {
        return read_win32_clocks();
    }

    ConnectResult connect_and_verify(
        std::string_view rendezvous,
        std::uint32_t expected_session,
        Time dispatched_at,
        const std::atomic<bool>& stop_requested) override {
        if (closed_
            || !wake_event_
            || !io_block_
            || io_block_->pipe
            || !io_block_->read_op.event
            || !io_block_->write_op.event
            || stop_requested.load(std::memory_order_acquire)
            || !tunnel_foreground::nonce_valid(rendezvous)
            || expected_process_ == 0
            || expected_session == 0
            || expected_session == MAXDWORD
            || expected_session != expected_session_) {
            return {};
        }

        // Validate actual OS process ID, process-to-session mapping, and active console
        // session BEFORE attempting any real named-pipe connection.
        if (!query_and_verify_local_identity(
                win32_local_identity_probe(),
                expected_process_,
                expected_session)) {
            return ConnectResult{false, true, {}, {}, {}};
        }

        std::wstring path(tunnel_panel::pipe_prefix);
        path.reserve(path.size() + rendezvous.size());
        for (const char ch : rendezvous) {
            path.push_back(static_cast<wchar_t>(static_cast<unsigned char>(ch)));
        }

        // Individual rights avoid FILE_CREATE_PIPE_INSTANCE, which aliases FILE_APPEND_DATA.
        constexpr DWORD access =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
        const HANDLE raw = CreateFileW(
            path.c_str(),
            access,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            return {};
        }
        tunnel_panel::Handle candidate(raw);

        const auto connected_at = read_win32_clocks();
        if (!connected_at || stop_requested.load(std::memory_order_acquire)) {
            return {};
        }

        const auto service = tunnel_panel::server_peer(candidate.get());
        if (service.process == 0 || service.session != 0) {
            return ConnectResult{false, true, {}, {}, {}};
        }

        bool verified = false;
        try {
            verified = foreground::verify_service(service);
        } catch (...) {
            verified = false;
        }
        if (!verified || stop_requested.load(std::memory_order_acquire)) {
            return ConnectResult{false, !stop_requested.load(std::memory_order_acquire), {}, {}, {}};
        }

        const auto rechecked_service = tunnel_panel::server_peer(candidate.get());
        const auto post_local = query_and_verify_local_identity(
            win32_local_identity_probe(),
            expected_process_,
            expected_session);
        if (!post_local
            || !tunnel_panel::same_service(service, rechecked_service)) {
            return ConnectResult{false, true, {}, {}, {}};
        }

        const auto authenticated_at = read_win32_clocks();
        if (!authenticated_at
            || authenticated_at->mono < connected_at->mono
            || authenticated_at->mono <= dispatched_at
            || authenticated_at->unix_ms < connected_at->unix_ms) {
            return {};
        }

        io_block_->pipe = std::move(candidate);
        verified_service_ = service;
        return ConnectResult{
            true,
            false,
            *connected_at,
            *authenticated_at,
            PeerSnapshot{service, post_local->console_session},
        };
    }

    std::optional<PeerSnapshot> verify_peer_and_console(std::uint32_t expected_session) override {
        if (closed_
            || !io_block_
            || !io_block_->pipe
            || expected_process_ == 0
            || expected_session == 0
            || expected_session == MAXDWORD
            || expected_session != expected_session_) {
            return std::nullopt;
        }
        const auto current_service = tunnel_panel::server_peer(io_block_->pipe.get());
        const auto local = query_and_verify_local_identity(
            win32_local_identity_probe(),
            expected_process_,
            expected_session);
        if (!local
            || !tunnel_panel::same_service(verified_service_, current_service)) {
            return std::nullopt;
        }
        return PeerSnapshot{current_service, local->console_session};
    }

    bool start_read(char* buffer, std::size_t capacity) override {
        if (closed_
            || !io_block_ || !io_block_->pipe
            || io_block_->read_op.active
            || io_block_->read_op.kernel_pending
            || !io_block_->read_op.event
            || buffer == nullptr || capacity == 0 || capacity > max_wire_bytes) {
            return false;
        }
        auto& op = io_block_->read_op;
        if (ResetEvent(op.event.get()) == FALSE) {
            return false;
        }
        op.ov = {};
        op.ov.hEvent = op.event.get();
        op.requested = static_cast<DWORD>(capacity);
        op.immediate_bytes.reset();
        op.immediate_error.reset();
        read_caller_buffer_ = buffer;
        read_caller_capacity_ = capacity;

        DWORD bytes = 0;
        const BOOL done = ReadFile(
            io_block_->pipe.get(),
            op.buffer.data(),
            op.requested,
            &bytes,
            &op.ov);
        if (done != FALSE) {
            op.active = true;
            op.kernel_pending = false;
            op.immediate_bytes = bytes;
            SetEvent(op.event.get());
            return true;
        }

        const DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            op.active = true;
            op.kernel_pending = true;
            return true;
        }
        if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_HANDLE_EOF) {
            op.active = true;
            op.kernel_pending = false;
            op.immediate_error = err;
            SetEvent(op.event.get());
            return true;
        }
        read_caller_buffer_ = nullptr;
        read_caller_capacity_ = 0;
        return false;
    }

    bool read_pending() const override {
        return io_block_ && io_block_->read_op.active;
    }

    bool read_ready() const override {
        if (!io_block_ || !io_block_->read_op.active || !io_block_->read_op.event) {
            return false;
        }
        if (io_block_->read_op.immediate_bytes || io_block_->read_op.immediate_error) {
            return true;
        }
        return WaitForSingleObject(io_block_->read_op.event.get(), 0) == WAIT_OBJECT_0;
    }

    ReadCompletion finish_read() override {
        if (!io_block_ || !io_block_->read_op.active) {
            return {ReadStatus::error, 0};
        }
        auto& op = io_block_->read_op;
        char* const dst = read_caller_buffer_;
        const std::size_t cap = read_caller_capacity_;
        read_caller_buffer_ = nullptr;
        read_caller_capacity_ = 0;

        if (op.immediate_error) {
            const DWORD err = *op.immediate_error;
            op.immediate_error.reset();
            op.immediate_bytes.reset();
            op.active = false;
            ResetEvent(op.event.get());
            if (err == ERROR_BROKEN_PIPE
                || err == ERROR_PIPE_NOT_CONNECTED
                || err == ERROR_HANDLE_EOF) {
                return {ReadStatus::eof, 0};
            }
            return {ReadStatus::error, 0};
        }
        if (op.immediate_bytes) {
            const DWORD bytes = *op.immediate_bytes;
            op.immediate_bytes.reset();
            op.active = false;
            ResetEvent(op.event.get());
            if (bytes == 0) {
                return {ReadStatus::eof, 0};
            }
            const auto count = static_cast<std::size_t>(bytes);
            if (dst == nullptr || count > cap || count > op.buffer.size()) {
                return {ReadStatus::error, 0};
            }
            std::copy_n(op.buffer.data(), count, dst);
            return {ReadStatus::data, count};
        }

        DWORD bytes = 0;
        if (GetOverlappedResult(io_block_->pipe.get(), &op.ov, &bytes, FALSE) != FALSE) {
            op.kernel_pending = false;
            op.active = false;
            ResetEvent(op.event.get());
            if (bytes == 0) {
                return {ReadStatus::eof, 0};
            }
            const auto count = static_cast<std::size_t>(bytes);
            if (dst == nullptr || count > cap || count > op.buffer.size()) {
                return {ReadStatus::error, 0};
            }
            std::copy_n(op.buffer.data(), count, dst);
            return {ReadStatus::data, count};
        }

        const DWORD err = GetLastError();
        if (err == ERROR_IO_INCOMPLETE) {
            // Kernel IRP is still active; keep kernel_pending = true so close_and_drain
            // retains the OVERLAPPED structure and buffer until genuine completion.
            op.active = false;
            return {ReadStatus::error, 0};
        }
        op.kernel_pending = false;
        op.active = false;
        ResetEvent(op.event.get());
        if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_HANDLE_EOF) {
            return {ReadStatus::eof, 0};
        }
        if (err == ERROR_OPERATION_ABORTED) {
            return {ReadStatus::canceled, 0};
        }
        return {ReadStatus::error, 0};
    }

    void cancel_read() override {
        if (io_block_ && io_block_->pipe && io_block_->read_op.kernel_pending) {
            CancelIoEx(io_block_->pipe.get(), &io_block_->read_op.ov);
        }
    }

    bool start_write(const char* buffer, std::size_t size) override {
        if (closed_
            || !io_block_ || !io_block_->pipe
            || io_block_->write_op.active
            || io_block_->write_op.kernel_pending
            || !io_block_->write_op.event
            || buffer == nullptr || size == 0 || size > max_wire_bytes) {
            return false;
        }
        auto& op = io_block_->write_op;
        if (ResetEvent(op.event.get()) == FALSE) {
            return false;
        }
        std::copy_n(buffer, size, op.buffer.data());
        op.ov = {};
        op.ov.hEvent = op.event.get();
        op.requested = static_cast<DWORD>(size);
        op.immediate_bytes.reset();
        op.immediate_error.reset();

        DWORD bytes = 0;
        const BOOL done = WriteFile(
            io_block_->pipe.get(),
            op.buffer.data(),
            op.requested,
            &bytes,
            &op.ov);
        if (done != FALSE) {
            op.active = true;
            op.kernel_pending = false;
            op.immediate_bytes = bytes;
            SetEvent(op.event.get());
            return true;
        }

        const DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            op.active = true;
            op.kernel_pending = true;
            return true;
        }
        if (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_PIPE_NOT_CONNECTED) {
            op.active = true;
            op.kernel_pending = false;
            op.immediate_error = err;
            SetEvent(op.event.get());
            return true;
        }
        return false;
    }

    bool write_pending() const override {
        return io_block_ && io_block_->write_op.active;
    }

    bool write_ready() const override {
        if (!io_block_ || !io_block_->write_op.active || !io_block_->write_op.event) {
            return false;
        }
        if (io_block_->write_op.immediate_bytes || io_block_->write_op.immediate_error) {
            return true;
        }
        return WaitForSingleObject(io_block_->write_op.event.get(), 0) == WAIT_OBJECT_0;
    }

    WriteCompletion finish_write() override {
        if (!io_block_ || !io_block_->write_op.active) {
            return {WriteStatus::error, 0};
        }
        auto& op = io_block_->write_op;
        const DWORD requested = op.requested;

        if (op.immediate_error) {
            const DWORD err = *op.immediate_error;
            op.immediate_error.reset();
            op.immediate_bytes.reset();
            op.requested = 0;
            op.active = false;
            ResetEvent(op.event.get());
            if (err == ERROR_BROKEN_PIPE
                || err == ERROR_NO_DATA
                || err == ERROR_PIPE_NOT_CONNECTED) {
                return {WriteStatus::broken, 0};
            }
            return {WriteStatus::error, 0};
        }
        if (op.immediate_bytes) {
            const DWORD bytes = *op.immediate_bytes;
            op.immediate_bytes.reset();
            op.requested = 0;
            op.active = false;
            ResetEvent(op.event.get());
            if (bytes == requested) {
                return {WriteStatus::completed, static_cast<std::size_t>(bytes)};
            }
            return {WriteStatus::partial_or_ambiguous, static_cast<std::size_t>(bytes)};
        }

        DWORD bytes = 0;
        if (GetOverlappedResult(io_block_->pipe.get(), &op.ov, &bytes, FALSE) != FALSE) {
            op.kernel_pending = false;
            op.requested = 0;
            op.active = false;
            ResetEvent(op.event.get());
            if (bytes == requested) {
                return {WriteStatus::completed, static_cast<std::size_t>(bytes)};
            }
            return {WriteStatus::partial_or_ambiguous, static_cast<std::size_t>(bytes)};
        }

        const DWORD err = GetLastError();
        if (err == ERROR_IO_INCOMPLETE) {
            // Keep kernel_pending = true so close_and_drain keeps OVERLAPPED + buffer alive.
            op.requested = 0;
            op.active = false;
            return {WriteStatus::error, 0};
        }
        op.kernel_pending = false;
        op.requested = 0;
        op.active = false;
        ResetEvent(op.event.get());
        if (err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_PIPE_NOT_CONNECTED) {
            return {WriteStatus::broken, 0};
        }
        if (err == ERROR_OPERATION_ABORTED) {
            return {WriteStatus::partial_or_ambiguous, 0};
        }
        return {WriteStatus::error, 0};
    }

    void cancel_write() override {
        if (io_block_ && io_block_->pipe && io_block_->write_op.kernel_pending) {
            CancelIoEx(io_block_->pipe.get(), &io_block_->write_op.ov);
        }
    }

    void signal_wake() override {
        if (wake_event_) {
            SetEvent(wake_event_.get());
        }
    }

    IoWaitResult wait_io(std::uint32_t timeout_ms) override {
        if (!wake_event_) {
            return IoWaitResult::error;
        }
        std::array<HANDLE, 3> handles{};
        std::array<IoWaitResult, 3> mapping{};
        DWORD count = 0;

        const bool write_armed = io_block_ && io_block_->write_op.active && io_block_->write_op.event;
        const bool read_armed = io_block_ && io_block_->read_op.active && io_block_->read_op.event;

        const auto add_wake = [&] {
            handles[count] = wake_event_.get();
            mapping[count] = IoWaitResult::woke;
            ++count;
        };
        const auto add_write = [&] {
            if (write_armed) {
                handles[count] = io_block_->write_op.event.get();
                mapping[count] = IoWaitResult::write_ready;
                ++count;
            }
        };
        const auto add_read = [&] {
            if (read_armed) {
                handles[count] = io_block_->read_op.event.get();
                mapping[count] = IoWaitResult::read_ready;
                ++count;
            }
        };

        // Keep completed writes (e.g. BEGUN) ahead of crossed reads (e.g. ACTIVE),
        // and prevent repeated wakes from starving ready writes/reads (e.g. REVOKE).
        if (last_wait_was_woke_) {
            add_write();
            add_read();
            add_wake();
        } else {
            add_wake();
            add_write();
            add_read();
        }

        const DWORD wait_duration = timeout_ms == INFINITE ? (INFINITE - 1u) : timeout_ms;
        const DWORD waited = WaitForMultipleObjects(count, handles.data(), FALSE, wait_duration);
        if (waited == WAIT_TIMEOUT) {
            last_wait_was_woke_ = false;
            return IoWaitResult::timeout;
        }
        if (waited >= WAIT_OBJECT_0 && waited < WAIT_OBJECT_0 + count) {
            const IoWaitResult result = mapping[waited - WAIT_OBJECT_0];
            last_wait_was_woke_ = (result == IoWaitResult::woke);
            return result;
        }
        last_wait_was_woke_ = false;
        return IoWaitResult::error;
    }

    void close_and_drain() override {
        closed_ = true;
        read_caller_buffer_ = nullptr;
        read_caller_capacity_ = 0;
        if (!io_block_ || !io_block_->pipe) {
            if (io_block_) {
                io_block_->read_op.active = false;
                io_block_->write_op.active = false;
            }
            return;
        }
        CancelIoEx(io_block_->pipe.get(), nullptr);

        constexpr ULONGLONG kBoundedDrainMs = 200;
        const ULONGLONG deadline = GetTickCount64() + kBoundedDrainMs;
        const auto drain_op = [&](IoOperation& op) {
            if (!op.kernel_pending) {
                op.active = false;
                op.immediate_bytes.reset();
                op.immediate_error.reset();
                return;
            }
            const ULONGLONG now_tick = GetTickCount64();
            const DWORD wait_ms = now_tick < deadline
                ? static_cast<DWORD>(deadline - now_tick)
                : 0u;
            if (op.event && WaitForSingleObject(op.event.get(), wait_ms) == WAIT_OBJECT_0) {
                DWORD ignored = 0;
                if (GetOverlappedResult(io_block_->pipe.get(), &op.ov, &ignored, FALSE) != FALSE
                    || GetLastError() != ERROR_IO_INCOMPLETE) {
                    op.kernel_pending = false;
                }
            }
            op.active = false;
            op.immediate_bytes.reset();
            op.immediate_error.reset();
        };

        drain_op(io_block_->read_op);
        drain_op(io_block_->write_op);

        if (!io_block_->read_op.kernel_pending && !io_block_->write_op.kernel_pending) {
            io_block_->pipe.reset();
            return;
        }

        // Kernel I/O did not finish within the bounded wait. Keep pipe handle,
        // OVERLAPPED structures, event handles, and I/O buffers alive until genuine
        // kernel completion on a detached reaper thread.
        auto orphan = std::move(io_block_);
        try {
            std::thread([reaped = orphan]() mutable {
                if (reaped && reaped->pipe) {
                    CancelIoEx(reaped->pipe.get(), nullptr);
                    if (reaped->read_op.kernel_pending && reaped->read_op.event) {
                        DWORD ignored = 0;
                        GetOverlappedResult(reaped->pipe.get(), &reaped->read_op.ov, &ignored, TRUE);
                        reaped->read_op.kernel_pending = false;
                    }
                    if (reaped->write_op.kernel_pending && reaped->write_op.event) {
                        DWORD ignored = 0;
                        GetOverlappedResult(reaped->pipe.get(), &reaped->write_op.ov, &ignored, TRUE);
                        reaped->write_op.kernel_pending = false;
                    }
                    reaped->pipe.reset();
                }
            }).detach();
            orphan.reset();
        } catch (...) {
            // Never free OVERLAPPED structures or I/O buffers while kernel I/O is pending.
            (void)new std::shared_ptr<IoBlock>(std::move(orphan));
        }
    }

private:
    struct IoOperation {
        const tunnel_panel::Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        OVERLAPPED ov{};
        std::array<char, max_wire_bytes> buffer{};
        bool active = false;
        bool kernel_pending = false;
        DWORD requested = 0;
        std::optional<DWORD> immediate_bytes;
        std::optional<DWORD> immediate_error;
    };

    struct IoBlock {
        tunnel_panel::Handle pipe;
        IoOperation read_op;
        IoOperation write_op;
    };

    const std::uint32_t expected_process_;
    const std::uint32_t expected_session_;
    const tunnel_panel::Handle wake_event_{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    std::shared_ptr<IoBlock> io_block_{std::make_shared<IoBlock>()};
    foreground::PipePeer verified_service_{};
    char* read_caller_buffer_ = nullptr;
    std::size_t read_caller_capacity_ = 0;
    bool last_wait_was_woke_ = false;
    bool closed_ = false;
};

} // namespace

struct StaffPanelLink::Core {
    enum class WritePhase {
        verifying,
        starting,
        in_flight,
    };

    struct OutstandingN2 {
        tunnel_foreground::Kind kind = tunnel_foreground::Kind::hello;
        std::string nonce;
        Time arrived_mono = 0;
        bool reply_enqueued = false;
    };

    struct OutboundItem {
        WriteCookie cookie = 0;
        OutboundKind kind = OutboundKind::panel_visible;
        std::string wire;
        std::optional<tunnel_foreground::Kind> foreground_command;
        std::string nonce;
        std::optional<Time> visible_at;
    };

    struct ActiveWrite {
        OutboundItem item;
        Time started_mono = 0;
        WritePhase phase = WritePhase::verifying;
        bool cancel_requested = false;
    };

    Core(
        LinkConfig config,
        WakeCallback wake,
        std::unique_ptr<Transport> transport,
        std::uint32_t local_process,
        std::uint32_t local_session)
        : config_(std::move(config)),
          wake_(std::move(wake)),
          transport_(std::move(transport)),
          local_process_(local_process),
          local_session_(local_session) {}

    bool start(const std::shared_ptr<Core>& self) {
        std::lock_guard teardown_lock(teardown_mutex_);
        {
            std::lock_guard lock(mutex_);
            if (started_ || shutdown_requested_) {
                return false;
            }
            started_ = true;
        }
        try {
            io_thread_ = std::thread([self]() {
                struct FinishGuard {
                    std::shared_ptr<Core> owner;
                    ~FinishGuard() {
                        {
                            std::lock_guard finish_lock(owner->teardown_mutex_);
                            owner->io_finished_ = true;
                        }
                        owner->io_done_cv_.notify_all();
                    }
                } guard{self};
                self->io_main();
            });
        } catch (...) {
            std::lock_guard lock(mutex_);
            started_ = false;
            return false;
        }
        return true;
    }

    void shutdown(const std::shared_ptr<Core>& self) noexcept {
        try {
            callbacks_disarmed_.store(true, std::memory_order_release);
            const Clocks now = sample_clock().value_or(last_clock_snapshot());
            bool was_started = false;
            {
                std::lock_guard lock(mutex_);
                shutdown_requested_ = true;
                was_started = started_;
                latch_stop_locked(StopReason::shutdown, now, true);
            }
            transport_->signal_wake();

            std::thread worker;
            bool finished = false;
            {
                std::unique_lock teardown_lock(teardown_mutex_);
                if (io_thread_.joinable() && io_thread_.get_id() != std::this_thread::get_id()) {
                    worker = std::move(io_thread_);
                    finished = io_done_cv_.wait_for(
                        teardown_lock,
                        std::chrono::milliseconds(config_.shutdown_wait_ms),
                        [&] { return io_finished_; });
                } else {
                    finished = io_finished_;
                }
            }

            if (worker.joinable()) {
                if (finished) {
                    worker.join();
                    if (!drain_started_.exchange(true, std::memory_order_acq_rel)) {
                        transport_->close_and_drain();
                        drain_completed_.store(true, std::memory_order_release);
                    }
                } else {
                    // Offload slow/hung teardown from STA while keeping Core + Transport
                    // alive until genuine completion.
                    try {
                        auto bg = std::make_shared<std::thread>();
                        *bg = std::move(worker);
                        try {
                            std::thread([core = self, bg]() mutable {
                                if (bg && bg->joinable()) {
                                    bg->join();
                                }
                                if (!core->drain_started_.exchange(true, std::memory_order_acq_rel)) {
                                    core->transport_->close_and_drain();
                                    core->drain_completed_.store(true, std::memory_order_release);
                                }
                            }).detach();
                        } catch (...) {
                            if (bg && bg->joinable()) {
                                bg->detach();
                            }
                        }
                    } catch (...) {
                        if (worker.joinable()) {
                            worker.detach();
                        }
                    }
                }
            } else if (!was_started) {
                if (!drain_started_.exchange(true, std::memory_order_acq_rel)) {
                    transport_->close_and_drain();
                    drain_completed_.store(true, std::memory_order_release);
                }
            }
        } catch (...) {
            // Destructor/teardown path must remain noexcept.
        }
    }

    Clocks last_clock_snapshot() const {
        std::lock_guard clock_lock(clock_mutex_);
        return last_clock_.value_or(Clocks{});
    }

    std::optional<Clocks> sample_clock() {
        std::lock_guard clock_lock(clock_mutex_);
        const auto sampled = transport_->now();
        if (!sampled
            || sampled->mono < 0
            || sampled->unix_ms <= 0
            || sampled->unix_ms > staff_media::max_wire_integer) {
            return std::nullopt;
        }
        if (last_clock_
            && (sampled->mono < last_clock_->mono || sampled->unix_ms < last_clock_->unix_ms)) {
            return std::nullopt;
        }
        last_clock_ = *sampled;
        return sampled;
    }

    bool advance_clock_high_water(Clocks at) {
        if (at.mono < 0 || at.unix_ms <= 0 || at.unix_ms > staff_media::max_wire_integer) {
            return false;
        }
        std::lock_guard clock_lock(clock_mutex_);
        if (last_clock_) {
            last_clock_ = Clocks{
                std::max(last_clock_->mono, at.mono),
                std::max(last_clock_->unix_ms, at.unix_ms),
            };
        } else {
            last_clock_ = at;
        }
        return true;
    }

    std::optional<Time> effective_live_deadline_locked(
        std::optional<Time> extra_write_started_mono = std::nullopt) const {
        Time limit = live_deadline_mono_.value_or(config_.startup_deadline_mono);
        if (!panel_visible_written_) {
            limit = std::min(limit, config_.startup_deadline_mono);
        }
        if (stage_begin_deadline_mono_) {
            limit = std::min(limit, *stage_begin_deadline_mono_);
        }
        if (begin_hard_deadline_mono_) {
            limit = std::min(limit, *begin_hard_deadline_mono_);
        }
        if (outstanding_n2_) {
            const auto reply_by = tunnel_web::checked_add(
                outstanding_n2_->arrived_mono,
                tunnel_foreground::visibility_ms);
            if (!reply_by) {
                return std::nullopt;
            }
            limit = std::min(limit, *reply_by);
        }
        if (active_write_
            && active_write_->phase != WritePhase::verifying
            && !active_write_->cancel_requested) {
            const auto write_by = tunnel_web::checked_add(
                active_write_->started_mono,
                config_.write_timeout_ms);
            if (!write_by) {
                return std::nullopt;
            }
            limit = std::min(limit, *write_by);
        }
        if (extra_write_started_mono) {
            const auto write_by = tunnel_web::checked_add(
                *extra_write_started_mono,
                config_.write_timeout_ms);
            if (!write_by) {
                return std::nullopt;
            }
            limit = std::min(limit, *write_by);
        }
        return limit;
    }

    void tighten_stage_deadline_locked(Clocks now) {
        if (!stage_begin_deadline_mono_ || !stage_begin_deadline_unix_) {
            return;
        }
        if (now.unix_ms < *stage_begin_deadline_unix_) {
            const auto utc_mono = tunnel_web::checked_add(
                now.mono,
                *stage_begin_deadline_unix_ - now.unix_ms);
            if (utc_mono) {
                stage_begin_deadline_mono_ = std::min(*stage_begin_deadline_mono_, *utc_mono);
            }
        }
    }

    bool live_deadlines_expired_locked(
        Clocks now,
        std::optional<Time> extra_write_started_mono = std::nullopt) const {
        if (stage_begin_deadline_unix_ && now.unix_ms >= *stage_begin_deadline_unix_) {
            return true;
        }
        if (begin_hard_deadline_unix_ && now.unix_ms >= *begin_hard_deadline_unix_) {
            return true;
        }
        const auto limit = effective_live_deadline_locked(extra_write_started_mono);
        return !limit || now.mono >= *limit;
    }

    std::optional<PeerSnapshot> verify_transport_peer() {
        auto peer = transport_->verify_peer_and_console(local_session_);
        if (!peer) {
            return std::nullopt;
        }
        std::lock_guard lock(mutex_);
        if (shutdown_requested_
            || transport_closed_
            || !authenticated_
            || peer->console_session != local_session_
            || !tunnel_panel::same_service(verified_peer_.service, peer->service)) {
            return std::nullopt;
        }
        return peer;
    }

    bool latch_stop_locked(StopReason reason, Clocks at, bool close_transport,
                           std::source_location site = std::source_location::current()) {
        const bool newly_stopped = !stopped_.exchange(true, std::memory_order_acq_rel);
        if (newly_stopped) {
            stop_info_ = StopInfo{config_.generation, reason, at, close_transport, site.line()};
            if (!close_transport) {
                const auto candidate_cleanup = tunnel_web::checked_add(at.mono, config_.cleanup_timeout_ms);
                const Time default_deadline = candidate_cleanup.value_or(std::numeric_limits<Time>::max());
                if (cleanup_deadline_mono_) {
                    cleanup_deadline_mono_ = std::min(*cleanup_deadline_mono_, default_deadline);
                } else {
                    cleanup_deadline_mono_ = default_deadline;
                }
            }
        } else if (stop_info_ && close_transport) {
            stop_info_->transport_closed = true;
        }

        // Immediately suppress all queued live inbound and live outbound dispatch.
        live_events_.clear();
        if (live_outbound_count_ > 0) {
            std::deque<OutboundItem> preserved;
            for (auto& item : outbound_) {
                if (is_cleanup_outbound(item.kind)) {
                    preserved.push_back(std::move(item));
                }
            }
            outbound_ = std::move(preserved);
            live_outbound_count_ = 0;
        }
        if (close_transport) {
            transport_closed_ = true;
        }
        return newly_stopped;
    }

    bool push_cleanup_event_locked(LinkEvent event) {
        if (overflow_cleanup_events_.empty() && cleanup_events_.size() < config_.max_cleanup_queue) {
            cleanup_events_.push_back(std::move(event));
            return true;
        }
        cleanup_overflow_ = true;
        if (auto* write = std::get_if<WriteCompletedEvent>(&event.payload)) {
            if (write->outcome == WriteOutcome::completed) {
                write->outcome = WriteOutcome::ambiguous_partial;
                write->indeterminate = true;
            } else if (write->outcome == WriteOutcome::ambiguous_partial) {
                write->indeterminate = true;
            }
        }
        overflow_cleanup_events_.push_back(std::move(event));
        return false;
    }

    bool fail_remaining_outbound_locked(Clocks at, WriteOutcome outcome) {
        bool all_clean = true;
        if (priority_stop_outbound_) {
            auto item = std::move(*priority_stop_outbound_);
            priority_stop_outbound_.reset();
            if (!shutdown_requested_) {
                if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                        config_.generation,
                        item.cookie,
                        item.kind,
                        outcome,
                        at,
                        {},
                        item.foreground_command,
                        std::move(item.nonce),
                        item.visible_at,
                    }})) {
                    all_clean = false;
                }
            }
        }
        while (!outbound_.empty()) {
            auto item = std::move(outbound_.front());
            outbound_.pop_front();
            if (is_cleanup_outbound(item.kind)) {
                if (cleanup_outbound_count_ > 0) {
                    --cleanup_outbound_count_;
                }
                if (!shutdown_requested_) {
                    if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            outcome,
                            at,
                            {},
                            item.foreground_command,
                            std::move(item.nonce),
                            item.visible_at,
                        }})) {
                        all_clean = false;
                    }
                }
            } else if (live_outbound_count_ > 0) {
                --live_outbound_count_;
            }
        }
        live_outbound_count_ = 0;
        cleanup_outbound_count_ = 0;
        return all_clean;
    }

    bool push_live_event_locked(LinkEvent event, Clocks at, bool& priority_wake) {
        if (stopped_.load(std::memory_order_acquire)) {
            return false;
        }
        if (live_events_.size() >= config_.max_inbound_queue) {
            priority_wake = latch_stop_locked(StopReason::inbound_overflow, at, false) || priority_wake;
            return false;
        }
        live_events_.push_back(std::move(event));
        return true;
    }

    void notify_wake(WakeKind kind) const noexcept {
        if (!wake_ || callbacks_disarmed_.load(std::memory_order_acquire)) {
            return;
        }
        try {
            wake_(config_.generation, kind);
        } catch (...) {
            // Observer callbacks must not propagate exceptions into the I/O thread.
        }
    }

    bool should_exit_io_loop() const {
        std::lock_guard lock(mutex_);
        return shutdown_requested_ || transport_closed_;
    }

    bool has_priority_stop_waiting() const {
        std::lock_guard lock(mutex_);
        return !active_write_
            && !shutdown_requested_
            && !transport_closed_
            && !outbound_tainted_
            && priority_stop_outbound_.has_value();
    }

    void close_transport_on_io(StopReason reason, Clocks at, bool force_priority = false) {
        bool fire_priority = force_priority;
        bool fire_normal = false;
        {
            std::lock_guard lock(mutex_);
            const bool was_overflow = cleanup_overflow_;
            fire_priority = latch_stop_locked(reason, at, true) || fire_priority;
            if (active_write_) {
                const WritePhase phase = active_write_->phase;
                auto item = std::move(active_write_->item);
                active_write_.reset();
                if (!shutdown_requested_ && is_cleanup_outbound(item.kind)) {
                    const WriteOutcome outcome = (phase == WritePhase::in_flight)
                        ? WriteOutcome::ambiguous_partial
                        : WriteOutcome::failed;
                    push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                        config_.generation,
                        item.cookie,
                        item.kind,
                        outcome,
                        at,
                        {},
                        item.foreground_command,
                        std::move(item.nonce),
                        item.visible_at,
                        outcome == WriteOutcome::ambiguous_partial,
                    }});
                }
            }
            fail_remaining_outbound_locked(at, WriteOutcome::failed);
            if (!closed_event_emitted_ && !reserved_closed_event_) {
                const StopReason final_reason = stop_info_ ? stop_info_->reason : reason;
                const LinkClosedEvent closed_ev{
                    config_.generation,
                    final_reason,
                    at,
                    cleanup_overflow_,
                    reason,
                };
                if (overflow_cleanup_events_.empty() && cleanup_events_.size() < config_.max_cleanup_queue) {
                    cleanup_events_.push_back(LinkEvent{closed_ev});
                    closed_event_emitted_ = true;
                } else {
                    reserved_closed_event_ = closed_ev;
                }
                if (!fire_priority) {
                    if (cleanup_overflow_ && !was_overflow) {
                        fire_priority = true;
                    } else {
                        fire_normal = true;
                    }
                }
            }
        }
        // Notify STA priority/terminal wake BEFORE close_and_drain(), which may stall.
        if (fire_priority) {
            notify_wake(WakeKind::priority);
        } else if (fire_normal) {
            notify_wake(WakeKind::normal);
        }
        if (!drain_started_.exchange(true, std::memory_order_acq_rel)) {
            transport_->close_and_drain();
            drain_completed_.store(true, std::memory_order_release);
        }
    }

    void io_main() {
        try {
            const auto start_now = sample_clock();
            if (!start_now) {
                close_transport_on_io(StopReason::transport_error, last_clock_snapshot());
                return;
            }
            if (start_now->mono >= config_.startup_deadline_mono) {
                close_transport_on_io(StopReason::deadline_expired, *start_now);
                return;
            }

            const auto connected = transport_->connect_and_verify(
                config_.rendezvous,
                local_session_,
                config_.dispatched_at,
                stopped_);
            if (stopped_.load(std::memory_order_acquire)) {
                const auto close_now = sample_clock().value_or(last_clock_snapshot());
                close_transport_on_io(StopReason::local_cancel, close_now);
                return;
            }
            if (!connected.ok) {
                const auto sampled_fail = sample_clock();
                const Clocks fail_now = sampled_fail.value_or(last_clock_snapshot());
                const StopReason reason = connected.trust_failed
                    ? StopReason::peer_trust_lost
                    : (!sampled_fail
                        ? StopReason::transport_error
                        : (fail_now.mono >= config_.startup_deadline_mono
                            ? StopReason::deadline_expired
                            : StopReason::transport_error));
                close_transport_on_io(reason, fail_now);
                return;
            }
            if (connected.peer.console_session != local_session_
                || !tunnel_panel::same_service(connected.peer.service, connected.peer.service)) {
                close_transport_on_io(
                    StopReason::peer_trust_lost,
                    sample_clock().value_or(*start_now));
                return;
            }
            if (connected.connected_at.mono < start_now->mono
                || connected.connected_at.unix_ms < start_now->unix_ms
                || connected.connected_at.unix_ms <= 0
                || connected.connected_at.unix_ms > staff_media::max_wire_integer
                || connected.authenticated_at.mono < connected.connected_at.mono
                || connected.authenticated_at.unix_ms < connected.connected_at.unix_ms
                || connected.authenticated_at.unix_ms > staff_media::max_wire_integer) {
                close_transport_on_io(StopReason::transport_error, *start_now);
                return;
            }
            if (connected.connected_at.mono < config_.dispatched_at
                || connected.authenticated_at.mono <= config_.dispatched_at
                || connected.authenticated_at.mono - connected.connected_at.mono >= tunnel_foreground::startup_ms
                || connected.authenticated_at.mono >= config_.startup_deadline_mono) {
                close_transport_on_io(StopReason::deadline_expired, connected.authenticated_at);
                return;
            }
            if (!advance_clock_high_water(connected.authenticated_at)) {
                close_transport_on_io(StopReason::transport_error, *start_now);
                return;
            }

            const auto post_auth_now = sample_clock();
            if (!post_auth_now) {
                close_transport_on_io(StopReason::transport_error, connected.authenticated_at);
                return;
            }
            if (post_auth_now->mono >= config_.startup_deadline_mono) {
                close_transport_on_io(StopReason::deadline_expired, *post_auth_now);
                return;
            }

            if (!transport_->start_read(read_buffer_.data(), read_buffer_.size())) {
                close_transport_on_io(StopReason::transport_error, *post_auth_now);
                return;
            }

            bool wake_connected = false;
            bool startup_expired = false;
            {
                std::lock_guard lock(mutex_);
                if (shutdown_requested_ || transport_closed_ || stopped_.load(std::memory_order_acquire)) {
                    // Local stop raced right after connect_and_verify.
                } else if (live_deadlines_expired_locked(*post_auth_now)) {
                    startup_expired = true;
                } else {
                    authenticated_ = true;
                    connected_at_ = connected.connected_at;
                    authenticated_at_ = connected.authenticated_at;
                    verified_peer_ = connected.peer;
                    bool ignored_priority = false;
                    wake_connected = push_live_event_locked(
                        LinkEvent{ConnectedEvent{
                            config_.generation,
                            connected.connected_at,
                            connected.authenticated_at,
                            connected.peer,
                        }},
                        *post_auth_now,
                        ignored_priority);
                }
            }
            if (startup_expired) {
                close_transport_on_io(StopReason::deadline_expired, *post_auth_now);
                return;
            }
            if (stopped_.load(std::memory_order_acquire)) {
                close_transport_on_io(StopReason::local_cancel, *post_auth_now);
                return;
            }
            if (wake_connected) {
                notify_wake(WakeKind::normal);
            }

            for (;;) {
                if (should_exit_io_loop()) {
                    break;
                }

                const auto now = sample_clock();
                if (!now) {
                    close_transport_on_io(StopReason::transport_error, last_clock_snapshot());
                    break;
                }
                check_deadlines_and_cancel(*now);
                if (should_exit_io_loop()) {
                    break;
                }

                // Account for any already-completed write first (e.g. BEGUN before crossed ACTIVE,
                // or STOP before STOP_ACK).
                if (transport_->write_ready()) {
                    handle_write_ready();
                    continue;
                }

                // Give ready reads bounded priority before issuing the next live item so continuous
                // wakes or live write bursts cannot starve REVOKE. Priority STOP still dispatches first.
                constexpr std::size_t max_priority_reads = 4;
                std::size_t reads_handled = 0;
                if (!has_priority_stop_waiting()) {
                    while (reads_handled < max_priority_reads && transport_->read_ready()) {
                        if (transport_->write_ready()) {
                            break;
                        }
                        handle_read_ready();
                        ++reads_handled;
                        if (should_exit_io_loop()) {
                            break;
                        }
                        const auto read_now = sample_clock();
                        if (!read_now) {
                            close_transport_on_io(StopReason::transport_error, last_clock_snapshot());
                            break;
                        }
                        check_deadlines_and_cancel(*read_now);
                        if (should_exit_io_loop() || has_priority_stop_waiting()) {
                            break;
                        }
                    }
                }
                if (should_exit_io_loop()) {
                    break;
                }
                if (transport_->write_ready()) {
                    handle_write_ready();
                    continue;
                }

                pump_outbound();
                if (should_exit_io_loop()) {
                    break;
                }

                // Finish an immediately-completed write before blocking or starting another live item.
                if (transport_->write_ready()) {
                    handle_write_ready();
                    continue;
                }
                if (reads_handled == 0 && transport_->read_ready()) {
                    continue;
                }

                const auto wait_now = sample_clock();
                if (!wait_now) {
                    close_transport_on_io(StopReason::transport_error, last_clock_snapshot());
                    break;
                }
                const std::uint32_t timeout_ms = compute_wait_ms(*wait_now);
                if (timeout_ms == 0) {
                    continue;
                }

                const auto waited = transport_->wait_io(timeout_ms);
                switch (waited) {
                    case Transport::IoWaitResult::woke:
                    case Transport::IoWaitResult::timeout:
                        break;
                    case Transport::IoWaitResult::write_ready:
                        handle_write_ready();
                        break;
                    case Transport::IoWaitResult::read_ready:
                        if (transport_->write_ready()) {
                            handle_write_ready();
                        } else {
                            handle_read_ready();
                        }
                        break;
                    case Transport::IoWaitResult::error:
                        close_transport_on_io(StopReason::transport_error, *wait_now);
                        break;
                }
            }
        } catch (...) {
            const Clocks now = sample_clock().value_or(last_clock_snapshot());
            close_transport_on_io(StopReason::transport_error, now);
            return;
        }

        const Clocks end_now = sample_clock().value_or(last_clock_snapshot());
        close_transport_on_io(StopReason::shutdown, end_now);
    }

    void check_deadlines_and_cancel(Clocks now) {
        bool fire_priority = false;
        bool close_now = false;
        bool cancel_write = false;

        {
            std::lock_guard lock(mutex_);
            if (shutdown_requested_ || transport_closed_) {
                return;
            }
            if (!stopped_.load(std::memory_order_acquire)) {
                tighten_stage_deadline_locked(now);
                if (live_deadlines_expired_locked(now)) {
                    fire_priority = latch_stop_locked(StopReason::deadline_expired, now, false);
                }
            }

            if (stopped_.load(std::memory_order_acquire)) {
                if (cleanup_deadline_mono_ && now.mono >= *cleanup_deadline_mono_) {
                    close_now = true;
                } else if (active_write_
                    && active_write_->phase == WritePhase::in_flight
                    && !active_write_->cancel_requested) {
                    const bool live_write_canceled = !is_cleanup_outbound(active_write_->item.kind);
                    const auto write_by = tunnel_web::checked_add(
                        active_write_->started_mono,
                        config_.write_timeout_ms);
                    const bool write_timed_out = !write_by || now.mono >= *write_by;
                    if (live_write_canceled || write_timed_out) {
                        active_write_->cancel_requested = true;
                        cancel_write = true;
                    }
                }
            }
        }

        if (close_now) {
            close_transport_on_io(StopReason::deadline_expired, now, fire_priority);
            return;
        }
        // Notify priority BEFORE cancel_write(), which may stall.
        if (fire_priority) {
            notify_wake(WakeKind::priority);
        }
        if (cancel_write) {
            transport_->cancel_write();
        }
    }

    std::uint32_t compute_wait_ms(Clocks now) const {
        std::lock_guard lock(mutex_);
        if (shutdown_requested_ || transport_closed_) {
            return 0u;
        }
        std::optional<Time> limit;
        const auto cap = [&](Time candidate) {
            limit = limit ? std::min(*limit, candidate) : candidate;
        };

        if (!stopped_.load(std::memory_order_acquire)) {
            const auto live_limit = effective_live_deadline_locked();
            if (!live_limit) {
                return 0u;
            }
            cap(*live_limit);
            if (stage_begin_deadline_unix_) {
                if (now.unix_ms >= *stage_begin_deadline_unix_) {
                    return 0u;
                }
                const auto stage_mono = tunnel_web::checked_add(
                    now.mono,
                    *stage_begin_deadline_unix_ - now.unix_ms);
                if (stage_mono) {
                    cap(*stage_mono);
                }
            }
            if (begin_hard_deadline_unix_) {
                if (now.unix_ms >= *begin_hard_deadline_unix_) {
                    return 0u;
                }
                const auto hard_mono = tunnel_web::checked_add(
                    now.mono,
                    *begin_hard_deadline_unix_ - now.unix_ms);
                if (hard_mono) {
                    cap(*hard_mono);
                }
            }
        } else {
            if (cleanup_deadline_mono_) {
                cap(*cleanup_deadline_mono_);
            }
            if (active_write_
                && active_write_->phase == WritePhase::in_flight
                && !active_write_->cancel_requested) {
                const auto write_by = tunnel_web::checked_add(
                    active_write_->started_mono,
                    config_.write_timeout_ms);
                if (!write_by) {
                    return 0u;
                }
                cap(*write_by);
            }
        }

        if (!limit) {
            return 1000u;
        }
        if (now.mono >= *limit) {
            return 0u;
        }
        const Time delta = *limit - now.mono;
        constexpr Time max_wait = static_cast<Time>(std::numeric_limits<std::uint32_t>::max() - 1u);
        return static_cast<std::uint32_t>(std::min(delta, max_wait));
    }

    void pump_outbound() {
        for (;;) {
            if (transport_->write_pending()) {
                return;
            }

            bool is_cleanup = false;
            {
                std::lock_guard lock(mutex_);
                if (active_write_ || shutdown_requested_ || transport_closed_ || outbound_tainted_) {
                    return;
                }
                const bool is_stopped = stopped_.load(std::memory_order_acquire);
                std::optional<OutboundItem> selected;

                // Priority STOP always dispatches ahead of all queued cleanup/live items.
                if (priority_stop_outbound_) {
                    selected = std::move(*priority_stop_outbound_);
                    priority_stop_outbound_.reset();
                } else {
                    while (!outbound_.empty()) {
                        auto candidate = std::move(outbound_.front());
                        outbound_.pop_front();
                        if (is_cleanup_outbound(candidate.kind)) {
                            if (cleanup_outbound_count_ > 0) {
                                --cleanup_outbound_count_;
                            }
                            selected = std::move(candidate);
                            break;
                        }
                        if (live_outbound_count_ > 0) {
                            --live_outbound_count_;
                        }
                        if (!is_stopped) {
                            selected = std::move(candidate);
                            break;
                        }
                    }
                }
                if (!selected) {
                    return;
                }
                is_cleanup = is_cleanup_outbound(selected->kind);
                active_write_ = ActiveWrite{std::move(*selected), 0, WritePhase::verifying, false};
            }

            // Peer verification runs outside mutex_ while active_write_ tracks the item.
            const auto peer = verify_transport_peer();
            // Sample FRESH clocks AFTER peer verification.
            const auto now = sample_clock();

            if (!peer) {
                const Clocks close_at = now.value_or(last_clock_snapshot());
                {
                    std::lock_guard lock(mutex_);
                    if (active_write_) {
                        auto item = std::move(active_write_->item);
                        active_write_.reset();
                        if (!shutdown_requested_ && is_cleanup_outbound(item.kind)) {
                            push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                                config_.generation,
                                item.cookie,
                                item.kind,
                                WriteOutcome::failed,
                                close_at,
                                {},
                                item.foreground_command,
                                std::move(item.nonce),
                                item.visible_at,
                            }});
                        }
                    }
                }
                close_transport_on_io(StopReason::peer_trust_lost, close_at);
                return;
            }

            if (!now) {
                const Clocks close_at = last_clock_snapshot();
                {
                    std::lock_guard lock(mutex_);
                    if (active_write_) {
                        auto item = std::move(active_write_->item);
                        active_write_.reset();
                        if (!shutdown_requested_ && is_cleanup_outbound(item.kind)) {
                            push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                                config_.generation,
                                item.cookie,
                                item.kind,
                                WriteOutcome::failed,
                                close_at,
                                {},
                                item.foreground_command,
                                std::move(item.nonce),
                                item.visible_at,
                            }});
                        }
                    }
                }
                close_transport_on_io(StopReason::transport_error, close_at);
                return;
            }

            // Revocation-aware final issue linearization point AFTER peer verification and fresh clocks.
            bool fire_priority = false;
            bool fire_normal = false;
            bool close_for_deadline = false;
            bool close_for_protocol = false;
            bool close_for_overflow = false;
            bool suppressed_live = false;
            bool proceed_to_start = false;
            std::size_t write_len = 0;

            {
                std::lock_guard lock(mutex_);
                if (!active_write_) {
                    return;
                }
                if (!stopped_.load(std::memory_order_acquire)) {
                    tighten_stage_deadline_locked(*now);
                    if (live_deadlines_expired_locked(*now)) {
                        fire_priority = latch_stop_locked(StopReason::deadline_expired, *now, false);
                    }
                }

                const bool is_stopped = stopped_.load(std::memory_order_acquire);
                const bool cleanup_expired = cleanup_deadline_mono_.has_value()
                    && now->mono >= *cleanup_deadline_mono_;

                if (shutdown_requested_ || transport_closed_ || outbound_tainted_) {
                    auto item = std::move(active_write_->item);
                    active_write_.reset();
                    if (!shutdown_requested_ && is_cleanup_outbound(item.kind)) {
                        if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                                config_.generation,
                                item.cookie,
                                item.kind,
                                WriteOutcome::failed,
                                *now,
                                {},
                                item.foreground_command,
                                std::move(item.nonce),
                                item.visible_at,
                            }})) {
                            close_for_overflow = true;
                        } else if (!fire_priority) {
                            fire_normal = true;
                        }
                    }
                } else if ((is_stopped || is_cleanup) && cleanup_expired) {
                    auto item = std::move(active_write_->item);
                    active_write_.reset();
                    if (!is_stopped) {
                        fire_priority = latch_stop_locked(StopReason::deadline_expired, *now, false) || fire_priority;
                    }
                    if (!shutdown_requested_ && is_cleanup_outbound(item.kind)) {
                        push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            WriteOutcome::failed,
                            *now,
                            {},
                            item.foreground_command,
                            std::move(item.nonce),
                            item.visible_at,
                        }});
                    }
                    close_for_deadline = true;
                } else if (!is_cleanup && is_stopped) {
                    // Local revoke, service revoke, or deadline expiry occurred during peer verification.
                    active_write_.reset();
                    suppressed_live = true;
                } else if (active_write_->item.wire.empty()
                    || active_write_->item.wire.size() > write_buffer_.size()) {
                    active_write_.reset();
                    close_for_protocol = true;
                } else {
                    active_write_->started_mono = now->mono;
                    active_write_->phase = WritePhase::starting;
                    write_len = active_write_->item.wire.size();
                    std::copy(
                        active_write_->item.wire.begin(),
                        active_write_->item.wire.end(),
                        write_buffer_.begin());
                    proceed_to_start = true;
                }
            }

            if (close_for_deadline) {
                close_transport_on_io(StopReason::deadline_expired, *now, fire_priority);
                return;
            }
            if (close_for_protocol) {
                close_transport_on_io(StopReason::protocol_violation, *now, fire_priority);
                return;
            }
            if (close_for_overflow) {
                close_transport_on_io(StopReason::outbound_overflow, *now, fire_priority);
                return;
            }
            if (fire_priority) {
                notify_wake(WakeKind::priority);
            } else if (fire_normal) {
                notify_wake(WakeKind::normal);
            }
            if (suppressed_live) {
                // Re-check for any priority STOP / cleanup item now waiting.
                continue;
            }
            if (!proceed_to_start) {
                return;
            }

            // Final atomic check for live items right before start_write (no lock held over transport).
            if (!is_cleanup && stopped_.load(std::memory_order_acquire)) {
                {
                    std::lock_guard lock(mutex_);
                    if (active_write_
                        && active_write_->phase == WritePhase::starting
                        && !is_cleanup_outbound(active_write_->item.kind)) {
                        active_write_.reset();
                    }
                }
                continue;
            }

            const bool started = transport_->start_write(write_buffer_.data(), write_len);
            if (!started) {
                const Clocks fail_at = sample_clock().value_or(*now);
                {
                    std::lock_guard lock(mutex_);
                    if (active_write_) {
                        auto item = std::move(active_write_->item);
                        active_write_.reset();
                        if (!shutdown_requested_ && is_cleanup_outbound(item.kind)) {
                            push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                                config_.generation,
                                item.cookie,
                                item.kind,
                                WriteOutcome::failed,
                                fail_at,
                                {},
                                item.foreground_command,
                                std::move(item.nonce),
                                item.visible_at,
                            }});
                        }
                    }
                }
                close_transport_on_io(StopReason::transport_error, fail_at);
                return;
            }

            bool need_cancel = false;
            {
                std::lock_guard lock(mutex_);
                if (active_write_) {
                    active_write_->phase = WritePhase::in_flight;
                    const bool stop_now = stopped_.load(std::memory_order_acquire);
                    if ((!is_cleanup && stop_now) || shutdown_requested_ || transport_closed_) {
                        active_write_->cancel_requested = true;
                        need_cancel = true;
                    }
                }
            }
            if (need_cancel) {
                transport_->cancel_write();
            }
            return;
        }
    }

    void handle_write_ready() {
        const auto completion = transport_->finish_write();

        std::optional<ActiveWrite> finished;
        {
            std::lock_guard lock(mutex_);
            if (!active_write_) {
                return;
            }
            finished = std::move(active_write_);
            active_write_.reset();
        }
        OutboundItem& item = finished->item;
        const Time started_mono = finished->started_mono;
        const bool cancel_requested = finished->cancel_requested;
        const bool is_cleanup = is_cleanup_outbound(item.kind);

        const auto completed_at = sample_clock();
        if (!completed_at) {
            const Clocks close_at = last_clock_snapshot();
            {
                std::lock_guard lock(mutex_);
                if (!shutdown_requested_ && is_cleanup) {
                    const WriteOutcome outcome =
                        (completion.status == Transport::WriteStatus::partial_or_ambiguous
                         || completion.status == Transport::WriteStatus::completed)
                            ? WriteOutcome::ambiguous_partial
                            : WriteOutcome::failed;
                    push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                        config_.generation,
                        item.cookie,
                        item.kind,
                        outcome,
                        close_at,
                        {},
                        item.foreground_command,
                        item.nonce,
                        item.visible_at,
                        outcome == WriteOutcome::ambiguous_partial,
                    }});
                }
            }
            close_transport_on_io(StopReason::transport_error, close_at);
            return;
        }

        if (completion.status == Transport::WriteStatus::broken
            || completion.status == Transport::WriteStatus::error) {
            const StopReason reason = completion.status == Transport::WriteStatus::broken
                ? StopReason::peer_eof
                : StopReason::transport_error;
            {
                std::lock_guard lock(mutex_);
                outbound_tainted_ = true;
                if (!shutdown_requested_) {
                    push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                        config_.generation,
                        item.cookie,
                        item.kind,
                        WriteOutcome::failed,
                        *completed_at,
                        {},
                        item.foreground_command,
                        item.nonce,
                        item.visible_at,
                    }});
                }
            }
            close_transport_on_io(reason, *completed_at);
            return;
        }

        if (completion.status == Transport::WriteStatus::partial_or_ambiguous) {
            bool fire_priority = false;
            bool close_for_deadline = false;
            bool close_for_overflow = false;
            {
                std::lock_guard lock(mutex_);
                outbound_tainted_ = true;
                fire_priority = latch_stop_locked(StopReason::ambiguous_write, *completed_at, false);
                if (!shutdown_requested_) {
                    if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            WriteOutcome::ambiguous_partial,
                            *completed_at,
                            {},
                            item.foreground_command,
                            item.nonce,
                            item.visible_at,
                            true,
                        }})) {
                        close_for_overflow = true;
                    }
                }
                if (!fail_remaining_outbound_locked(*completed_at, WriteOutcome::failed)) {
                    close_for_overflow = true;
                }
                if (cleanup_deadline_mono_ && completed_at->mono >= *cleanup_deadline_mono_) {
                    close_for_deadline = true;
                }
            }
            if (close_for_deadline) {
                close_transport_on_io(StopReason::deadline_expired, *completed_at, fire_priority);
                return;
            }
            if (close_for_overflow) {
                close_transport_on_io(StopReason::outbound_overflow, *completed_at, fire_priority);
                return;
            }
            notify_wake(fire_priority ? WakeKind::priority : WakeKind::normal);
            return;
        }

        if (completion.status == Transport::WriteStatus::not_written) {
            bool fire_priority = false;
            bool close_for_deadline = false;
            bool close_for_overflow = false;
            {
                std::lock_guard lock(mutex_);
                const bool already_stopped = stopped_.load(std::memory_order_acquire);
                if (!already_stopped) {
                    tighten_stage_deadline_locked(*completed_at);
                    const StopReason reason = live_deadlines_expired_locked(*completed_at, started_mono)
                        ? StopReason::deadline_expired
                        : StopReason::transport_error;
                    fire_priority = latch_stop_locked(reason, *completed_at, false);
                }
                const WriteOutcome outcome = (!is_cleanup && stopped_.load(std::memory_order_acquire))
                    ? WriteOutcome::suppressed_after_stop
                    : WriteOutcome::failed;
                if (!shutdown_requested_) {
                    if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            outcome,
                            *completed_at,
                            {},
                            item.foreground_command,
                            item.nonce,
                            item.visible_at,
                        }})) {
                        close_for_overflow = true;
                    }
                }
                if (cleanup_deadline_mono_ && completed_at->mono >= *cleanup_deadline_mono_) {
                    close_for_deadline = true;
                }
            }
            if (close_for_deadline) {
                close_transport_on_io(StopReason::deadline_expired, *completed_at, fire_priority);
                return;
            }
            if (close_for_overflow) {
                close_transport_on_io(StopReason::outbound_overflow, *completed_at, fire_priority);
                return;
            }
            notify_wake(fire_priority ? WakeKind::priority : WakeKind::normal);
            return;
        }

        // WriteStatus::completed: re-verify peer service identity and active console session,
        // then sample FRESH clocks before enforcing all deadlines and committing state.
        const auto peer = verify_transport_peer();
        const auto verified_at = sample_clock();

        if (!peer) {
            const Clocks close_at = verified_at.value_or(*completed_at);
            {
                std::lock_guard lock(mutex_);
                if (!shutdown_requested_) {
                    push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                        config_.generation,
                        item.cookie,
                        item.kind,
                        WriteOutcome::failed,
                        close_at,
                        {},
                        item.foreground_command,
                        item.nonce,
                        item.visible_at,
                    }});
                }
            }
            close_transport_on_io(StopReason::peer_trust_lost, close_at);
            return;
        }

        if (!verified_at) {
            {
                std::lock_guard lock(mutex_);
                if (!shutdown_requested_) {
                    push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                        config_.generation,
                        item.cookie,
                        item.kind,
                        WriteOutcome::ambiguous_partial,
                        *completed_at,
                        *peer,
                        item.foreground_command,
                        item.nonce,
                        item.visible_at,
                        true,
                    }});
                }
            }
            close_transport_on_io(StopReason::transport_error, *completed_at);
            return;
        }

        bool fire_priority = false;
        bool fire_normal = false;
        bool close_for_deadline = false;
        bool close_for_overflow = false;
        {
            std::lock_guard lock(mutex_);
            if (shutdown_requested_ || transport_closed_) {
                return;
            }

            const auto write_by = tunnel_web::checked_add(started_mono, config_.write_timeout_ms);
            const bool write_timed_out = !write_by || verified_at->mono >= *write_by;
            const bool cleanup_expired = cleanup_deadline_mono_.has_value()
                && verified_at->mono >= *cleanup_deadline_mono_;

            if (is_cleanup) {
                if (!stopped_.load(std::memory_order_acquire)) {
                    tighten_stage_deadline_locked(*completed_at);
                    tighten_stage_deadline_locked(*verified_at);
                    if (write_timed_out || live_deadlines_expired_locked(*verified_at, started_mono)) {
                        fire_priority = latch_stop_locked(StopReason::deadline_expired, *verified_at, false);
                    }
                }
                const bool post_latch_cleanup_expired = cleanup_deadline_mono_.has_value()
                    && verified_at->mono >= *cleanup_deadline_mono_;

                if (write_timed_out || cleanup_expired || post_latch_cleanup_expired || cancel_requested) {
                    // Never emit a positive late cleanup result or mark stop_written_.
                    if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            WriteOutcome::failed,
                            *verified_at,
                            *peer,
                            item.foreground_command,
                            item.nonce,
                            item.visible_at,
                        }})) {
                        close_for_overflow = true;
                    } else if (!fire_priority) {
                        fire_normal = true;
                    }
                    if (cleanup_expired || post_latch_cleanup_expired) {
                        close_for_deadline = true;
                    }
                } else {
                    // Only mark stop_written_ AFTER clean queueing succeeds.
                    if (push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            WriteOutcome::completed,
                            *verified_at,
                            *peer,
                            item.foreground_command,
                            item.nonce,
                            item.visible_at,
                        }})) {
                        if (item.kind == OutboundKind::foreground_stop) {
                            stop_written_ = true;
                        }
                        if (!fire_priority) {
                            fire_normal = true;
                        }
                    } else {
                        // Overflowed cleanup queue: receipt preserved as indeterminate.
                        close_for_overflow = true;
                    }
                }
            } else {
                // Live write completion: enforce ALL applicable live deadlines BEFORE committing state.
                if (!stopped_.load(std::memory_order_acquire)) {
                    tighten_stage_deadline_locked(*completed_at);
                    tighten_stage_deadline_locked(*verified_at);
                    bool check_visible_expired = false;
                    if (item.kind == OutboundKind::foreground_reply
                        && item.foreground_command == Kind::check
                        && item.visible_at) {
                        const auto vis_by = tunnel_web::checked_add(
                            *item.visible_at,
                            tunnel_foreground::visibility_ms);
                        check_visible_expired = !vis_by || verified_at->mono >= *vis_by;
                    }
                    if (cancel_requested
                        || write_timed_out
                        || check_visible_expired
                        || live_deadlines_expired_locked(*verified_at, started_mono)) {
                        fire_priority = latch_stop_locked(StopReason::deadline_expired, *verified_at, false);
                    }
                }

                if (stopped_.load(std::memory_order_acquire)) {
                    // Stop latched before/during/at completion of this live write: never commit live state.
                    if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            WriteOutcome::suppressed_after_stop,
                            *verified_at,
                            *peer,
                            item.foreground_command,
                            item.nonce,
                            item.visible_at,
                        }})) {
                        close_for_overflow = true;
                    } else if (!fire_priority) {
                        fire_normal = true;
                    }
                    if (cleanup_deadline_mono_ && verified_at->mono >= *cleanup_deadline_mono_) {
                        close_for_deadline = true;
                    }
                } else if (live_events_.size() >= config_.max_inbound_queue) {
                    fire_priority = latch_stop_locked(StopReason::inbound_overflow, *verified_at, false)
                        || fire_priority;
                    if (!push_cleanup_event_locked(LinkEvent{WriteCompletedEvent{
                            config_.generation,
                            item.cookie,
                            item.kind,
                            WriteOutcome::suppressed_after_stop,
                            *verified_at,
                            *peer,
                            item.foreground_command,
                            item.nonce,
                            item.visible_at,
                        }})) {
                        close_for_overflow = true;
                    }
                    if (cleanup_deadline_mono_ && verified_at->mono >= *cleanup_deadline_mono_) {
                        close_for_deadline = true;
                    }
                } else {
                    if (item.kind == OutboundKind::panel_visible) {
                        panel_visible_written_ = true;
                    } else if (item.kind == OutboundKind::foreground_reply) {
                        if (item.foreground_command == Kind::prepare && frozen_run_.empty()) {
                            frozen_run_ = item.nonce;
                        } else if (item.foreground_command == Kind::begin) {
                            active_allowed_ = true;
                            stage_begin_deadline_mono_.reset();
                            stage_begin_deadline_unix_.reset();
                        }
                        outstanding_n2_.reset();
                    }
                    if (push_live_event_locked(
                            LinkEvent{WriteCompletedEvent{
                                config_.generation,
                                item.cookie,
                                item.kind,
                                WriteOutcome::completed,
                                *verified_at,
                                *peer,
                                item.foreground_command,
                                item.nonce,
                                item.visible_at,
                            }},
                            *verified_at,
                            fire_priority)) {
                        fire_normal = true;
                    }
                }
            }
        }

        if (close_for_deadline) {
            close_transport_on_io(StopReason::deadline_expired, *verified_at, fire_priority);
            return;
        }
        if (close_for_overflow) {
            close_transport_on_io(StopReason::outbound_overflow, *verified_at, fire_priority);
            return;
        }
        if (fire_priority) {
            notify_wake(WakeKind::priority);
        } else if (fire_normal) {
            notify_wake(WakeKind::normal);
        }
    }

    void handle_read_ready() {
        const auto completion = transport_->finish_read();
        // Preserve genuine read arrival time separately from post-verification clock.
        const auto arrived_at = sample_clock();
        if (!arrived_at) {
            close_transport_on_io(StopReason::transport_error, last_clock_snapshot());
            return;
        }

        if (completion.status == Transport::ReadStatus::eof) {
            close_transport_on_io(StopReason::peer_eof, *arrived_at);
            return;
        }
        if (completion.status != Transport::ReadStatus::data
            || completion.bytes == 0
            || completion.bytes > read_buffer_.size()) {
            close_transport_on_io(StopReason::transport_error, *arrived_at);
            return;
        }

        const auto peer = verify_transport_peer();
        // Sample FRESH clock AFTER peer verification before dispatching any read line.
        const auto verified_at = sample_clock();
        if (!peer) {
            close_transport_on_io(StopReason::peer_trust_lost, verified_at.value_or(*arrived_at));
            return;
        }
        if (!verified_at) {
            close_transport_on_io(StopReason::transport_error, *arrived_at);
            return;
        }

        // Enforce all applicable deadlines freshly after wait_io and peer verification.
        check_deadlines_and_cancel(*verified_at);

        std::string_view chunk(read_buffer_.data(), completion.bytes);
        while (!chunk.empty()) {
            if (should_exit_io_loop()) {
                return;
            }
            const auto state = line_.next(chunk);
            if (state == tunnel_panel::Line::State::invalid) {
                close_transport_on_io(StopReason::protocol_violation, *verified_at);
                return;
            }
            if (state == tunnel_panel::Line::State::partial) {
                break;
            }
            const std::string_view wire = line_.wire();
            handle_line(wire, *arrived_at, *verified_at, *peer);
            line_.clear();
        }

        if (!should_exit_io_loop()
            && !transport_->start_read(read_buffer_.data(), read_buffer_.size())) {
            const Clocks err_at = sample_clock().value_or(*verified_at);
            close_transport_on_io(StopReason::transport_error, err_at);
        }
    }

    void handle_line(
        std::string_view wire,
        Clocks arrived_at,
        Clocks verified_at,
        const PeerSnapshot& peer) {
        if (stopped_.load(std::memory_order_acquire)) {
            handle_line_stopped(wire, arrived_at, verified_at, peer);
        } else {
            handle_line_live(wire, arrived_at, verified_at, peer);
        }
    }

    void handle_line_live(
        std::string_view wire,
        Clocks arrived_at,
        Clocks verified_at,
        const PeerSnapshot& peer) {
        bool fire_priority = false;
        bool fire_normal = false;
        bool protocol_fault = false;
        bool close_for_deadline = false;
        bool close_for_overflow = false;
        bool defer_to_stopped = false;

        {
            std::lock_guard lock(mutex_);
            if (shutdown_requested_ || transport_closed_) {
                return;
            }
            if (!stopped_.load(std::memory_order_acquire)) {
                tighten_stage_deadline_locked(arrived_at);
                tighten_stage_deadline_locked(verified_at);
                if (live_deadlines_expired_locked(verified_at)) {
                    fire_priority = latch_stop_locked(StopReason::deadline_expired, verified_at, false);
                }
            }
            if (stopped_.load(std::memory_order_acquire)) {
                defer_to_stopped = true;
            } else if (!panel_visible_written_) {
                protocol_fault = true;
            } else if (awaiting_begin_) {
                // Immediate next line after STAGE must be either terminal REVOKE for the
                // provisional scope or the exact matching foreground N2 BEGIN.
                if (provisional_scope_) {
                    const auto media = staff_media::decode_service_message(wire, *provisional_scope_);
                    if (media && media->is_revoke()) {
                        fire_priority = latch_stop_locked(StopReason::service_revoked, arrived_at, false)
                            || fire_priority;
                        if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                            close_for_deadline = true;
                        } else if (!push_cleanup_event_locked(LinkEvent{ServiceRevokeEvent{
                                config_.generation,
                                *media->as_revoke(),
                                std::string(wire),
                                arrived_at,
                                peer,
                            }})) {
                            close_for_overflow = true;
                        } else if (!fire_priority) {
                            fire_normal = true;
                        }
                    } else if (staff_media::match_foreground_begin(wire, *provisional_scope_)) {
                        const auto frame = tunnel_foreground::decode(wire);
                        if (frame && frame->kind == Kind::begin && !outstanding_n2_) {
                            const auto expires_unix = staff_media::parse_wire_integer(frame->fields[5], false);
                            const auto reply_by = tunnel_web::checked_add(
                                arrived_at.mono,
                                tunnel_foreground::visibility_ms);
                            std::optional<Time> hard_mono;
                            if (expires_unix
                                && *expires_unix > arrived_at.unix_ms
                                && *expires_unix - arrived_at.unix_ms <= tunnel_foreground::maximum_run_ms
                                && *expires_unix > verified_at.unix_ms
                                && *expires_unix - verified_at.unix_ms <= tunnel_foreground::maximum_run_ms) {
                                const auto hard_arrived = tunnel_web::checked_add(
                                    arrived_at.mono,
                                    *expires_unix - arrived_at.unix_ms);
                                const auto hard_verified = tunnel_web::checked_add(
                                    verified_at.mono,
                                    *expires_unix - verified_at.unix_ms);
                                if (hard_arrived && hard_verified) {
                                    hard_mono = std::min(*hard_arrived, *hard_verified);
                                }
                            }
                            if (!expires_unix) {
                                protocol_fault = true;
                            } else if (!reply_by
                                || verified_at.mono >= *reply_by
                                || !hard_mono
                                || verified_at.mono >= *hard_mono
                                || verified_at.unix_ms >= *expires_unix) {
                                fire_priority = latch_stop_locked(StopReason::deadline_expired, verified_at, false)
                                    || fire_priority;
                                if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                                    close_for_deadline = true;
                                }
                            } else if (live_events_.size() >= config_.max_inbound_queue) {
                                fire_priority = latch_stop_locked(StopReason::inbound_overflow, verified_at, false)
                                    || fire_priority;
                                if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                                    close_for_deadline = true;
                                }
                            } else {
                                awaiting_begin_ = false;
                                begin_seen_ = true;
                                bound_scope_ = *provisional_scope_;
                                begin_hard_deadline_mono_ = *hard_mono;
                                begin_hard_deadline_unix_ = *expires_unix;
                                outstanding_n2_ = OutstandingN2{
                                    Kind::begin,
                                    std::string(frame->nonce),
                                    arrived_at.mono,
                                    false,
                                };
                                if (push_live_event_locked(
                                        LinkEvent{ForegroundCommandEvent{
                                            config_.generation,
                                            Kind::begin,
                                            std::string(frame->nonce),
                                            std::string(wire),
                                            arrived_at,
                                            peer,
                                        }},
                                        verified_at,
                                        fire_priority)) {
                                    fire_normal = true;
                                }
                            }
                        } else {
                            protocol_fault = true;
                        }
                    } else {
                        protocol_fault = true;
                    }
                } else {
                    protocol_fault = true;
                }
            } else if (wire.starts_with(staff_media::protocol_prefix)) {
                if (bound_scope_) {
                    const auto media = staff_media::decode_service_message(wire, *bound_scope_);
                    if (!media) {
                        protocol_fault = true;
                    } else if (media->is_revoke()) {
                        fire_priority = latch_stop_locked(StopReason::service_revoked, arrived_at, false)
                            || fire_priority;
                        if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                            close_for_deadline = true;
                        } else if (!push_cleanup_event_locked(LinkEvent{ServiceRevokeEvent{
                                config_.generation,
                                *media->as_revoke(),
                                std::string(wire),
                                arrived_at,
                                peer,
                            }})) {
                            close_for_overflow = true;
                        } else if (!fire_priority) {
                            fire_normal = true;
                        }
                    } else if (const auto* active = media->as_active()) {
                        // ACTIVE requires BEGUN write completion, then runs independently of CHECK round-trips.
                        if (!active_allowed_) {
                            protocol_fault = true;
                        } else {
                            const auto active_cutoff = project_live_media_cutoff(*active, arrived_at, verified_at);
                            if (!active_cutoff) {
                                fire_priority = latch_stop_locked(StopReason::deadline_expired, verified_at, false)
                                    || fire_priority;
                                if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                                    close_for_deadline = true;
                                }
                            } else if (push_live_event_locked(
                                    LinkEvent{MediaActiveEvent{
                                        config_.generation,
                                        *active,
                                        std::string(wire),
                                        arrived_at,
                                        peer,
                                    }},
                                    verified_at,
                                    fire_priority)) {
                                fire_normal = true;
                            }
                        }
                    } else {
                        // Duplicate STAGE after BEGIN is forbidden.
                        protocol_fault = true;
                    }
                } else {
                    // Before BEGIN, only one provisional STAGE matching frozen attempt + PREPARE run
                    // is permitted, and never interleaved with an outstanding N2 command.
                    if (frozen_run_.empty() || stage_seen_ || outstanding_n2_) {
                        protocol_fault = true;
                    } else {
                        const auto stage = staff_media::decode_pending_stage(wire, config_.attempt, frozen_run_);
                        if (!stage) {
                            protocol_fault = true;
                        } else {
                            const auto stage_cutoff = project_live_media_cutoff(*stage, arrived_at, verified_at);
                            if (!stage_cutoff) {
                                fire_priority = latch_stop_locked(StopReason::deadline_expired, verified_at, false)
                                    || fire_priority;
                                if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                                    close_for_deadline = true;
                                }
                            } else if (live_events_.size() >= config_.max_inbound_queue) {
                                fire_priority = latch_stop_locked(StopReason::inbound_overflow, verified_at, false)
                                    || fire_priority;
                                if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                                    close_for_deadline = true;
                                }
                            } else {
                                stage_seen_ = true;
                                awaiting_begin_ = true;
                                provisional_scope_ = stage->scope;
                                stage_begin_deadline_mono_ = stage_cutoff->mono;
                                stage_begin_deadline_unix_ = stage_cutoff->unix_ms;
                                if (push_live_event_locked(
                                        LinkEvent{MediaStageEvent{
                                            config_.generation,
                                            *stage,
                                            std::string(wire),
                                            arrived_at,
                                            peer,
                                        }},
                                        verified_at,
                                        fire_priority)) {
                                    fire_normal = true;
                                }
                            }
                        }
                    }
                }
            } else {
                const auto frame = tunnel_foreground::decode(wire);
                if (!frame
                    || !is_incoming_n2_command(frame->kind)
                    || frame->kind == Kind::begin
                    || outstanding_n2_) {
                    protocol_fault = true;
                } else if (frame->kind == Kind::prepare
                    && (!frozen_run_.empty()
                        || begin_seen_
                        || frame->nonce == config_.attempt
                        || frame->nonce == config_.rendezvous)) {
                    protocol_fault = true;
                } else if (frame->kind == Kind::hello && (hello_seen_ || !frozen_run_.empty() || begin_seen_)) {
                    protocol_fault = true;
                } else {
                    const auto reply_by = tunnel_web::checked_add(
                        arrived_at.mono,
                        tunnel_foreground::visibility_ms);
                    if (!reply_by || verified_at.mono >= *reply_by) {
                        fire_priority = latch_stop_locked(StopReason::deadline_expired, verified_at, false)
                            || fire_priority;
                        if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                            close_for_deadline = true;
                        }
                    } else if (live_events_.size() >= config_.max_inbound_queue) {
                        fire_priority = latch_stop_locked(StopReason::inbound_overflow, verified_at, false)
                            || fire_priority;
                        if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                            close_for_deadline = true;
                        }
                    } else {
                        if (frame->kind == Kind::hello) {
                            hello_seen_ = true;
                        }
                        outstanding_n2_ = OutstandingN2{
                            frame->kind,
                            std::string(frame->nonce),
                            arrived_at.mono,
                            false,
                        };
                        if (push_live_event_locked(
                                LinkEvent{ForegroundCommandEvent{
                                    config_.generation,
                                    frame->kind,
                                    std::string(frame->nonce),
                                    std::string(wire),
                                    arrived_at,
                                    peer,
                                }},
                                verified_at,
                                fire_priority)) {
                            fire_normal = true;
                        }
                    }
                }
            }
        }

        if (protocol_fault) {
            close_transport_on_io(StopReason::protocol_violation, verified_at, fire_priority);
            return;
        }
        if (close_for_deadline) {
            close_transport_on_io(StopReason::deadline_expired, verified_at, fire_priority);
            return;
        }
        if (close_for_overflow) {
            close_transport_on_io(StopReason::inbound_overflow, verified_at, fire_priority);
            return;
        }
        if (defer_to_stopped) {
            if (fire_priority) {
                notify_wake(WakeKind::priority);
            }
            handle_line_stopped(wire, arrived_at, verified_at, peer);
            return;
        }
        if (fire_priority) {
            notify_wake(WakeKind::priority);
        } else if (fire_normal) {
            notify_wake(WakeKind::normal);
        }
    }

    void handle_line_stopped(
        std::string_view wire,
        Clocks arrived_at,
        Clocks verified_at,
        const PeerSnapshot& peer) {
        bool fire_normal = false;
        bool protocol_fault = false;
        bool close_for_deadline = false;
        bool close_for_overflow = false;

        {
            std::lock_guard lock(mutex_);
            if (shutdown_requested_ || transport_closed_) {
                return;
            }
            if (cleanup_deadline_mono_ && verified_at.mono >= *cleanup_deadline_mono_) {
                close_for_deadline = true;
            } else if (const auto frame = tunnel_foreground::decode(wire)) {
                if (frame->kind == Kind::stop_ack) {
                    if (!stop_written_
                        || stop_ack_consumed_
                        || stop_nonce_.empty()
                        || frame->nonce != stop_nonce_) {
                        // Reject mismatch or duplicate STOP_ACK and preserve unconfirmed consequence.
                        stop_ack_consumed_ = true;
                        stop_nonce_.clear();
                        protocol_fault = true;
                    } else {
                        stop_ack_consumed_ = true;
                        if (!push_cleanup_event_locked(LinkEvent{StopAckEvent{
                                config_.generation,
                                std::string(frame->nonce),
                                std::string(wire),
                                arrived_at,
                                peer,
                            }})) {
                            close_for_overflow = true;
                        } else {
                            fire_normal = true;
                        }
                    }
                } else if (is_incoming_n2_command(frame->kind)) {
                    // Crossed live N2 command in flight while local Stop/revoke was latched: suppress.
                    if (++crossed_cleanup_frames_ > config_.max_crossed_cleanup_frames) {
                        protocol_fault = true;
                    }
                } else {
                    protocol_fault = true;
                }
            } else if (wire.starts_with(staff_media::protocol_prefix)) {
                const auto& active_scope = bound_scope_ ? bound_scope_ : provisional_scope_;
                if (active_scope) {
                    const auto media = staff_media::decode_service_message(wire, *active_scope);
                    if (media && media->is_revoke()) {
                        if (!push_cleanup_event_locked(LinkEvent{ServiceRevokeEvent{
                                config_.generation,
                                *media->as_revoke(),
                                std::string(wire),
                                arrived_at,
                                peer,
                            }})) {
                            close_for_overflow = true;
                        } else {
                            fire_normal = true;
                        }
                    } else if (media && media->as_active() && bound_scope_) {
                        // Crossed ACTIVE in flight during stop/cleanup: suppress without closing cleanup.
                        if (++crossed_cleanup_frames_ > config_.max_crossed_cleanup_frames) {
                            protocol_fault = true;
                        }
                    } else {
                        protocol_fault = true;
                    }
                } else if (!frozen_run_.empty()
                    && staff_media::decode_pending_stage(wire, config_.attempt, frozen_run_).has_value()) {
                    // Crossed STAGE in flight while local stop was latched: suppress without binding scope.
                    if (++crossed_cleanup_frames_ > config_.max_crossed_cleanup_frames) {
                        protocol_fault = true;
                    }
                } else {
                    protocol_fault = true;
                }
            } else {
                protocol_fault = true;
            }
        }

        if (close_for_deadline) {
            close_transport_on_io(StopReason::deadline_expired, verified_at);
            return;
        }
        if (protocol_fault) {
            close_transport_on_io(StopReason::protocol_violation, verified_at);
            return;
        }
        if (close_for_overflow) {
            close_transport_on_io(StopReason::inbound_overflow, verified_at, true);
            return;
        }
        if (fire_normal) {
            notify_wake(WakeKind::normal);
        }
    }

    const LinkConfig config_;
    const WakeCallback wake_;
    const std::unique_ptr<Transport> transport_;
    const std::uint32_t local_process_;
    const std::uint32_t local_session_;

    std::atomic<bool> stopped_{false};
    std::atomic<bool> callbacks_disarmed_{false};
    std::atomic<WriteCookie> next_cookie_{1};
    std::atomic<bool> drain_started_{false};
    std::atomic<bool> drain_completed_{false};

    mutable std::mutex clock_mutex_;
    std::optional<Clocks> last_clock_;

    mutable std::mutex mutex_;
    bool started_ = false;
    bool shutdown_requested_ = false;
    bool authenticated_ = false;
    bool panel_visible_enqueued_ = false;
    bool panel_visible_written_ = false;
    bool hello_seen_ = false;
    bool stage_seen_ = false;
    bool awaiting_begin_ = false;
    bool begin_seen_ = false;
    bool active_allowed_ = false;
    bool stop_enqueued_ = false;
    bool stop_written_ = false;
    bool stop_ack_consumed_ = false;
    bool outbound_tainted_ = false;
    bool transport_closed_ = false;
    bool closed_event_emitted_ = false;
    bool cleanup_overflow_ = false;

    Clocks connected_at_{};
    Clocks authenticated_at_{};
    PeerSnapshot verified_peer_{};
    std::optional<StopInfo> stop_info_;
    std::optional<Time> live_deadline_mono_;
    std::optional<Time> stage_begin_deadline_mono_;
    std::optional<Time> stage_begin_deadline_unix_;
    std::optional<Time> begin_hard_deadline_mono_;
    std::optional<Time> begin_hard_deadline_unix_;
    std::optional<Time> cleanup_deadline_mono_;

    std::optional<OutstandingN2> outstanding_n2_;
    std::string frozen_run_;
    std::optional<staff_media::Scope> provisional_scope_;
    std::optional<staff_media::Scope> bound_scope_;
    std::string stop_nonce_;

    std::deque<LinkEvent> live_events_;
    std::deque<LinkEvent> cleanup_events_;
    std::deque<LinkEvent> overflow_cleanup_events_;
    std::optional<LinkClosedEvent> reserved_closed_event_;
    std::optional<OutboundItem> priority_stop_outbound_;
    std::deque<OutboundItem> outbound_;
    std::size_t live_outbound_count_ = 0;
    std::size_t cleanup_outbound_count_ = 0;
    std::optional<ActiveWrite> active_write_;

    // Owned exclusively by the single I/O thread while running.
    std::size_t crossed_cleanup_frames_ = 0;
    tunnel_panel::Line line_;
    std::array<char, max_wire_bytes> read_buffer_{};
    std::array<char, max_wire_bytes> write_buffer_{};

    std::mutex teardown_mutex_;
    std::condition_variable io_done_cv_;
    bool io_finished_ = false;
    std::thread io_thread_;
};

bool StaffPanelLink::normalize_config(LinkConfig& config) {
    if (config.generation == 0
        || !tunnel_foreground::nonce_valid(config.attempt)
        || !tunnel_foreground::nonce_valid(config.rendezvous)
        || config.attempt == config.rendezvous
        || config.process == 0
        || config.session == 0
        || config.session == MAXDWORD
        || config.dispatched_at < 0
        || config.max_inbound_queue == 0 || config.max_inbound_queue > 4096
        || config.max_outbound_queue == 0 || config.max_outbound_queue > 4096
        || config.max_cleanup_queue == 0 || config.max_cleanup_queue > 4096
        || config.max_crossed_cleanup_frames == 0 || config.max_crossed_cleanup_frames > 4096
        || config.write_timeout_ms <= 0
        || config.cleanup_timeout_ms <= 0
        || config.shutdown_wait_ms < 0) {
        return false;
    }
    if (config.shutdown_wait_ms == 0) {
        config.shutdown_wait_ms = default_shutdown_wait_ms;
    }
    if (config.startup_deadline_mono == 0) {
        const auto startup = tunnel_web::checked_add(config.dispatched_at, tunnel_foreground::startup_ms);
        if (!startup) {
            return false;
        }
        config.startup_deadline_mono = *startup;
    } else if (config.startup_deadline_mono <= config.dispatched_at) {
        return false;
    }
    return true;
}

std::optional<Clocks> local_clocks() { return read_win32_clocks(); }

std::unique_ptr<StaffPanelLink> StaffPanelLink::create(LinkConfig config, WakeCallback wake) {
    return create_with_identity_probe(
        std::move(config),
        std::move(wake),
        win32_local_identity_probe());
}

std::unique_ptr<StaffPanelLink> StaffPanelLink::create_with_identity_probe(
    LinkConfig config,
    WakeCallback wake,
    const LocalIdentityProbe& probe) {
    if (!normalize_config(config)) {
        return nullptr;
    }
    const auto verified_local = query_and_verify_local_identity(probe, config.process, config.session);
    if (!verified_local) {
        return nullptr;
    }
    auto transport = std::make_unique<Win32PipeTransport>(
        verified_local->process,
        verified_local->session);
    const std::uint64_t gen = config.generation;
    auto core = std::make_shared<Core>(
        std::move(config),
        std::move(wake),
        std::move(transport),
        verified_local->process,
        verified_local->session);
    return std::unique_ptr<StaffPanelLink>(new StaffPanelLink(std::move(core), gen));
}

std::unique_ptr<StaffPanelLink> StaffPanelLink::create_with_transport(
    LinkConfig config,
    WakeCallback wake,
    std::unique_ptr<Transport> transport) {
    if (!transport || !normalize_config(config)) {
        return nullptr;
    }
    const std::uint64_t gen = config.generation;
    const std::uint32_t synthetic_process = config.process;
    const std::uint32_t synthetic_session = config.session;
    auto core = std::make_shared<Core>(
        std::move(config),
        std::move(wake),
        std::move(transport),
        synthetic_process,
        synthetic_session);
    return std::unique_ptr<StaffPanelLink>(new StaffPanelLink(std::move(core), gen));
}

StaffPanelLink::StaffPanelLink(std::shared_ptr<Core> core, std::uint64_t generation)
    : generation_(generation),
      core_(std::move(core)) {}

StaffPanelLink::~StaffPanelLink() {
    shutdown();
}

bool StaffPanelLink::start() {
    return core_->start(core_);
}

void StaffPanelLink::shutdown() noexcept {
    if (core_) {
        core_->shutdown(core_);
    }
}

bool StaffPanelLink::stopped() const {
    return core_->stopped_.load(std::memory_order_acquire);
}

std::optional<StopInfo> StaffPanelLink::stop_info() const {
    std::lock_guard lock(core_->mutex_);
    return core_->stop_info_;
}

std::optional<tunnel_foreground::Peer> StaffPanelLink::make_peer(
    const PeerSnapshot& snapshot,
    bool visible,
    bool stop_visible) const {
    std::lock_guard lock(core_->mutex_);
    if (!core_->authenticated_
        || core_->shutdown_requested_
        || core_->transport_closed_
        || core_->drain_started_.load(std::memory_order_acquire)
        || (core_->stop_info_ && core_->stop_info_->transport_closed)
        || core_->local_process_ == 0
        || core_->local_session_ == 0
        || core_->local_session_ == MAXDWORD
        || snapshot.console_session != core_->local_session_
        || !tunnel_panel::same_service(core_->verified_peer_.service, snapshot.service)) {
        return std::nullopt;
    }
    return tunnel_foreground::Peer{
        core_->config_.rendezvous,
        core_->local_process_,
        core_->local_session_,
        snapshot.console_session,
        core_->connected_at_.mono,
        core_->authenticated_at_.mono,
        true,
        true,
        visible,
        stop_visible,
    };
}

void StaffPanelLink::set_live_deadline(Time mono_ms) {
    bool fire_priority = false;
    const auto now = core_->sample_clock();
    {
        std::lock_guard lock(core_->mutex_);
        if (core_->shutdown_requested_ || core_->stopped_.load(std::memory_order_acquire)) {
            return;
        }
        if (!now) {
            // Missing clock or monotonic/UTC rollback: reject renewal and latch stop.
            fire_priority = core_->latch_stop_locked(
                StopReason::transport_error,
                core_->last_clock_snapshot(),
                false);
        } else {
            core_->tighten_stage_deadline_locked(*now);
            if (core_->live_deadlines_expired_locked(*now) || mono_ms <= 0 || now->mono >= mono_ms) {
                // Prior deadline already expired or new deadline not live: never overwrite prior deadline.
                fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
            } else {
                core_->live_deadline_mono_ = mono_ms;
            }
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
}

void StaffPanelLink::set_cleanup_deadline(Time mono_ms) {
    bool fire_priority = false;
    const auto now = core_->sample_clock();
    {
        std::lock_guard lock(core_->mutex_);
        if (core_->shutdown_requested_ || core_->transport_closed_) {
            return;
        }
        if (!now || mono_ms < 0) {
            const Clocks at = now.value_or(core_->last_clock_snapshot());
            fire_priority = core_->latch_stop_locked(StopReason::transport_error, at, false);
            core_->cleanup_deadline_mono_ = 0;
        } else if (core_->cleanup_deadline_mono_) {
            core_->cleanup_deadline_mono_ = std::min(*core_->cleanup_deadline_mono_, mono_ms);
        } else {
            core_->cleanup_deadline_mono_ = mono_ms;
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
}

void StaffPanelLink::revoke_local(StopReason reason) {
    if (reason == StopReason::none) {
        reason = StopReason::local_cancel;
    }
    const Clocks now = core_->sample_clock().value_or(core_->last_clock_snapshot());
    bool fire_priority = false;
    {
        std::lock_guard lock(core_->mutex_);
        fire_priority = core_->latch_stop_locked(reason, now, false);
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
}

WriteCookie StaffPanelLink::send_panel_visible() {
    std::string wire;
    wire.reserve(25 + core_->config_.attempt.size() + 1 + core_->config_.rendezvous.size() + 1);
    wire.append("FRONTERA-PANEL-2 VISIBLE ");
    wire.append(core_->config_.attempt);
    wire.push_back(' ');
    wire.append(core_->config_.rendezvous);
    wire.push_back('\n');
    if (wire.size() > max_wire_bytes) {
        return 0;
    }

    const auto now = core_->sample_clock();
    WriteCookie cookie = 0;
    bool fire_priority = false;
    {
        std::lock_guard lock(core_->mutex_);
        if (core_->stopped_.load(std::memory_order_acquire)
            || core_->shutdown_requested_
            || !core_->authenticated_
            || core_->panel_visible_enqueued_
            || core_->outbound_tainted_
            || core_->transport_closed_) {
            return 0;
        }
        if (!now) {
            fire_priority = core_->latch_stop_locked(
                StopReason::transport_error,
                core_->last_clock_snapshot(),
                false);
        } else if (core_->live_deadlines_expired_locked(*now)) {
            fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
        } else if (core_->live_outbound_count_ >= core_->config_.max_outbound_queue) {
            fire_priority = core_->latch_stop_locked(StopReason::outbound_overflow, *now, false);
        } else {
            cookie = core_->next_cookie_.fetch_add(1, std::memory_order_relaxed);
            core_->panel_visible_enqueued_ = true;
            core_->outbound_.push_back(Core::OutboundItem{
                cookie,
                OutboundKind::panel_visible,
                std::move(wire),
                std::nullopt,
                {},
                std::nullopt,
            });
            ++core_->live_outbound_count_;
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
    return cookie;
}

WriteCookie StaffPanelLink::send_foreground_reply(
    std::string wire,
    Kind command_kind,
    std::string nonce,
    std::optional<Time> visible_at) {
    if (wire.empty() || wire.size() > max_wire_bytes) {
        return 0;
    }
    const auto frame = tunnel_foreground::decode(wire);
    if (!frame
        || frame->nonce != nonce
        || !valid_foreground_reply_pair(command_kind, frame->kind, visible_at)) {
        return 0;
    }

    const auto now = core_->sample_clock();
    WriteCookie cookie = 0;
    bool fire_priority = false;
    {
        std::lock_guard lock(core_->mutex_);
        if (core_->stopped_.load(std::memory_order_acquire)
            || core_->shutdown_requested_
            || !core_->panel_visible_written_
            || core_->outbound_tainted_
            || core_->transport_closed_
            || !core_->outstanding_n2_
            || core_->outstanding_n2_->reply_enqueued
            || core_->outstanding_n2_->kind != command_kind
            || core_->outstanding_n2_->nonce != nonce) {
            return 0;
        }
        if (command_kind == Kind::check && *visible_at < core_->outstanding_n2_->arrived_mono) {
            return 0;
        }
        if (!now) {
            fire_priority = core_->latch_stop_locked(
                StopReason::transport_error,
                core_->last_clock_snapshot(),
                false);
        } else {
            core_->tighten_stage_deadline_locked(*now);
            if (core_->live_deadlines_expired_locked(*now)) {
                fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
            } else if (core_->live_outbound_count_ >= core_->config_.max_outbound_queue) {
                fire_priority = core_->latch_stop_locked(StopReason::outbound_overflow, *now, false);
            } else {
                cookie = core_->next_cookie_.fetch_add(1, std::memory_order_relaxed);
                core_->outstanding_n2_->reply_enqueued = true;
                core_->outbound_.push_back(Core::OutboundItem{
                    cookie,
                    OutboundKind::foreground_reply,
                    std::move(wire),
                    command_kind,
                    std::move(nonce),
                    visible_at,
                });
                ++core_->live_outbound_count_;
            }
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
    return cookie;
}

WriteCookie StaffPanelLink::send_media_grant(std::string wire) {
    if (wire.empty() || wire.size() > max_wire_bytes) {
        return 0;
    }
    const auto now = core_->sample_clock();
    WriteCookie cookie = 0;
    bool fire_priority = false;
    {
        std::lock_guard lock(core_->mutex_);
        if (core_->stopped_.load(std::memory_order_acquire)
            || core_->shutdown_requested_
            || !core_->active_allowed_
            || !core_->bound_scope_
            || core_->outbound_tainted_
            || core_->transport_closed_
            || !valid_outbound_grant(wire, *core_->bound_scope_)) {
            return 0;
        }
        if (!now) {
            fire_priority = core_->latch_stop_locked(
                StopReason::transport_error,
                core_->last_clock_snapshot(),
                false);
        } else if (core_->live_deadlines_expired_locked(*now)) {
            fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
        } else if (core_->live_outbound_count_ >= core_->config_.max_outbound_queue) {
            fire_priority = core_->latch_stop_locked(StopReason::outbound_overflow, *now, false);
        } else {
            cookie = core_->next_cookie_.fetch_add(1, std::memory_order_relaxed);
            core_->outbound_.push_back(Core::OutboundItem{
                cookie,
                OutboundKind::media_grant,
                std::move(wire),
                std::nullopt,
                {},
                std::nullopt,
            });
            ++core_->live_outbound_count_;
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
    return cookie;
}

WriteCookie StaffPanelLink::send_media_grant(const staff_media::GrantMessage& message) {
    auto encoded = staff_media::encode_grant(message);
    if (!encoded) {
        return 0;
    }
    return send_media_grant(std::move(*encoded));
}

WriteCookie StaffPanelLink::send_foreground_stop(std::string wire) {
    // Parse STOP bytes without early return so local cancellation ALWAYS latches first.
    const auto frame = (!wire.empty() && wire.size() <= max_wire_bytes)
        ? tunnel_foreground::decode(wire)
        : std::nullopt;
    const bool valid_wire = frame.has_value()
        && frame->kind == Kind::stop
        && frame->nonce != core_->config_.attempt
        && frame->nonce != core_->config_.rendezvous;

    const auto sampled_now = core_->sample_clock();
    const Clocks now = sampled_now.value_or(core_->last_clock_snapshot());
    WriteCookie cookie = 0;
    bool fire_priority = false;
    {
        std::lock_guard lock(core_->mutex_);
        // Latch local cancellation even on malformed or missing STOP bytes.
        fire_priority = core_->latch_stop_locked(StopReason::local_cancel, now, false);
        const bool cleanup_expired = !sampled_now
            || (core_->cleanup_deadline_mono_.has_value()
                && sampled_now->mono >= *core_->cleanup_deadline_mono_);
        const bool nonce_reused = valid_wire
            && ((!core_->frozen_run_.empty() && frame->nonce == core_->frozen_run_)
                || (core_->provisional_scope_ && frame->nonce == core_->provisional_scope_->begin_nonce)
                || (core_->bound_scope_ && frame->nonce == core_->bound_scope_->begin_nonce));

        // Reserved priority STOP slot dispatches ahead of all queued cleanup and cannot be
        // blocked by a full cleanup queue. Fails explicitly (returns 0) if dispatch is impossible.
        if (valid_wire
            && !nonce_reused
            && !core_->shutdown_requested_
            && core_->authenticated_
            && !core_->stop_enqueued_
            && !core_->outbound_tainted_
            && !core_->transport_closed_
            && !cleanup_expired) {
            cookie = core_->next_cookie_.fetch_add(1, std::memory_order_relaxed);
            core_->stop_enqueued_ = true;
            core_->stop_nonce_ = std::string(frame->nonce);
            core_->priority_stop_outbound_ = Core::OutboundItem{
                cookie,
                OutboundKind::foreground_stop,
                std::move(wire),
                Kind::stop,
                core_->stop_nonce_,
                std::nullopt,
            };
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
    return cookie;
}

WriteCookie StaffPanelLink::send_media_evidence(std::string wire) {
    if (wire.empty() || wire.size() > max_wire_bytes) {
        return 0;
    }
    const auto now = core_->sample_clock();
    WriteCookie cookie = 0;
    bool fire_priority = false;
    {
        std::lock_guard lock(core_->mutex_);
        const auto& scope = core_->bound_scope_ ? core_->bound_scope_ : core_->provisional_scope_;
        if (core_->shutdown_requested_
            || !core_->authenticated_
            || !scope
            || core_->outbound_tainted_
            || core_->transport_closed_
            || !valid_outbound_evidence(wire, *scope)) {
            return 0;
        }
        if (!now) {
            fire_priority = core_->latch_stop_locked(
                StopReason::transport_error,
                core_->last_clock_snapshot(),
                false);
        } else if (core_->cleanup_deadline_mono_ && now->mono >= *core_->cleanup_deadline_mono_) {
            if (!core_->stopped_.load(std::memory_order_acquire)) {
                fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
            }
        } else {
            if (!core_->stopped_.load(std::memory_order_acquire)) {
                core_->tighten_stage_deadline_locked(*now);
                if (core_->live_deadlines_expired_locked(*now)) {
                    fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
                }
            }
            const bool cleanup_expired = core_->cleanup_deadline_mono_
                && now->mono >= *core_->cleanup_deadline_mono_;
            if (!cleanup_expired) {
                if (core_->cleanup_outbound_count_ >= core_->config_.max_cleanup_queue) {
                    fire_priority = core_->latch_stop_locked(StopReason::outbound_overflow, *now, false)
                        || fire_priority;
                } else {
                    cookie = core_->next_cookie_.fetch_add(1, std::memory_order_relaxed);
                    core_->outbound_.push_back(Core::OutboundItem{
                        cookie,
                        OutboundKind::media_evidence,
                        std::move(wire),
                        std::nullopt,
                        {},
                        std::nullopt,
                    });
                    ++core_->cleanup_outbound_count_;
                }
            }
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
    return cookie;
}

WriteCookie StaffPanelLink::send_media_evidence(const staff_media::EvidenceMessage& message) {
    auto encoded = staff_media::encode_evidence(message);
    if (!encoded) {
        return 0;
    }
    return send_media_evidence(std::move(*encoded));
}

WriteCookie StaffPanelLink::send_media_settled(std::string wire) {
    if (wire.empty() || wire.size() > max_wire_bytes) {
        return 0;
    }
    const auto now = core_->sample_clock();
    WriteCookie cookie = 0;
    bool fire_priority = false;
    {
        std::lock_guard lock(core_->mutex_);
        const auto& scope = core_->bound_scope_ ? core_->bound_scope_ : core_->provisional_scope_;
        if (core_->shutdown_requested_
            || !core_->authenticated_
            || !scope
            || core_->outbound_tainted_
            || core_->transport_closed_
            || !valid_outbound_settled(wire, *scope)) {
            return 0;
        }
        if (!now) {
            fire_priority = core_->latch_stop_locked(
                StopReason::transport_error,
                core_->last_clock_snapshot(),
                false);
        } else if (core_->cleanup_deadline_mono_ && now->mono >= *core_->cleanup_deadline_mono_) {
            if (!core_->stopped_.load(std::memory_order_acquire)) {
                fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
            }
        } else {
            if (!core_->stopped_.load(std::memory_order_acquire)) {
                core_->tighten_stage_deadline_locked(*now);
                if (core_->live_deadlines_expired_locked(*now)) {
                    fire_priority = core_->latch_stop_locked(StopReason::deadline_expired, *now, false);
                }
            }
            const bool cleanup_expired = core_->cleanup_deadline_mono_
                && now->mono >= *core_->cleanup_deadline_mono_;
            if (!cleanup_expired) {
                if (core_->cleanup_outbound_count_ >= core_->config_.max_cleanup_queue) {
                    fire_priority = core_->latch_stop_locked(StopReason::outbound_overflow, *now, false)
                        || fire_priority;
                } else {
                    cookie = core_->next_cookie_.fetch_add(1, std::memory_order_relaxed);
                    core_->outbound_.push_back(Core::OutboundItem{
                        cookie,
                        OutboundKind::media_settled,
                        std::move(wire),
                        std::nullopt,
                        {},
                        std::nullopt,
                    });
                    ++core_->cleanup_outbound_count_;
                }
            }
        }
    }
    core_->transport_->signal_wake();
    if (fire_priority) {
        core_->notify_wake(WakeKind::priority);
    }
    return cookie;
}

WriteCookie StaffPanelLink::send_media_settled(const staff_media::SettledMessage& message) {
    auto encoded = staff_media::encode_settled(message);
    if (!encoded) {
        return 0;
    }
    return send_media_settled(std::move(*encoded));
}

std::vector<LinkEvent> StaffPanelLink::drain_events() {
    std::vector<LinkEvent> out;
    std::lock_guard lock(core_->mutex_);
    const std::size_t extra = core_->reserved_closed_event_ ? 1u : 0u;
    if (!core_->stopped_.load(std::memory_order_acquire)) {
        out.reserve(core_->live_events_.size()
            + core_->cleanup_events_.size()
            + core_->overflow_cleanup_events_.size()
            + extra);
        while (!core_->live_events_.empty()) {
            out.push_back(std::move(core_->live_events_.front()));
            core_->live_events_.pop_front();
        }
    } else {
        core_->live_events_.clear();
        out.reserve(core_->cleanup_events_.size()
            + core_->overflow_cleanup_events_.size()
            + extra);
    }
    while (!core_->cleanup_events_.empty()) {
        out.push_back(std::move(core_->cleanup_events_.front()));
        core_->cleanup_events_.pop_front();
    }
    while (!core_->overflow_cleanup_events_.empty()) {
        out.push_back(std::move(core_->overflow_cleanup_events_.front()));
        core_->overflow_cleanup_events_.pop_front();
    }
    if (core_->reserved_closed_event_) {
        out.push_back(LinkEvent{std::move(*core_->reserved_closed_event_)});
        core_->reserved_closed_event_.reset();
        core_->closed_event_emitted_ = true;
    }
    return out;
}

} // namespace frontera::staff_panel
