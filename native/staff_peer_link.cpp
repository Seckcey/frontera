#include "staff_peer_link.hpp"

#include <algorithm>
#include <memory>
#include <type_traits>

namespace frontera::staff_peer {
namespace {

struct CloseHandleLater { void operator()(HANDLE handle) const { if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle); } };
using Handle = std::unique_ptr<std::remove_pointer_t<HANDLE>, CloseHandleLater>;
struct CloseServiceLater { void operator()(SC_HANDLE handle) const { if (handle) CloseServiceHandle(handle); } };
using Service = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, CloseServiceLater>;

bool all_zero(std::span<const std::uint8_t> bytes) {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t byte) { return byte == 0; });
}

DWORD left(ULONGLONG deadline) {
    if (deadline == ~0ULL) return INFINITE;
    const auto now = GetTickCount64();
    return now >= deadline ? 0 : static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, INFINITE - 1));
}

ULONGLONG after(DWORD milliseconds) { return milliseconds == INFINITE ? ~0ULL : GetTickCount64() + milliseconds; }

// Windows may write to all of this until the operation finishes, so it outlives a cancellation that hangs.
struct Operation {
    OVERLAPPED overlapped{};
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::array<std::uint8_t, 4'096> bytes{};
};

// The owner waits for an answer after every record, so anything already queued behind one is wrong.
PeerFailure nothing_queued(HANDLE pipe) {
    DWORD waiting = 0;
    if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &waiting, nullptr)) return PeerFailure::disconnected;
    return waiting ? PeerFailure::protocol : PeerFailure::none;
}

// The pipe exists before the peer starts, so a missing pipe is final. Nothing here waits for one to appear.
Handle connect(const std::wstring& name) {
    constexpr DWORD access = SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;
    return Handle(CreateFileW(name.c_str(), access, 0, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
}

} // namespace

PeerFailure transfer(HANDLE pipe, HANDLE stop, ULONGLONG deadline, std::uint8_t* data, std::size_t size, bool reading) {
    for (std::size_t done = 0; done < size;) {
        auto operation = std::make_unique<Operation>();
        if (!operation->event) return PeerFailure::disconnected;
        if (stop && WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) return PeerFailure::cancelled;
        if (!left(deadline)) return PeerFailure::timeout;
        operation->overlapped.hEvent = operation->event.get();
        const auto wanted = static_cast<DWORD>(std::min(size - done, operation->bytes.size()));
        if (!reading) std::copy_n(data + done, wanted, operation->bytes.begin());
        const BOOL started = reading ? ReadFile(pipe, operation->bytes.data(), wanted, nullptr, &operation->overlapped)
                                     : WriteFile(pipe, operation->bytes.data(), wanted, nullptr, &operation->overlapped);
        if (!started && GetLastError() != ERROR_IO_PENDING) return PeerFailure::disconnected;

        const HANDLE waits[] = {operation->event.get(), stop};
        const DWORD result = WaitForMultipleObjects(stop ? 2 : 1, waits, FALSE, left(deadline));
        auto failure = PeerFailure::none;
        if (result != WAIT_OBJECT_0) {
            failure = result == WAIT_OBJECT_0 + 1 ? PeerFailure::cancelled : result == WAIT_TIMEOUT ? PeerFailure::timeout : PeerFailure::disconnected;
            CancelIoEx(pipe, &operation->overlapped);
            if (WaitForSingleObject(operation->event.get(), cancel_ms) != WAIT_OBJECT_0) static_cast<void>(operation.release());
            return failure;
        }
        DWORD moved = 0;
        if (!GetOverlappedResult(pipe, &operation->overlapped, &moved, FALSE) || !moved || moved > wanted) return PeerFailure::disconnected;
        if (reading) std::copy_n(operation->bytes.begin(), moved, data + done);
        done += moved;
    }
    return PeerFailure::none;
}

Record encode(PeerOp op, const LaunchId& launch, const Challenge& challenge) {
    Record record{'F', 'P', 'L', '1', static_cast<std::uint8_t>(op), 0, 0, static_cast<std::uint8_t>(record_bytes),
                  0, 0, 0, static_cast<std::uint8_t>(op)};
    std::copy(launch.begin(), launch.end(), record.begin() + 12);
    std::copy(challenge.begin(), challenge.end(), record.begin() + 28);
    return record;
}

std::optional<Challenge> decode(std::span<const std::uint8_t> bytes, PeerOp expected, const LaunchId& launch,
                                const std::optional<Challenge>& challenge) {
    if (bytes.size() != record_bytes) return std::nullopt;
    Challenge received{};
    std::copy_n(bytes.begin() + 28, received.size(), received.begin());
    if (all_zero(received) || (challenge && received != *challenge)) return std::nullopt;
    const auto wanted = encode(expected, launch, received);
    if (!std::equal(wanted.begin(), wanted.end(), bytes.begin())) return std::nullopt;
    return received;
}

std::optional<LaunchId> parse_launch(std::wstring_view text) {
    LaunchId launch{};
    if (text.size() != launch.size() * 2) return std::nullopt;
    for (std::size_t index = 0; index < text.size(); ++index) {
        const wchar_t digit = text[index];
        int value = 0;
        if (digit >= L'0' && digit <= L'9') value = digit - L'0';
        else if (digit >= L'a' && digit <= L'f') value = digit - L'a' + 10;
        else return std::nullopt;
        launch[index / 2] = static_cast<std::uint8_t>(launch[index / 2] << 4 | value);
    }
    if (all_zero(launch)) return std::nullopt;
    return launch;
}

PeerResult run_peer(const PeerOptions& options) {
    PeerResult result;
    const auto began = GetTickCount64();
    const auto fail = [&](PeerFailure failure) {
        result.phase = PeerPhase::failed;
        result.failure = failure;
        result.elapsed_ms = GetTickCount64() - began;
        return result;
    };
    if (options.pipe.empty() || all_zero(options.launch) || !options.verify_owner || !options.release) return fail(PeerFailure::arguments);

    result.phase = PeerPhase::starting;
    const auto starting = after(startup_ms);
    Handle pipe = connect(options.pipe);
    if (!pipe || pipe.get() == INVALID_HANDLE_VALUE) return fail(PeerFailure::connect);

    result.phase = PeerPhase::authenticating;
    if (!options.verify_owner(pipe.get()) || (options.confine && !options.confine())) return fail(PeerFailure::identity);

    std::optional<Challenge> challenge;
    const auto receive = [&](PeerOp op, ULONGLONG deadline) {
        Record record{};
        if (const auto failure = transfer(pipe.get(), options.stop, deadline, record.data(), record.size(), true); failure != PeerFailure::none)
            return failure;
        const auto received = decode(record, op, options.launch, challenge);
        if (!received) return PeerFailure::protocol;
        challenge = received;
        return nothing_queued(pipe.get());
    };
    // Proves the owner again, then that it sent nothing meanwhile, right before answering it.
    const auto answer = [&](PeerOp op, ULONGLONG deadline) {
        if (!options.verify_owner(pipe.get())) return PeerFailure::identity;
        if (const auto failure = nothing_queued(pipe.get()); failure != PeerFailure::none) return failure;
        const auto record = encode(op, options.launch, *challenge);
        std::vector<std::uint8_t> bytes(record.begin(), record.end());
        if (options.outgoing && !options.outgoing(op, bytes)) return PeerFailure::none;
        return transfer(pipe.get(), options.stop, deadline, bytes.data(), bytes.size(), false);
    };

    if (const auto failure = receive(PeerOp::challenge, starting); failure != PeerFailure::none) return fail(failure);
    if (const auto failure = answer(PeerOp::ready, starting); failure != PeerFailure::none) return fail(failure);
    result.phase = PeerPhase::ready;
    result.authenticated = true;

    const bool lent = !options.during || options.during(pipe.get());
    const auto closing = lent ? receive(PeerOp::close, after(options.ready_limit_ms)) : PeerFailure::protocol;
    result.phase = PeerPhase::closing;
    const auto settling = after(settle_ms);
    const bool released = options.release(); // Always, also when the owner has gone.
    if (closing != PeerFailure::none) return fail(closing);
    if (!released) return fail(PeerFailure::protocol);
    if (const auto failure = answer(PeerOp::drained, settling); failure != PeerFailure::none) return fail(failure);
    result.drained = true;
    result.phase = PeerPhase::closed;
    result.elapsed_ms = GetTickCount64() - began;
    return result;
}

bool confine_process() {
    HANDLE opened = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT, &opened)) return false;
    const Handle token(opened);
    alignas(TOKEN_PRIVILEGES) std::array<std::uint8_t, 4'096> room{};
    auto* held = reinterpret_cast<TOKEN_PRIVILEGES*>(room.data());
    const auto size = static_cast<DWORD>(room.size());
    DWORD used = 0;
    if (!GetTokenInformation(token.get(), TokenPrivileges, held, size, &used)) return false;
    for (DWORD at = 0; at < held->PrivilegeCount; ++at) held->Privileges[at].Attributes = SE_PRIVILEGE_REMOVED;
    if (held->PrivilegeCount && !AdjustTokenPrivileges(token.get(), FALSE, held, 0, nullptr, nullptr)) return false;

    alignas(SID) std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> low{};
    DWORD bytes = static_cast<DWORD>(low.size());
    if (!CreateWellKnownSid(WinLowLabelSid, nullptr, low.data(), &bytes)) return false;
    TOKEN_MANDATORY_LABEL label{{low.data(), SE_GROUP_INTEGRITY}};
    if (!SetTokenInformation(token.get(), TokenIntegrityLevel, &label, sizeof(label) + bytes)) return false;

    if (!GetTokenInformation(token.get(), TokenPrivileges, held, size, &used) || held->PrivilegeCount) return false;
    const auto* now = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(room.data());
    return GetTokenInformation(token.get(), TokenIntegrityLevel, room.data(), size, &used) && EqualSid(now->Label.Sid, low.data());
}

bool owner_is_service(HANDLE pipe, const wchar_t* service) {
    ULONG process = 0, session = 1;
    if (!GetNamedPipeServerProcessId(pipe, &process) || !process || !GetNamedPipeServerSessionId(pipe, &session) || session != 0) return false;
    Service manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) return false;
    Service owner(OpenServiceW(manager.get(), service, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
    if (!owner) return false;

    SERVICE_STATUS_PROCESS status{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(owner.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status), &needed) ||
        status.dwProcessId != process || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS || status.dwCurrentState != SERVICE_RUNNING)
        return false; // Windows may report the wrong process until a service is running.

    QueryServiceConfigW(owner.get(), nullptr, 0, &needed);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed > 8'192) return false;
    std::vector<std::uint8_t> storage(needed);
    const auto config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
    return QueryServiceConfigW(owner.get(), config, needed, &needed) && config->lpServiceStartName &&
           _wcsicmp(config->lpServiceStartName, L"LocalSystem") == 0;
}

} // namespace frontera::staff_peer
