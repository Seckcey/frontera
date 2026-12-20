// The media peer: a service without any rights of its own, in session 0. It gives up what Windows gave it before it answers anybody. The Agent's service starts it for one attempt and tells
// it over their private pipe what it may show. It encrypts and sends what a helper has put into their shared memory. It sees no
// screen itself, has no persistent listener, writes no file and starts no other program. Service arguments: <launch ID>.

#include "staff_console_attempt.hpp"
#include "staff_peer_control_pipe.hpp"
#include "staff_peer_crypto.hpp"
#include "staff_peer_link.hpp"
#include "staff_peer_sockets.hpp"
#include "staff_shared_helper.hpp"

namespace {

using namespace frontera::staff_peer;

#ifdef FRONTERA_PEER_FIXTURE // Only for the isolated test machine.
constexpr wchar_t service_name[] = L"FronteraConsolePeerFixture", owner_name[] = L"FronteraPeerFixtureOwner", pipe_prefix[] = L"\\\\.\\pipe\\8West.Frontera.PeerFixture.";
#else
constexpr wchar_t service_name[] = L"EightWestFronteraPeer", owner_name[] = L"EightWestAgent", pipe_prefix[] = L"\\\\.\\pipe\\8WestIT.Frontera.Peer.";
#endif

SERVICE_STATUS_HANDLE status_handle = nullptr;
HANDLE stop_event = nullptr;

void report(DWORD state, DWORD exit_code = NO_ERROR) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWaitHint = state == SERVICE_START_PENDING ? startup_ms : 0;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = exit_code ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR;
    status.dwServiceSpecificExitCode = exit_code;
    SetServiceStatus(status_handle, &status);
}

DWORD WINAPI control_code(DWORD code, DWORD, void*, void*) {
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) SetEvent(stop_event);
    return code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN || code == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

// Calls `then` once when the event is signaled, and never again after this object has gone.
class WhenStopped {
public:
    WhenStopped(HANDLE event, std::function<void()> then) : then_(std::move(then)) {
        if (!RegisterWaitForSingleObject(&wait_, event, [](void* self, BOOLEAN) { static_cast<WhenStopped*>(self)->then_(); }, this, INFINITE, WT_EXECUTEONLYONCE)) wait_ = nullptr;
    }
    ~WhenStopped() { if (wait_) static_cast<void>(UnregisterWaitEx(wait_, INVALID_HANDLE_VALUE)); } // Waits for a call that is going on.
    WhenStopped(const WhenStopped&) = delete;
    WhenStopped& operator=(const WhenStopped&) = delete;
    explicit operator bool() const { return wait_ != nullptr; }

private:
    std::function<void()> then_;
    HANDLE wait_ = nullptr;
};

// One whole attempt on the verified pipe. Everything that it held is gone when this returns.
bool serve(HANDLE pipe, const LaunchId& launch) {
    control::ControlPipe agent(pipe, launch);
    const WhenStopped stopped(stop_event, [&] { agent.end(); }); // The attempt then ends as it does when the Agent disappears.
    if (!stopped) return false;
    PeerSockets sockets;
    {
        ConsoleAttempt attempt(agent, sockets, open_shared_helper, windows_encoder(), Payload::console_v3, private_rtc());
        run_console_attempt(attempt, sockets, agent.ready());
    }
    return agent.finished(1'000);
}

void WINAPI service_main(DWORD count, wchar_t** values) {
    status_handle = RegisterServiceCtrlHandlerExW(service_name, control_code, nullptr);
    if (!status_handle) return;
    stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    report(SERVICE_START_PENDING); // Until it has given up everything that it does not need.
    const auto launch = count == 2 ? parse_launch(values[1]) : std::nullopt;
    if (!stop_event || !launch || !crypto::ready()) return report(SERVICE_STOPPED, 1);

    bool served = false;
    PeerOptions options;
    options.pipe = std::wstring(pipe_prefix) + values[1];
    options.launch = *launch;
    options.stop = stop_event;
    options.ready_limit_ms = settle_ms; // After the attempt only Close is missing.
    options.verify_owner = [](HANDLE pipe) { return owner_is_service(pipe, owner_name); };
    options.confine = [] {
        if (!confine_process()) return false;
        report(SERVICE_RUNNING);
        return true;
    };
    options.during = [&](HANDLE pipe) { return served = serve(pipe, *launch); };
    options.release = [&] { return served; };
    const auto result = run_peer(options);
    report(SERVICE_STOPPED, result.phase == PeerPhase::closed ? 0 : 10 + static_cast<DWORD>(result.failure));
}

} // namespace

int wmain() {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<wchar_t*>(service_name), service_main}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 2;
}
