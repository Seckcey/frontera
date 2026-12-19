// TEST FIXTURE. Never shipped and never registered outside an isolated test machine.
// The smallest service that can hold the peer end of the link: no screen, input, network or child process.
// Service arguments: <launch ID> [fault].

#include "../../../native/staff_peer_link.hpp"
#include "window_check.hpp"

#include <memory>

namespace {

using namespace frontera::staff_peer;

constexpr wchar_t service_name[] = L"FronteraPeerFixture";
constexpr wchar_t owner_name[] = L"FronteraPeerFixtureOwner";

SERVICE_STATUS_HANDLE status_handle = nullptr;
HANDLE stop_event = nullptr;

void report(DWORD state, DWORD exit_code = NO_ERROR) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = exit_code ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR;
    status.dwServiceSpecificExitCode = exit_code;
    status.dwWaitHint = state == SERVICE_START_PENDING ? startup_ms : 0;
    SetServiceStatus(status_handle, &status);
}

DWORD WINAPI control(DWORD code, DWORD, void*, void*) {
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) SetEvent(stop_event);
    return code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN || code == SERVICE_CONTROL_INTERROGATE ? NO_ERROR
                                                                                                                : ERROR_CALL_NOT_IMPLEMENTED;
}

// Looks at this process's own desktop.
Windows own_windows() {
    const HDESK desktop = GetThreadDesktop(GetCurrentThreadId());
    return inspect_windows(GetCurrentProcessId(), [&](auto visit) {
        if (!desktop) return false;
        bool visited = false;
        auto each = [&](HWND window) { visited = true; visit(window); };
        SetLastError(NO_ERROR);
        const BOOL returned = EnumDesktopWindows(desktop, [](HWND window, LPARAM data) -> BOOL {
            (*reinterpret_cast<decltype(each)*>(data))(window);
            return TRUE;
        }, reinterpret_cast<LPARAM>(&each));
        return saw_every_window(returned != FALSE, visited, GetLastError());
    }, [](HWND window, DWORD& process) { return GetWindowThreadProcessId(window, &process) != 0; });
}

void WINAPI service_main(DWORD count, wchar_t** values) {
    status_handle = RegisterServiceCtrlHandlerExW(service_name, control, nullptr);
    if (!status_handle) return;
    stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    report(SERVICE_START_PENDING);

    PeerOptions options;
    const auto launch = count >= 2 ? parse_launch(values[1]) : std::nullopt;
    const std::wstring fault = count >= 3 ? values[2] : L"";
    if (!stop_event || !launch || count > 3) {
        report(SERVICE_STOPPED, 1);
        return;
    }
    if (own_windows() != Windows::none) { // The owner never sees Ready, so this cannot pass by accident.
        report(SERVICE_STOPPED, 2);
        return;
    }
    options.pipe = std::wstring(L"\\\\.\\pipe\\8West.Frontera.PeerFixture.") + values[1];
    options.launch = *launch;
    options.stop = stop_event;
    options.ready_limit_ms = 60'000;
    options.verify_owner = [](HANDLE pipe) { return owner_is_service(pipe, owner_name); };
    options.confine = [] {
        if (!confine_process()) return false;
        report(SERVICE_RUNNING);
        return true;
    };
    options.release = [] { return true; };
    options.outgoing = [&](PeerOp op, std::vector<std::uint8_t>& bytes) {
        if (op == PeerOp::ready) {
            if (fault == L"wrong-challenge") bytes[40] ^= 1;
            if (fault == L"wrong-launch") bytes[12] ^= 1;
            if (fault == L"wrong-sequence") bytes[11] = 9;
            if (fault == L"partial-ready") bytes.resize(30);
            if (fault == L"silent") return false;
            if (fault == L"exit-early") ExitProcess(7);
        }
        if (op == PeerOp::drained) {
            if (fault == L"no-drain") return false;
            if (fault == L"trailing") bytes.push_back(0);
            if (fault == L"exit-before-drain") ExitProcess(7);
            if (fault == L"never-exits") return true;
        }
        return true;
    };
    const auto result = run_peer(options);
    if (fault == L"never-exits") WaitForSingleObject(stop_event, 60'000);
    report(SERVICE_STOPPED, result.phase == PeerPhase::closed ? 0 : 10 + static_cast<DWORD>(result.failure));
}

} // namespace

int wmain() {
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<wchar_t*>(service_name), service_main}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 2;
}
