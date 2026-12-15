#include "tunnel_panel_smoke.hpp"
#include "tunnel_web_protocol.hpp"

#include <objbase.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <utility>

namespace frontera::tunnel_smoke {
namespace {

constexpr std::array scenarios{
    std::pair{std::wstring_view(L"startup-stop"), Scenario::startup_stop},
    std::pair{std::wstring_view(L"idle-stop"), Scenario::idle_stop},
    std::pair{std::wstring_view(L"preparing-stop"), Scenario::preparing_stop},
    std::pair{std::wstring_view(L"prepared-stop"), Scenario::prepared_stop},
    std::pair{std::wstring_view(L"preparation-expiry"), Scenario::preparation_expiry},
    std::pair{std::wstring_view(L"watchdog"), Scenario::watchdog},
    std::pair{std::wstring_view(L"websocket-handshake"), Scenario::websocket_handshake},
};
constexpr DWORD watchdog_exit = 0x7E57;
constexpr DWORD child_timeout_ms = 29'000;
constexpr DWORD cleanup_timeout_ms = 5'000;
constexpr std::string_view watchdog_ready = "Watchdog fixture reached its private desktop.";

std::optional<Scenario> find_scenario(std::wstring_view name) {
    for (const auto& [text, scenario] : scenarios) {
        if (text == name) return scenario;
    }
    return {};
}

std::optional<WebSocketFixture> read_fixture() {
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    if (GetFileType(input) != FILE_TYPE_PIPE) return {};
    std::array<char, 512> bytes{};
    std::string_view frame;
    DWORD size = 0;
    const auto deadline = GetTickCount64() + 2'000;
    while (GetTickCount64() < deadline) {
        DWORD available = 0, read = 0;
        if (!PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr)) {
            if (GetLastError() != ERROR_BROKEN_PIPE) return {};
            frame = {bytes.data(), size};
            break;
        }
        if (!available) { Sleep(10); continue; }
        if (available > bytes.size() - size || !ReadFile(input, bytes.data() + size, available, &read, nullptr) ||
            !read) return {};
        size += read;
    }
    if (!frame.starts_with("N4C1 ") || frame.back() != '\n') return {};
    frame.remove_prefix(5);
    frame.remove_suffix(1);
    std::array<std::string_view, 8> fields{};
    for (auto& field : fields) {
        const auto end = frame.find(' ');
        field = frame.substr(0, end);
        if (field.empty() || ((end == frame.npos) != (&field == &fields.back()))) return {};
        if (end != frame.npos) frame.remove_prefix(end + 1);
    }
    const auto& [host, viewer, pin, sid, binding, authority, control, media] = fields;
    WebSocketFixture fixture{std::string("wss://127.0.0.1:").append(host), std::string("https://127.0.0.1:").append(viewer),
        std::string(sid), std::string(binding), std::string(authority), std::string(control), std::string(media), {}};
    if (!tunnel_web::loopback(fixture.socket, "wss://") || !tunnel_web::loopback(fixture.viewer, "https://") ||
        !tunnel_foreground::valid_begin({"HOST", "10000000000000000000000000000000", sid, binding, authority,
            "1", fixture.viewer, fixture.socket, control, media}) || pin.size() != fixture.spki.size() * 2) return {};
    const auto hex = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < fixture.spki.size(); ++i) {
        const auto high = hex(pin[i * 2]), low = hex(pin[i * 2 + 1]);
        if (high < 0 || low < 0) return {};
        fixture.spki[i] = static_cast<unsigned char>((high << 4) | low);
    }
    if (std::ranges::all_of(fixture.spki, [](auto byte) { return byte == 0; })) return {};
    return fixture;
}

bool job_empty(HANDLE job) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
    return QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), nullptr) &&
        accounting.ActiveProcesses == 0;
}

void flush_child_output(HANDLE input, std::string& prefix) {
    char buffer[2048];
    DWORD available = 0, read = 0;
    for (unsigned count = 0; count < 8 && PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr) && available; ++count) {
        if (!ReadFile(input, buffer, sizeof(buffer), &read, nullptr) || !read) break;
        std::fwrite(buffer, 1, read, stdout);
        if (prefix.size() < watchdog_ready.size()) prefix.append(buffer, std::min<std::size_t>(read, watchdog_ready.size() - prefix.size()));
    }
}

bool child(const std::wstring& image, std::wstring_view scenario, std::wstring& desktop, Scenario mode) {
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) return false;

    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    HANDLE raw_read = nullptr, raw_write = nullptr;
    if (!CreatePipe(&raw_read, &raw_write, &inherit, 16 * 1024)) return false;
    Handle output(raw_read), writer(raw_write);
    Handle input;
    if (mode == Scenario::websocket_handshake) {
        const auto source = GetStdHandle(STD_INPUT_HANDLE);
        const auto self = GetCurrentProcess();
        HANDLE duplicate = nullptr;
        if (GetFileType(source) != FILE_TYPE_PIPE ||
            !DuplicateHandle(self, source, self, &duplicate, 0, TRUE, DUPLICATE_SAME_ACCESS)) return false;
        input = Handle(duplicate);
    } else {
        input = Handle(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit, OPEN_EXISTING, 0, nullptr));
    }
    if (!input || !SetHandleInformation(output.get(), HANDLE_FLAG_INHERIT, 0)) return false;

    SIZE_T attribute_bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_bytes);
    if (!attribute_bytes) return false;
    const auto heap = GetProcessHeap();
    const auto list = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(heap, 0, attribute_bytes));
    if (!list) return false;
    if (!InitializeProcThreadAttributeList(list, 1, 0, &attribute_bytes)) {
        HeapFree(heap, 0, list);
        return false;
    }
    std::array inherited{writer.get(), input.get()};
    const bool restricted = UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.data(),
        sizeof(inherited), nullptr, nullptr) != FALSE;
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.lpDesktop = desktop.data();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.get();
    startup.StartupInfo.hStdOutput = startup.StartupInfo.hStdError = writer.get();
    startup.lpAttributeList = list;
    auto command = std::wstring(L"\"").append(image).append(L"\" --isolated ").append(desktop).append(L" ").append(scenario);
    PROCESS_INFORMATION process{};
    const bool started = restricted && CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup.StartupInfo, &process);
    DeleteProcThreadAttributeList(list);
    HeapFree(heap, 0, list);
    if (!started) return false;
    writer = Handle{};
    input = Handle{};
    Handle child_process(process.hProcess), child_thread(process.hThread);
    if (!AssignProcessToJobObject(job.get(), child_process.get())) {
        TerminateProcess(child_process.get(), EXIT_FAILURE);
        WaitForSingleObject(child_process.get(), cleanup_timeout_ms);
        return false;
    }
    if (ResumeThread(child_thread.get()) == static_cast<DWORD>(-1)) return false;
    const bool watchdog = mode == Scenario::watchdog;
    const auto until = GetTickCount64() + (watchdog ? 1'500 : child_timeout_ms);
    DWORD wait = WAIT_TIMEOUT;
    std::string prefix;
    while (GetTickCount64() < until) {
        flush_child_output(output.get(), prefix);
        wait = WaitForSingleObject(child_process.get(), 25);
        if (wait != WAIT_TIMEOUT) break;
    }
    const bool completed = wait == WAIT_OBJECT_0;
    const auto quiet_until = GetTickCount64() + 1'000;
    while (completed && !job_empty(job.get()) && GetTickCount64() < quiet_until) Sleep(25);
    const bool forced = !completed || !job_empty(job.get());
    DWORD termination_error = ERROR_SUCCESS;
    if (forced && !TerminateJobObject(job.get(), watchdog_exit)) termination_error = GetLastError();
    const auto cleanup_until = GetTickCount64() + cleanup_timeout_ms;
    // Job accounting and the child process handle can settle in either order.
    bool exited = false, empty = false;
    do {
        exited = WaitForSingleObject(child_process.get(), 0) == WAIT_OBJECT_0;
        empty = job_empty(job.get());
        if (exited && empty) break;
        Sleep(25);
    } while (GetTickCount64() < cleanup_until);
    flush_child_output(output.get(), prefix);
    DWORD status = EXIT_FAILURE;
    const bool status_read = exited && GetExitCodeProcess(child_process.get(), &status);
    if (watchdog) {
        const bool ready = prefix == watchdog_ready;
        const bool qualified = wait == WAIT_TIMEOUT && forced && termination_error == ERROR_SUCCESS &&
            empty && status_read && status == watchdog_exit && ready;
        if (!qualified) {
            std::fprintf(stderr,
                "Watchdog state: ready=%u wait=0x%08lX termination_error=%lu child_exited=%u job_empty=%u status_read=%u code=0x%08lX\n",
                unsigned(ready), wait, termination_error, unsigned(exited), unsigned(empty), unsigned(status_read), status);
        }
        return qualified;
    }
    if (forced) std::fputs("The watchdog ended the isolated smoke process job.\n", stderr);
    return !forced && empty && status_read && status == EXIT_SUCCESS;
}

bool requested_run(std::wstring_view scenario, Scenario mode) {
    wchar_t image[32'768]{};
    const auto size = GetModuleFileNameW(nullptr, image, ARRAYSIZE(image));
    auto name = unique_name(L"FronteraTunnelSmoke-");
    if (!size || size >= ARRAYSIZE(image) || name.empty()) return false;
    // No DESKTOP_SWITCHDESKTOP access or activation. Only the suspended child uses this desktop.
    const auto desktop = CreateDesktopW(name.c_str(), nullptr, nullptr, 0,
        DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS, nullptr);
    if (!desktop) return false;
    const bool result = child(image, scenario, name, mode);
    if (!CloseDesktop(desktop)) {
        if (mode == Scenario::watchdog) std::fprintf(stderr, "Watchdog desktop close failed with Windows error %lu.\n", GetLastError());
        return false;
    }
    return result;
}

} // namespace
} // namespace frontera::tunnel_smoke

int wmain(int argc, wchar_t** argv) {
    using namespace frontera::tunnel_smoke;
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc == 4 && std::wstring_view(argv[1]) == L"--isolated") {
        const auto mode = find_scenario(argv[3]);
        BOOL in_job = FALSE;
        if (!mode || !IsProcessInJob(GetCurrentProcess(), nullptr, &in_job) || !in_job || !on_private_desktop(argv[2])) {
            return EXIT_FAILURE;
        }
        if (*mode == Scenario::watchdog) {
            std::puts(watchdog_ready.data());
            Sleep(INFINITE);
            return EXIT_FAILURE;
        }
        auto handshake = *mode == Scenario::websocket_handshake ? read_fixture() : std::optional<WebSocketFixture>{};
        if (*mode == Scenario::websocket_handshake && !handshake) return EXIT_FAILURE;
        if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return EXIT_FAILURE;
        const bool qualified = run_panel(*mode, argv[2], std::move(handshake));
        CoUninitialize();
        return qualified ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc != 2) return EXIT_FAILURE;
    const auto mode = find_scenario(argv[1]);
    if (!mode || !requested_run(argv[1], *mode)) {
        std::fputs("The requested isolated tunnel smoke scenario did not qualify.\n", stderr);
        return EXIT_FAILURE;
    }
    std::puts(*mode == Scenario::watchdog ? "Watchdog terminated the isolated child and emptied its job." : "Tunnel smoke scenario passed.");
    return EXIT_SUCCESS;
}
