#include "managed_panel_win32.hpp"
#include "web_surface.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>

namespace {

namespace panel = frontera::managed_panel;
namespace windowing = frontera::request_window;
using frontera::WebSurface;

constexpr auto window_class = L"Frontera.ManagedPanelSmoke";
constexpr UINT next_stage = WM_APP + 1;
constexpr UINT_PTR timeout_timer = 1;
constexpr unsigned frames_per_stage = 4;
constexpr unsigned total_frames = 4 * frames_per_stage;
constexpr int stop_id = 102, title_id = 104, toggle_id = 105, viewport_id = 106, status_id = 107;
constexpr DWORD viewport_style = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
constexpr RECT controller_bounds{0, 0, panel::viewport_width, panel::viewport_height};

panel::Rect rect(const RECT& value) { return {value.left, value.top, value.right, value.bottom}; }

class Fixture {
public:
    int run(const std::filesystem::path& ui) {
        if (!create_controls() || !place_panel(false) ||
            !SetWindowPos(window_, nullptr, 0, 0, 0, 0, windowing::managed_show_flags) || !usable()) {
            std::fputs("Could not create the isolated clipped panel.\n", stderr);
            return EXIT_FAILURE;
        }

        // Test-only .invalid origin and WebSurface smoke mode prohibit signaling.
        constexpr frontera::managed::RoutePins pins{L"https://managed-smoke.invalid", L"100.64.0.1"};
        WebSurface view(viewport_, ui, {{}, [this] {
            if (!view_->managed_rendering() || !view_->start_panel_smoke()) fail("Visible controller did not initialize.");
        }, {}, [this](bool) { fail("WebView2 startup, navigation or renderer failed."); }, {},
        [this](std::wstring_view packet) { receive(packet); }}, true, 0, pins);
        view_ = &view;
        view.layout(controller_bounds, true);
        int result = EXIT_FAILURE;
        if (SetTimer(window_, timeout_timer, 25000, nullptr) && view.start()) {
            MSG message{};
            int received = 0;
            while ((received = GetMessageW(&message, nullptr, 0, 0)) > 0) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            if (received == 0) result = static_cast<int>(message.wParam);
        } else {
            std::fputs("Could not start the isolated WebView2 probe.\n", stderr);
        }
        KillTimer(window_, timeout_timer);
        view.close();
        if (!view.remove_profile()) {
            std::fputs("WebView2 did not remove the isolated profile.\n", stderr);
            result = EXIT_FAILURE;
        }
        view_ = nullptr;
        if (result == EXIT_SUCCESS) std::puts("Isolated WebView2 profile removed.");
        return result;
    }

    ~Fixture() {
        if (other_) DestroyWindow(other_);
        if (window_) DestroyWindow(window_);
        if (font_) DeleteObject(font_);
        UnregisterClassW(window_class, instance_);
    }

private:
    static LRESULT CALLBACK proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) {
            const auto creation = reinterpret_cast<const CREATESTRUCTW*>(lparam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
        }
        const auto self = reinterpret_cast<Fixture*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (self && message == WM_MOUSEACTIVATE) return windowing::managed_mouse_activate;
        if (self && message == next_stage) { self->advance(); return 0; }
        if (self && message == WM_TIMER && wparam == timeout_timer) {
            self->fail("Timed out waiting for a real canvas acknowledgment.");
            return 0;
        }
        if (self && message == WM_COMMAND && HIWORD(wparam) == BN_CLICKED) {
            if (LOWORD(wparam) == toggle_id && reinterpret_cast<HWND>(lparam) == self->toggle_) {
                ++self->toggles_;
                if (!self->place_panel(!self->collapsed_)) self->fail("Could not toggle the clipped panel.");
                return 0;
            }
            if (LOWORD(wparam) == stop_id && reinterpret_cast<HWND>(lparam) == self->stop_) {
                ++self->stops_;
                return 0;
            }
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    HWND control(const wchar_t* type, const wchar_t* caption, DWORD style, int id) const {
        const auto result = CreateWindowExW(0, type, caption, WS_VISIBLE | WS_CHILD | style,
            0, 0, 0, 0, window_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        if (result) SendMessageW(result, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        return result;
    }

    bool create_controls() {
        const WNDCLASSW identity{0, proc, 0, 0, instance_, nullptr, nullptr,
            reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1), nullptr, window_class};
        if (!RegisterClassW(&identity)) return false;
        window_ = windowing::create_host(instance_, window_class, L"Frontera inert WebView2 smoke", true, this);
        if (!window_) return false;
        const auto monitor = MonitorFromWindow(window_, MONITOR_DEFAULTTONULL);
        MONITORINFO info{sizeof(info)};
        if (!monitor || !GetMonitorInfoW(monitor, &info) || !(info.dwFlags & MONITORINFOF_PRIMARY)) return false;
        work_ = info.rcWork;
        dpi_ = GetDpiForWindow(window_);
        font_ = panel::create_font(dpi_);
        if (!font_) return false;

        const auto text = panel::captions(panel::Stage::staff_sharing);
        title_ = control(L"STATIC", text.title, SS_LEFT, title_id);
        status_ = control(L"STATIC", text.status, SS_LEFT, status_id);
        stop_ = control(L"BUTTON", panel::stop_caption, BS_PUSHBUTTON, stop_id);
        toggle_ = control(L"BUTTON", panel::toggle_caption(false), BS_PUSHBUTTON, toggle_id);
        viewport_ = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"STATIC", L"", viewport_style,
            panel::viewport_left, 0, panel::viewport_width, panel::viewport_height, window_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(viewport_id)), instance_, nullptr);
        return title_ && status_ && stop_ && toggle_ && viewport_;
    }

    bool place_panel(bool collapsed) {
        const auto dc = GetDC(window_);
        const auto plan = panel::verified_layout(rect(work_), dpi_, collapsed, panel::Stage::staff_sharing, dc, font_);
        if (dc) ReleaseDC(window_, dc);
        if (!plan || !SetWindowTextW(toggle_, panel::toggle_caption(collapsed))) return false;
        const auto place = [](HWND window, const panel::Rect& area, panel::Rect origin) {
            return SetWindowPos(window, nullptr, static_cast<int>(area.left - origin.left),
                static_cast<int>(area.top - origin.top), static_cast<int>(area.width()),
                static_cast<int>(area.height()), windowing::managed_move_flags) != FALSE;
        };
        if (!place(title_, plan->title, plan->client) || !place(status_, plan->status, plan->client) ||
            !place(toggle_, plan->toggle, plan->client) || !place(stop_, plan->stop, plan->client) ||
            !place(window_, plan->window, {})) return false;
        plan_ = *plan;
        collapsed_ = collapsed;
        if (view_) view_->layout(controller_bounds, IsWindowVisible(viewport_) != FALSE);
        return true;
    }

    bool usable() const {
        RECT actual_window{}, actual_viewport{}, actual_stop{}, client{};
        POINT origin{};
        if (!windowing::panel_identity(window_, window_class, this) || !IsWindowVisible(window_) || IsIconic(window_) ||
            !GetWindowRect(window_, &actual_window) || !GetWindowRect(viewport_, &actual_viewport) ||
            !GetWindowRect(stop_, &actual_stop) || !GetClientRect(window_, &client) || !ClientToScreen(window_, &origin)) return false;
        OffsetRect(&client, origin.x, origin.y);
        const auto hit = frontera::indicator::center(plan_.stop);
        const POINT hit_in_client{static_cast<LONG>(hit.x - origin.x), static_cast<LONG>(hit.y - origin.y)};
        unsigned stops = 0;
        for (auto child = GetWindow(window_, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
            wchar_t label[16]{};
            if (GetDlgCtrlID(child) == stop_id ||
                (windowing::local_window(child, L"Button") && GetWindowTextW(child, label, ARRAYSIZE(label)) &&
                 std::wstring_view(label) == panel::stop_caption)) ++stops;
        }
        const bool aligned = rect(actual_window) == plan_.window && rect(client) == plan_.client &&
            rect(actual_stop) == plan_.stop && rect(actual_viewport) == plan_.viewport &&
            !panel::overlaps(rect(client), rect(actual_viewport));
        const bool clipped = IsWindowVisible(viewport_) &&
            GetDlgItem(window_, viewport_id) == viewport_ && GetDlgItem(window_, stop_id) == stop_ &&
            (GetWindowLongPtrW(viewport_, GWL_STYLE) & viewport_style) == viewport_style;
        const bool stop_usable = stops == 1 && IsWindowVisible(stop_) && IsWindowEnabled(stop_) &&
            ChildWindowFromPointEx(window_, hit_in_client, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED) == stop_;
        const bool inactive = GetActiveWindow() != window_ && (!other_ || GetActiveWindow() == other_);
        const bool rendering = !view_ || view_->managed_rendering();
        if (!(aligned && clipped && stop_usable && inactive && rendering)) {
            std::printf("Panel state: aligned=%d clipped=%d native-Stop=%d no-activation=%d controller=%d.\n",
                aligned, clipped, stop_usable, inactive, rendering);
            return false;
        }
        return true;
    }

    void fail(const char* message) {
        std::fprintf(stderr, "%s Drawn=%u, sent=%u, toggles=%u, Stops=%u.\n", message, drawn_, sent_, toggles_, stops_);
        PostQuitMessage(EXIT_FAILURE);
    }

    void receive(std::wstring_view packet) {
        if (packet == L"probe frame" && sent_ == drawn_ && sent_ < total_frames && usable()) {
            std::array<std::uint8_t, 16> pixels{};
            const auto sequence = static_cast<std::uint8_t>(++sent_);
            for (std::uint8_t index = 0; index < 4; ++index) {
                const auto offset = static_cast<std::size_t>(index) * 4;
                pixels[offset] = sequence;
                pixels[offset + 1] = static_cast<std::uint8_t>(33 + index);
                pixels[offset + 2] = static_cast<std::uint8_t>(119 + index);
                pixels[offset + 3] = 255;
            }
            if (!view_->send_frame(pixels)) fail("WebView2 did not accept the synthetic shared buffer.");
            return;
        }
        constexpr std::wstring_view prefix = L"probe draw ";
        if (packet.starts_with(prefix) && sent_ == drawn_ + 1 &&
            frontera::decimal(packet.substr(prefix.size())) == sent_ && usable()) {
            ++drawn_;
            if (drawn_ % frames_per_stage == 0 && !PostMessageW(window_, next_stage, 0, 0)) {
                fail("The fixture could not schedule the next panel stage.");
            }
            return;
        }
        fail("Unexpected frame request, canvas acknowledgment or panel state.");
    }

    bool activate_other() {
        other_ = CreateWindowExW(0, L"STATIC", L"Frontera inert focus fixture", WS_POPUP | WS_BORDER,
            work_.left + 10, work_.top + 10, 160, 100, nullptr, nullptr, instance_, nullptr);
        if (!other_ || !SetWindowPos(other_, nullptr, 0, 0, 0, 0, windowing::managed_show_flags)) return false;
        SetActiveWindow(other_);
        return GetActiveWindow() == other_;
    }

    bool send_click(HWND child, int id) const {
        // BM_CLICK sends directly to the button and can set focus without the
        // window manager's mouse-activation decision. Exercise both messages
        // explicitly without injecting input into the desktop.
        if (SendMessageW(window_, WM_MOUSEACTIVATE, reinterpret_cast<WPARAM>(window_),
                         MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN)) != MA_NOACTIVATE) return false;
        SendMessageW(window_, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), reinterpret_cast<LPARAM>(child));
        return true;
    }

    void advance() {
        switch (drawn_ / frames_per_stage) {
        case 1:
        case 2:
            std::puts(collapsed_ ? "Four real canvas acknowledgments while collapsed." :
                "Four real canvas acknowledgments while expanded.");
            if (!send_click(toggle_, toggle_id) || toggles_ != drawn_ / frames_per_stage ||
                collapsed_ != (drawn_ == frames_per_stage) || !usable()) {
                fail("The native toggle did not preserve the panel, Stop and controller.");
            }
            break;
        case 3:
            std::puts("Four real canvas acknowledgments after restoring the expanded panel.");
            if (!activate_other() || !usable()) fail("Could not activate the other window on the isolated desktop.");
            break;
        case 4:
            std::puts("Four real canvas acknowledgments while the other window was active.");
            if (!send_click(stop_, stop_id) || stops_ != 1 || !usable()) {
                fail("The fixture did not accept one native Stop command.");
                break;
            }
            std::puts("The visible, enabled native Stop accepted exactly one synthetic click command.");
            PostQuitMessage(EXIT_SUCCESS);
            break;
        default:
            fail("The fixture entered an invalid stage.");
            break;
        }
    }

    const HINSTANCE instance_ = GetModuleHandleW(nullptr);
    HWND window_{}, viewport_{}, title_{}, status_{}, stop_{}, toggle_{}, other_{};
    unsigned dpi_{}, sent_{}, drawn_{}, toggles_{}, stops_{};
    HFONT font_{};
    RECT work_{};
    panel::Layout plan_{};
    bool collapsed_{};
    WebSurface* view_{};
};

} // namespace

bool on_isolated_desktop(std::wstring_view expected) {
    constexpr std::wstring_view prefix = L"FronteraWebViewSmoke-";
    if (!expected.starts_with(prefix) || !frontera::decimal(expected.substr(prefix.size()))) return false;
    wchar_t actual[64]{};
    return GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, actual, sizeof(actual), nullptr) &&
           actual == expected;
}

int run_on_desktop(const wchar_t* ui, std::wstring_view expected) {
    if (!on_isolated_desktop(expected) || !SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) ||
        FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) {
        std::fputs("Could not initialize the isolated desktop and COM apartment.\n", stderr);
        return EXIT_FAILURE;
    }
    int result;
    {
        Fixture fixture;
        result = fixture.run(ui);
    }
    CoUninitialize();
    return result;
}

// The deterministic timeout case. It creates no window, starts no WebView2 and sends no input.
int stall_on_desktop(std::wstring_view expected) {
    if (!on_isolated_desktop(expected)) return EXIT_FAILURE;
    Sleep(INFINITE);
    return EXIT_FAILURE;
}

class OwnedHandle {
public:
    explicit OwnedHandle(HANDLE handle = nullptr) : handle_(handle) {}
    ~OwnedHandle() { if (handle_) CloseHandle(handle_); }
    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;
    HANDLE get() const { return handle_; }

private:
    HANDLE handle_;
};

constexpr DWORD fixture_timeout_ms = 50000;
constexpr DWORD stall_timeout_ms = 1500;
constexpr DWORD cleanup_timeout_ms = 10000;
constexpr UINT timed_out_code = 0x7E57;

struct ChildRun {
    bool timed_out = false;
    bool contained = false;
    DWORD code = EXIT_FAILURE;
};

bool job_empty(HANDLE job) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
    return QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), nullptr) &&
           accounting.ActiveProcesses == 0;
}

// Run one test-only child on the isolated desktop. The child and anything it starts belong
// to a kill-on-close job that this call owns. The job handle is never inheritable, the child
// cannot run before assignment, and every path ends the job within a fixed bound.
ChildRun run_child(const wchar_t* image, std::wstring command, wchar_t* desktop_name, DWORD timeout) {
    ChildRun run;
    OwnedHandle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job.get() || !SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        std::fputs("Could not create the kill-on-close job for the isolated fixture.\n", stderr);
        return run;
    }

    // Assign the desktop at process startup so WebView2 also starts from that
    // desktop. The Windows input desktop is never switched or activated.
    STARTUPINFOW startup{sizeof(startup)};
    startup.lpDesktop = desktop_name;
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(image, command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
                        nullptr, nullptr, &startup, &child)) {
        std::fprintf(stderr, "Could not start the isolated fixture (Windows error %lu).\n", GetLastError());
        return run;
    }
    OwnedHandle process(child.hProcess);
    OwnedHandle thread(child.hThread);
    if (!AssignProcessToJobObject(job.get(), process.get())) {
        std::fputs("Could not place the isolated fixture in its job.\n", stderr);
        TerminateProcess(process.get(), EXIT_FAILURE);
        WaitForSingleObject(process.get(), cleanup_timeout_ms);
        return run;
    }
    bool completed = false;
    if (ResumeThread(thread.get()) != static_cast<DWORD>(-1)) {
        const auto wait = WaitForSingleObject(process.get(), timeout);
        run.timed_out = wait == WAIT_TIMEOUT;
        completed = wait == WAIT_OBJECT_0;
    }

    // End a hung child and anything it left in the job, then wait a bounded time for the job to empty.
    TerminateJobObject(job.get(), timed_out_code);
    const auto deadline = GetTickCount64() + cleanup_timeout_ms;
    for (;;) {
        run.contained = WaitForSingleObject(process.get(), 0) == WAIT_OBJECT_0 && job_empty(job.get());
        if (run.contained || GetTickCount64() >= deadline) break;
        Sleep(50);
    }
    if (!run.contained) {
        std::fputs("The isolated fixture job did not end within its bound.\n", stderr);
    } else if (!GetExitCodeProcess(process.get(), &run.code) || (!completed && !run.timed_out)) {
        run.code = EXIT_FAILURE;
    }
    return run;
}

int wmain(int argc, wchar_t** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    if (argc == 4 && std::wstring_view(argv[1]) == L"--isolated") return run_on_desktop(argv[3], argv[2]);
    if (argc == 3 && std::wstring_view(argv[1]) == L"--isolated-stall") return stall_on_desktop(argv[2]);
    const bool timeout_check = argc == 2 && std::wstring_view(argv[1]) == L"--timeout-check";
    if (!timeout_check && (argc != 2 || !std::filesystem::path(argv[1]).is_absolute())) return EXIT_FAILURE;
    wchar_t image[32768]{};
    const auto image_size = GetModuleFileNameW(nullptr, image, ARRAYSIZE(image));
    if (!image_size || image_size >= ARRAYSIZE(image)) return EXIT_FAILURE;
    wchar_t desktop_name[64]{};
    swprintf_s(desktop_name, L"FronteraWebViewSmoke-%lu", GetCurrentProcessId());
    const auto desktop = CreateDesktopW(desktop_name, nullptr, nullptr, 0,
        DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS, nullptr);
    if (!desktop) return EXIT_FAILURE;

    auto command = std::wstring(L"\"").append(image).append(timeout_check ? L"\" --isolated-stall " : L"\" --isolated ")
        .append(desktop_name);
    if (!timeout_check) command.append(L" \"").append(argv[1]).append(L"\"");
    const auto run = run_child(image, std::move(command), desktop_name, timeout_check ? stall_timeout_ms : fixture_timeout_ms);
    const bool closed = CloseDesktop(desktop) != FALSE;
    if (timeout_check) {
        const bool ended = closed && run.timed_out && run.contained && run.code == timed_out_code;
        std::fputs(ended ? "The timed-out test child and every process in its job ended.\n"
                         : "The timed-out test child was not ended with its job.\n", ended ? stdout : stderr);
        return ended ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (run.timed_out) std::fputs("The isolated WebView2 fixture timed out. Its job was ended.\n", stderr);
    return closed && !run.timed_out && run.contained && run.code == EXIT_SUCCESS ? EXIT_SUCCESS : EXIT_FAILURE;
}
