#include "foreground.hpp"
#include "foreground_protocol.hpp"
#include "foreground_trust.hpp"

#include <dwmapi.h>
#include <powersetting.h>
#include <powrprof.h>
#include <WtsApi32.h>

#include <array>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>

namespace frontera {
namespace {

using namespace foreground;

constexpr auto status_class = L"Frontera.SupportStatus";
constexpr auto pipe_name = L"\\\\.\\pipe\\8WestIT.Frontera.Foreground.v1";
constexpr UINT check_status = WM_APP + 1;
constexpr UINT link_ended = WM_APP + 2;
constexpr UINT_PTR watchdog = 1;
constexpr int stop_id = 100;
constexpr int stop_width = 116;
constexpr int stop_height = 40;
constexpr DWORD window_style = WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
constexpr DWORD window_ex_style = WS_EX_TOPMOST | WS_EX_APPWINDOW;
constexpr DWORD stop_style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON;
constexpr auto stop_label = L"&Stop";
constexpr auto checking_text = L"Checking your Milepost enrollment.\nNo screen is shared.";
constexpr auto verified_text = L"Milepost enrollment verified.\nNo screen is shared.";
std::atomic<bool> display_lost{false};

ULONG CALLBACK display_changed(PVOID, ULONG type, PVOID value) {
    if (type != PBT_POWERSETTINGCHANGE || !value) return ERROR_SUCCESS;
    const auto setting = static_cast<const POWERBROADCAST_SETTING*>(value);
    if (setting->PowerSetting == GUID_CONSOLE_DISPLAY_STATE && setting->DataLength == sizeof(DWORD)) {
        DWORD state = 0;
        std::memcpy(&state, setting->Data, sizeof(state));
        if (state != 1 && state != 2) display_lost.store(true);
    }
    return ERROR_SUCCESS;
}

struct CloseHandleGuard {
    void operator()(HANDLE value) const { CloseHandle(value); }
};
using Handle = std::unique_ptr<void, CloseHandleGuard>;

enum class Notice { none, hello, waiting, verified };

DWORD remaining(std::uint64_t deadline) {
    const auto now = GetTickCount64();
    return now < deadline ? static_cast<DWORD>(deadline - now) : 0;
}

bool wait_for(HANDLE cancel, HANDLE event, std::uint64_t deadline) {
    const HANDLE events[] = {cancel, event};
    const auto timeout = remaining(deadline);
    return timeout && WaitForMultipleObjects(ARRAYSIZE(events), events, FALSE, timeout) == WAIT_OBJECT_0 + 1
        && remaining(deadline);
}

class Connection {
public:
    explicit Connection(HWND window) : window_(window) {}

    bool initialized() const { return canceled_ && approved_; }
    HANDLE cancellation() const { return canceled_.get(); }
    bool stopped() const { return WaitForSingleObject(cancellation(), 0) != WAIT_TIMEOUT; }
    bool expired() const { return !remaining(deadline_.load()); }
    void set_deadline(std::uint64_t deadline) { deadline_.store(deadline); }
    bool ended() const { return ended_.load(); }

    void report_end() {
        stop_link();
        ended_.store(true);
        post(link_ended);
    }

    // The UI can close the candidate even if WinVerifyTrust is still running.
    void stop_link(bool release_window = false) {
        const std::lock_guard guard(candidate_lock_);
        SetEvent(cancellation());
        candidate_.reset();
        if (release_window) window_ = nullptr;
    }

    bool offer(Handle pipe) {
        const std::lock_guard guard(candidate_lock_);
        if (stopped()) return false;
        candidate_ = std::move(pipe);
        return true;
    }

    PipePeer peer() {
        const std::lock_guard guard(candidate_lock_);
        PipePeer peer;
        if (!candidate_ || !GetNamedPipeServerProcessId(candidate_.get(), &peer.process)
            || !GetNamedPipeServerSessionId(candidate_.get(), &peer.session)) return {};
        return peer;
    }

    Handle activate() {
        const std::lock_guard guard(candidate_lock_);
        if (stopped()) return {};
        return std::move(candidate_);
    }

    bool submit(HANDLE pipe, std::uint64_t deadline, char* buffer, DWORD size, bool write,
                OVERLAPPED& io, DWORD& bytes, bool& pending) {
        const std::lock_guard guard(candidate_lock_);
        if (stopped() || !remaining(deadline)) return false;
        const auto complete = write ? WriteFile(pipe, buffer, size, &bytes, &io)
                                    : ReadFile(pipe, buffer, size, &bytes, &io);
        pending = !complete && GetLastError() == ERROR_IO_PENDING;
        return complete || pending;
    }

    bool post(UINT message) {
        const std::lock_guard guard(candidate_lock_);
        return window_ && PostMessageW(window_, message, 0, 0);
    }

    bool check(Notice notice, std::uint64_t deadline) {
        if (stopped() || !remaining(deadline) || !ResetEvent(approved_.get())) return false;
        notice_.store(notice);
        return post(check_status) && wait_for(cancellation(), approved_.get(), deadline);
    }

    Notice next_notice() { return notice_.exchange(Notice::none); }
    void approve() { SetEvent(approved_.get()); }

private:
    HWND window_;
    const Handle canceled_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    const Handle approved_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::mutex candidate_lock_;
    Handle candidate_;
    std::atomic<Notice> notice_{Notice::none};
    std::atomic<std::uint64_t> deadline_{GetTickCount64() + startup_ms};
    std::atomic<bool> ended_{false};
};

class Operation {
public:
    DWORD run(HANDLE pipe, Connection& connection, std::uint64_t deadline, char* buffer, DWORD size, bool write) {
        if (connection.stopped() || !remaining(deadline) || !event_ || !ResetEvent(event_.get())) return 0;
        io_ = {};
        io_.hEvent = event_.get();
        DWORD bytes = 0;
        if (!connection.submit(pipe, deadline, buffer, size, write, io_, bytes, pending_)) return 0;
        if (pending_) {
            if (!wait_for(connection.cancellation(), event_.get(), deadline)) return 0;
            pending_ = false;
            if (!GetOverlappedResult(pipe, &io_, &bytes, FALSE)) return 0;
        }
        return !connection.stopped() && remaining(deadline) ? bytes : 0;
    }

    void best_effort_stop(HANDLE pipe) {
        if (!event_) return;
        io_.hEvent = event_.get();
        DWORD bytes = 0;
        pending_ = !WriteFile(pipe, stop.data(), static_cast<DWORD>(stop.size()), &bytes, &io_)
            && GetLastError() == ERROR_IO_PENDING;
    }

    // Called off the window thread after cancellation and handle close. Keep OVERLAPPED alive.
    void drain() const {
        if (pending_) WaitForSingleObject(event_.get(), INFINITE);
    }

private:
    const Handle event_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED io_{};
    bool pending_ = false;
};

void serve(Connection& connection, Handle pipe, Lease& lease) {
    std::array<char, max_frame> buffer{};
    Operation io;
    const auto send = [&](std::string_view frame) {
        std::copy(frame.begin(), frame.end(), buffer.begin());
        return io.run(pipe.get(), connection, lease.deadline(), buffer.data(), static_cast<DWORD>(frame.size()), true)
            == frame.size();
    };
    const bool begun = connection.check(Notice::hello, lease.deadline()) && send(hello);
    while (begun && lease.current(GetTickCount64()) && !connection.stopped()) {
        Frame input;
        auto frame = Frame::State::partial;
        while (frame == Frame::State::partial) {
            const auto count = io.run(pipe.get(), connection, lease.deadline(), buffer.data(),
                                      static_cast<DWORD>(buffer.size()), false);
            if (!count) break;
            frame = input.append({buffer.data(), count});
        }
        if (frame != Frame::State::complete) break;
        const auto challenge = parse_check(input.line());
        if (!challenge || !lease.accept(*challenge, GetTickCount64())) break;
        const auto notice = challenge->receipt == Receipt::waiting ? Notice::waiting : Notice::verified;
        if (!connection.check(notice, lease.deadline())) break;
        const auto reply = visible_reply(*challenge);
        if (!send({reply.data(), reply.size()}) || !lease.visible(GetTickCount64())) break;
        connection.set_deadline(lease.deadline());
    }

    Operation ending;
    if (begun && connection.stopped()) ending.best_effort_stop(pipe.get());
    CancelIoEx(pipe.get(), nullptr);
    pipe.reset();
    connection.report_end();
    io.drain();
    ending.drain();
}

void connect(std::shared_ptr<Connection> connection) {
    if (connection->stopped()) return;
    const auto raw = CreateFileW(pipe_name, 0x00100183, 0, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    Lease lease(GetTickCount64());
    connection->set_deadline(lease.deadline());
    if (raw != INVALID_HANDLE_VALUE && connection->offer(Handle(raw))) {
        const auto peer = connection->peer();
        bool trusted = false;
        try {
            trusted = verify_service(peer) && peer == connection->peer();
        } catch (...) {
            // A local trust failure never sends protocol data.
        }
        if (trusted && lease.current(GetTickCount64())) {
            if (auto active = connection->activate()) {
                serve(*connection, std::move(active), lease);
                return;
            }
        }
    }
    connection->report_end();
}

bool encloses(const RECT& outer, const RECT& inner) {
    return !IsRectEmpty(&inner) && outer.left <= inner.left && outer.top <= inner.top
        && outer.right >= inner.right && outer.bottom >= inner.bottom;
}

bool control_text(HWND window, std::wstring_view expected) {
    wchar_t actual[128]{};
    const auto size = GetWindowTextW(window, actual, ARRAYSIZE(actual));
    return size > 0 && std::wstring_view(actual, static_cast<std::size_t>(size)) == expected;
}

bool clear_of_other_windows(HWND window, const RECT& area) {
    // Inspect top-level windows above ours so disabled and layered overlays count.
    for (int checked = 0; checked < 512; ++checked) {
        window = GetWindow(window, GW_HWNDPREV);
        if (!window) return true;
        if (!IsWindowVisible(window) || IsIconic(window)) continue;
        RECT bounds{};
        RECT overlap{};
        if (!GetWindowRect(window, &bounds)) return false;
        if (!IntersectRect(&overlap, &area, &bounds)) continue;
        DWORD cloaked = 0;
        if (FAILED(DwmGetWindowAttribute(window, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) || !cloaked) return false;
    }
    return false;
}

class StatusWindow {
public:
    explicit StatusWindow(HINSTANCE instance) : instance_(instance) {}
    ~StatusWindow() {
        if (connection_) connection_->stop_link();
        if (IsWindow(window_)) DestroyWindow(window_);
        if (font_) DeleteObject(font_);
    }

    int run() {
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &session_) || !session_ || !desktop_available(session_)) return 20;
        WNDCLASSW cls{};
        cls.hInstance = instance_;
        cls.lpszClassName = status_class;
        cls.lpfnWndProc = dispatch;
        cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        cls.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
        if (!RegisterClassW(&cls)) return 21;
        window_ = CreateWindowExW(window_ex_style, status_class, L"Frontera support status",
                                  window_style, CW_USEDEFAULT, CW_USEDEFAULT, 1, 1,
                                  nullptr, nullptr, instance_, this);
        if (!window_) return 21;
        label_ = CreateWindowExW(0, L"STATIC", checking_text, WS_CHILD | WS_VISIBLE | SS_LEFT, 0, 0, 0, 0,
                                 window_, nullptr, instance_, nullptr);
        button_ = CreateWindowExW(0, L"BUTTON", stop_label, stop_style,
                                  0, 0, 0, 0, window_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(stop_id)),
                                  instance_, nullptr);
        if (!label_ || !button_ || !layout()) return 22;
        session_notification_ = WTSRegisterSessionNotification(window_, NOTIFY_FOR_THIS_SESSION);
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS display_subscription{display_changed, nullptr};
        if (!session_notification_
            || PowerSettingRegisterNotification(&GUID_CONSOLE_DISPLAY_STATE, DEVICE_NOTIFY_CALLBACK, &display_subscription,
                                               &display_notification_) != ERROR_SUCCESS
            || !SetTimer(window_, watchdog, 50, nullptr)) return 23;

        connection_ = std::make_shared<Connection>(window_);
        if (!connection_->initialized()) return 23;
        ShowWindow(window_, SW_SHOWNORMAL);
        SetFocus(button_);
        live_ = true;
        if (!usable()) {
            finish(L"The status window isn’t available.\nNo screen is shared.");
        } else {
            try {
                std::thread(connect, connection_).detach();
            } catch (const std::system_error&) {
                finish(L"Milepost status is unavailable.\nNo screen is shared.");
            }
        }

        MSG message{};
        int result = 0;
        while ((result = GetMessageW(&message, nullptr, 0, 0)) > 0) {
            if (message.message == WM_KEYDOWN && (message.wParam == VK_ESCAPE || message.wParam == VK_RETURN)
                && (message.hwnd == window_ || message.hwnd == button_)) {
                stop_or_close();
            } else if (!IsDialogMessageW(window_, &message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        return result < 0 ? 24 : 0;
    }

private:
    static LRESULT CALLBACK dispatch(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) {
            const auto create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
        }
        const auto self = reinterpret_cast<StatusWindow*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        return self ? self->message(window, message, wparam, lparam) : DefWindowProcW(window, message, wparam, lparam);
    }

    bool layout() {
        const auto dpi = GetDpiForWindow(window_);
        if (!dpi) return false;
        const auto scale = [dpi](int size) { return MulDiv(size, static_cast<int>(dpi), 96); };
        RECT outer{0, 0, scale(374), scale(132)};
        if (!AdjustWindowRectExForDpi(&outer, window_style, FALSE, window_ex_style, dpi)) return false;

        MONITORINFO monitor{sizeof(monitor)};
        if (!GetMonitorInfoW(MonitorFromWindow(window_, MONITOR_DEFAULTTOPRIMARY), &monitor)) return false;
        const auto width = outer.right - outer.left;
        const auto height = outer.bottom - outer.top;
        if (width > monitor.rcWork.right - monitor.rcWork.left || height > monitor.rcWork.bottom - monitor.rcWork.top) return false;
        const auto left = monitor.rcWork.left + (monitor.rcWork.right - monitor.rcWork.left - width) / 2;
        const auto top = monitor.rcWork.top + std::min<LONG>(scale(16), monitor.rcWork.bottom - monitor.rcWork.top - height);

        const auto font = CreateFontW(-scale(16), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                      OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Segoe UI");
        if (!font) return false;
        SendMessageW(label_, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        SendMessageW(button_, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        if (font_) DeleteObject(font_);
        font_ = font;

        return SetWindowPos(window_, HWND_TOPMOST, left, top, width, height, SWP_NOACTIVATE)
            && MoveWindow(label_, scale(20), scale(18), scale(334), scale(56), TRUE)
            && MoveWindow(button_, scale(238), scale(78), scale(stop_width), scale(stop_height), TRUE);
    }

    bool usable() const {
        if (display_lost.load() || !desktop_available(session_) || !IsWindowVisible(window_) || !IsWindowEnabled(window_)
            || !IsWindowVisible(label_) || !IsWindowVisible(button_) || !IsWindowEnabled(button_)
            || IsIconic(window_)) return false;
        const auto style = GetWindowLongPtrW(window_, GWL_STYLE);
        const auto extended = GetWindowLongPtrW(window_, GWL_EXSTYLE);
        const auto button_style = GetWindowLongPtrW(button_, GWL_STYLE);
        constexpr auto inaccessible = WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED;
        if ((style & window_style) != window_style || (style & (WS_CHILD | WS_DISABLED))
            || (extended & window_ex_style) != window_ex_style || (extended & inaccessible)
            || (button_style & stop_style) != stop_style || (button_style & BS_TYPEMASK) != BS_DEFPUSHBUTTON
            || (button_style & WS_DISABLED) || (GetWindowLongPtrW(button_, GWL_EXSTYLE) & inaccessible)
            || GetParent(button_) != window_ || GetDlgItem(window_, stop_id) != button_
            || GetWindowThreadProcessId(button_, nullptr) != GetCurrentThreadId() || GetParent(label_) != window_
            || !control_text(button_, stop_label) || !control_text(label_, expected_status_)) return false;
        DWORD cloaked = 0;
        if (FAILED(DwmGetWindowAttribute(window_, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) || cloaked) return false;

        RECT area{};
        RECT button{};
        RECT label{};
        RECT client{};
        MONITORINFO monitor{sizeof(monitor)};
        const auto dpi = static_cast<int>(GetDpiForWindow(window_));
        if (!dpi || !GetWindowRect(button_, &button) || button.right - button.left < MulDiv(stop_width, dpi, 96)
            || button.bottom - button.top < MulDiv(stop_height, dpi, 96)
            || WindowFromPoint({button.left + (button.right - button.left) / 2,
                                button.top + (button.bottom - button.top) / 2}) != button_) return false;
        if (!GetClientRect(window_, &client)) return false;
        POINT top_left{client.left, client.top};
        POINT bottom_right{client.right, client.bottom};
        if (!ClientToScreen(window_, &top_left) || !ClientToScreen(window_, &bottom_right)) return false;
        client = {top_left.x, top_left.y, bottom_right.x, bottom_right.y};
        return GetWindowRect(window_, &area) && GetWindowRect(label_, &label)
            && GetMonitorInfoW(MonitorFromRect(&area, MONITOR_DEFAULTTONULL), &monitor)
            && encloses(monitor.rcWork, area) && encloses(client, button) && encloses(client, label)
            && clear_of_other_windows(window_, area);
    }

    void finish(LPCWSTR text) {
        if (!live_) return;
        live_ = false;
        connection_->stop_link();
        KillTimer(window_, watchdog);
        SetWindowTextW(label_, text);
        SetWindowTextW(button_, L"&Close");
    }

    void stop_or_close() {
        if (live_) finish(L"Stopped.\nNo screen was shared.");
        else DestroyWindow(window_);
    }

    LRESULT message(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        switch (message) {
        case WM_COMMAND:
            if (LOWORD(wparam) == stop_id && HIWORD(wparam) == BN_CLICKED
                && reinterpret_cast<HWND>(lparam) == button_) stop_or_close();
            return 0;
        case check_status:
            if (live_ && !connection_->stopped() && !connection_->expired()) {
                const auto notice = connection_->next_notice();
                if (notice == Notice::none) return 0;
                if (!usable()) {
                    finish(L"The status window isn’t available.\nNo screen is shared.");
                    return 0;
                }
                expected_status_ = notice == Notice::verified ? verified_text : checking_text;
                if (!SetWindowTextW(label_, expected_status_)
                    || !RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN)
                    || !usable() || connection_->stopped() || connection_->expired()) {
                    finish(L"The status window isn’t available.\nNo screen is shared.");
                    return 0;
                }
                connection_->approve();
            }
            return 0;
        case link_ended:
            if (live_ && connection_->ended()) finish(L"Milepost status is unavailable.\nNo screen is shared.");
            return 0;
        case WM_TIMER:
            if (wparam == watchdog && live_ && connection_->expired()) {
                finish(L"Milepost status timed out.\nNo screen is shared.");
                return 0;
            }
            [[fallthrough]];
        case WM_SHOWWINDOW:
        case WM_ENABLE:
        case WM_WINDOWPOSCHANGED:
            if (live_ && !usable()) finish(L"The status window isn’t available.\nNo screen is shared.");
            break;
        case WM_DPICHANGED:
        case WM_DISPLAYCHANGE:
            finish(L"The local display changed.\nNo screen is shared.");
            break;
        case WM_WTSSESSION_CHANGE:
            if (static_cast<DWORD>(lparam) == session_ &&
                (wparam == WTS_SESSION_LOCK || wparam == WTS_SESSION_LOGOFF || wparam == WTS_CONSOLE_DISCONNECT
                 || wparam == WTS_REMOTE_CONNECT || wparam == WTS_REMOTE_DISCONNECT)) {
                finish(L"The local Windows session changed.\nNo screen is shared.");
            }
            return 0;
        case WM_POWERBROADCAST:
            if (wparam == PBT_APMSUSPEND) finish(L"Windows is suspending.\nNo screen is shared.");
            return TRUE;
        case WM_QUERYENDSESSION:
        case WM_ENDSESSION:
            finish(L"Windows is closing this session.\nNo screen is shared.");
            return TRUE;
        case WM_CLOSE:
            finish(L"Stopped.\nNo screen was shared.");
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            if (connection_) connection_->stop_link(true);
            if (session_notification_) WTSUnRegisterSessionNotification(window);
            if (display_notification_) PowerSettingUnregisterNotification(display_notification_);
            PostQuitMessage(0);
            return 0;
        default:
            break;
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    HINSTANCE instance_;
    HWND window_ = nullptr;
    HWND label_ = nullptr;
    HWND button_ = nullptr;
    HFONT font_ = nullptr;
    DWORD session_ = MAXDWORD;
    bool session_notification_ = false;
    HPOWERNOTIFY display_notification_ = nullptr;
    bool live_ = false;
    LPCWSTR expected_status_ = checking_text;
    std::shared_ptr<Connection> connection_;
};

} // namespace

int run_support_status(HINSTANCE instance) {
    StatusWindow window(instance);
    return window.run();
}

} // namespace frontera
