#include "desktop.hpp"
#include "foreground.hpp"
#include "foreground_protocol.hpp"
#include "indicator.hpp"
#include "managed_host.hpp"
#include "session_link.hpp"
#include "web_surface.hpp"

#include <dwmapi.h>
#include <shellapi.h>
#include <WtsApi32.h>

#include <algorithm>
#include <cwchar>
#include <filesystem>
#include <memory>

namespace frontera {
namespace {

constexpr auto host_class = L"Frontera.AttendedHost";
constexpr auto banner_class = L"Frontera.SharingStatus";
constexpr UINT capture_event = WM_APP + 1;
constexpr UINT close_faulted_view = WM_APP + 2;
constexpr UINT session_pending = WM_APP + 3;
constexpr UINT session_ended = WM_APP + 4;
constexpr UINT_PTR watchdog_timer = 1;
constexpr int accept_id = 100;
constexpr int decline_id = 101;
constexpr int stop_id = 102;
constexpr int banner_label_id = 103;
constexpr DWORD banner_style = WS_POPUP | WS_BORDER | WS_CLIPCHILDREN;
constexpr DWORD banner_ex_style = WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE;
constexpr DWORD blocked_ex_styles = WS_EX_TRANSPARENT | WS_EX_LAYERED;
constexpr auto active_label = L"Frontera | 8 West IT 365\nSharing your primary monitor and allowing control";
constexpr auto stop_label = L"Stop";

std::filesystem::path bundled_ui() {
    wchar_t binary[32768];
    const auto size = GetModuleFileNameW(nullptr, binary, ARRAYSIZE(binary));
    if (!size || size >= ARRAYSIZE(binary)) return {};
    return std::filesystem::path(binary).parent_path() / L"ui";
}

bool visible_window(HWND window) {
    DWORD cloaked = 0;
    return IsWindowVisible(window) && !IsIconic(window) &&
           SUCCEEDED(DwmGetWindowAttribute(window, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && !cloaked;
}

bool local_window(HWND window, std::wstring_view type) {
    DWORD process = 0;
    if (GetWindowThreadProcessId(window, &process) != GetCurrentThreadId() || process != GetCurrentProcessId()) return false;
    wchar_t actual[64]{};
    const auto length = GetClassNameW(window, actual, ARRAYSIZE(actual));
    return length > 0 && CompareStringOrdinal(actual, length, type.data(), static_cast<int>(type.size()), TRUE) == CSTR_EQUAL;
}

std::optional<bool> topmost_style(HWND window) {
    SetLastError(ERROR_SUCCESS);
    const auto style = GetWindowLongPtrW(window, GWL_EXSTYLE);
    if (!style && GetLastError() != ERROR_SUCCESS) return std::nullopt;
    return (style & WS_EX_TOPMOST) != 0;
}

bool indicator_control(HWND child, HWND parent, int id, std::wstring_view type, std::wstring_view text, HFONT font) {
    if (!local_window(child, type) || GetParent(child) != parent || GetDlgCtrlID(child) != id ||
        GetDlgItem(parent, id) != child || !IsWindowVisible(child) || !IsWindowEnabled(child)) return false;
    const auto style = GetWindowLongPtrW(child, GWL_STYLE);
    constexpr auto required = WS_CHILD | WS_VISIBLE;
    if ((style & required) != required || (style & (WS_DISABLED | WS_MINIMIZE)) ||
        (GetWindowLongPtrW(child, GWL_EXSTYLE) & (blocked_ex_styles | WS_EX_NOACTIVATE))) return false;
    if (id == stop_id ? (style & BS_TYPEMASK) != BS_PUSHBUTTON : (style & SS_TYPEMASK) != SS_LEFT) return false;
    wchar_t caption[128]{};
    return GetWindowTextW(child, caption, ARRAYSIZE(caption)) > 0 && std::wstring_view(caption) == text &&
           reinterpret_cast<HFONT>(SendMessageW(child, WM_GETFONT, 0, 0)) == font;
}

indicator::Rect indicator_rect(const RECT& rect) {
    return {rect.left, rect.top, rect.right, rect.bottom};
}

bool controls_unobscured(HWND banner, const indicator::Rect& stop, const indicator::Rect& label = {}) {
    // WindowFromPoint skips disabled overlays. Check higher windows only when
    // they intersect the label or Stop, using the visible DWM frame if available.
    auto above = banner;
    for (int checked = 0; checked < 512; ++checked) {
        above = GetWindow(above, GW_HWNDPREV);
        if (!above) return true;
        if (!IsWindowVisible(above) || IsIconic(above)) continue;
        RECT bounds{};
        if (!GetWindowRect(above, &bounds)) return false;
        const auto covers_control = [&](const RECT& other) {
            return indicator::overlaps(label, indicator_rect(other)) || indicator::overlaps(stop, indicator_rect(other));
        };
        if (!covers_control(bounds)) continue;
        RECT visible{};
        if (SUCCEEDED(DwmGetWindowAttribute(above, DWMWA_EXTENDED_FRAME_BOUNDS, &visible, sizeof(visible))) &&
            !covers_control(visible)) continue;
        DWORD cloaked = 0;
        if (FAILED(DwmGetWindowAttribute(above, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) || !cloaked) return false;
    }
    return false;
}

bool unelevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD bytes = 0;
    const bool result = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes) &&
                        !elevation.TokenIsElevated;
    CloseHandle(token);
    return result;
}

class Host {
    auto request_position() {
        return [this](managed::RequestStacking change) {
            const bool show = change == managed::RequestStacking::show_topmost;
            if (!local_window(window_, host_class)) return !show;
            constexpr UINT flags = SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE;
            if (show) {
                return SetWindowPos(window_, HWND_TOPMOST, 0, 0, 0, 0, flags | SWP_SHOWWINDOW) &&
                    local_window(window_, host_class) && IsWindowVisible(window_) && !IsIconic(window_) &&
                    topmost_style(window_) == true;
            }
            if (topmost_style(window_) == false) return true;
            const bool demoted = SetWindowPos(window_, HWND_NOTOPMOST, 0, 0, 0, 0, flags) != FALSE;
            return !local_window(window_, host_class) || (demoted && topmost_style(window_) == false);
        };
    }

public:
    Host(HINSTANCE instance, std::optional<managed::RoutePins> route, managed::Opening opening)
        : instance_(instance), route_(route), managed_window_(opening, GetTickCount64()), presentation_(opening) {}
    ~Host() { if (banner_font_) DeleteObject(banner_font_); }

    int start(int show) {
        WNDCLASSW main_class{};
        main_class.lpfnWndProc = main_proc;
        main_class.hInstance = instance_;
        main_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        main_class.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
        main_class.lpszClassName = host_class;
        if (!RegisterClassW(&main_class)) return 10;

        window_ = CreateWindowExW(0, host_class, route_ ? L"Frontera | Managed session" : L"Frontera | 8 West IT 365",
                                  WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                  CW_USEDEFAULT, CW_USEDEFAULT, 760, 720, nullptr, nullptr, instance_, this);
        if (!window_) return 11;

        const bool request = managed_window_.opening() == managed::Opening::request;
        if (!make_controls() || !make_banner() || (!request && !SetTimer(window_, watchdog_timer, 50, nullptr))) return 13;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &console_session_)) return 14;
        notifications_ = WTSRegisterSessionNotification(window_, NOTIFY_FOR_THIS_SESSION);
        if (!notifications_) return 15;
        if (request) {
            layout();
            if (!stopping_ && require_request_wait() && !presentation_.present(request_position())) {
                stop(L"Managed support needs a visible Stop on the unlocked local desktop.", L"managed");
            }
            if (stopping_ && IsWindow(window_)) finish_stop();
            // Present the real Stop before the first watchdog tick or any WebView callbacks.
            if (!IsWindow(window_)) return 0;
            if (!SetTimer(window_, watchdog_timer, 50, nullptr)) {
                stop(L"Managed authorization is unavailable.", L"managed");
                if (IsWindow(window_)) DestroyWindow(window_);
                return 0;
            }
        } else {
            // A launch shortcut that requests minimization must not conceal the host.
            ShowWindow(window_, show == SW_SHOWMAXIMIZED ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
        }
        if (!may_start_web()) return 0;

        web_ = std::make_unique<WebSurface>(window_, bundled_ui(), WebSurface::Events{
            [this](Packet packet) { receive(packet); },
            [this] { web_ready(); },
            [this] {
                stop(L"The Frontera web view closed or became unavailable.");
                PostMessageW(window_, close_faulted_view, 0, 0);
            },
            {}
        }, false, 0, route_);

        layout();
        if (!may_start_web()) return 0;
        if (!web_->start()) {
            stop(L"The local Frontera web view could not start. Check the packaged UI and WebView2 Runtime.");
        }
        return 0;
    }

    bool cleanup() {
        if (link_) link_->stop();
        presentation_.stop(request_position());
        if (notifications_ && IsWindow(window_)) WTSUnRegisterSessionNotification(window_);
        if (web_) web_->close();
        if (IsWindow(window_)) DestroyWindow(window_);
        return !web_ || web_->remove_profile();
    }

private:
    static LRESULT CALLBACK main_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) {
            auto* creation = reinterpret_cast<CREATESTRUCTW*>(lparam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
        }
        auto* host = reinterpret_cast<Host*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!host || host->window_ != window) return DefWindowProcW(window, message, wparam, lparam);
        return host->dispatch(window, message, wparam, lparam);
    }

    static LRESULT CALLBACK banner_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) {
            auto* creation = reinterpret_cast<CREATESTRUCTW*>(lparam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
        }
        auto* host = reinterpret_cast<Host*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (host && message == WM_COMMAND && LOWORD(wparam) == stop_id && HIWORD(wparam) == BN_CLICKED &&
            reinterpret_cast<HWND>(lparam) == host->banner_stop_) {
            host->stop(L"Stopped locally.");
            return 0;
        }
        if (host && message == WM_CLOSE) {
            host->stop(L"Stopped locally.");
            return 0;
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    HWND control(HWND parent, LPCWSTR kind, LPCWSTR title, DWORD style, int id = 0) const {
        auto item = CreateWindowExW(0, kind, title, WS_CHILD | style, 0, 0, 0, 0, parent,
                                    reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        if (item) SendMessageW(item, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
        return item;
    }

    bool make_controls() {
        title_ = control(window_, L"STATIC", L"Frontera  |  8 West IT 365", WS_VISIBLE);
        status_ = control(window_, L"STATIC", route_ ? L"Waiting for managed authorization.\nNo screen is shared."
                                                    : L"Starting. No screen is shared.", WS_VISIBLE);
        if (!route_) {
            question_ = control(window_, L"STATIC",
                L"Alex Morgan (8 West Lab) is an unverified test technician. Allow them to see your actual "
                L"primary monitor and use your keyboard and mouse? You can stop the session at any time.", 0);
            accept_ = control(window_, L"BUTTON", L"Allow screen and control", WS_TABSTOP, accept_id);
            decline_ = control(window_, L"BUTTON", L"Decline", WS_TABSTOP, decline_id);
        }
        const DWORD stop_style = WS_VISIBLE | WS_TABSTOP | (route_ ? 0 : WS_DISABLED);
        stop_button_ = control(window_, L"BUTTON", stop_label, stop_style, stop_id);
        return title_ && status_ && stop_button_ && (route_ || (question_ && accept_ && decline_));
    }

    bool make_banner() {
        WNDCLASSW window_class{};
        window_class.lpfnWndProc = banner_proc;
        window_class.hInstance = instance_;
        window_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        window_class.hbrBackground = GetSysColorBrush(COLOR_INFOBK);
        window_class.lpszClassName = banner_class;
        if (!RegisterClassW(&window_class)) return false;

        banner_ = CreateWindowExW(banner_ex_style, banner_class, L"Frontera sharing status", banner_style,
                                  0, 0, 1, 1, window_, nullptr, instance_, this);
        if (!banner_) return false;
        banner_label_ = control(banner_, L"STATIC", active_label, WS_VISIBLE | SS_LEFT, banner_label_id);
        banner_stop_ = control(banner_, L"BUTTON", stop_label, WS_VISIBLE | BS_PUSHBUTTON, stop_id);
        return banner_label_ && banner_stop_;
    }

    bool banner_work_area(RECT& work) const {
        MONITORINFO info{sizeof(info)};
        if (!screen_ || !GetMonitorInfoW(screen_->monitor, &info) || !(info.dwFlags & MONITORINFOF_PRIMARY)) return false;
        work = info.rcWork;
        return !IsRectEmpty(&work);
    }

    const wchar_t* sharing_label() const {
        if (handoff_.role() == managed::Role::staff)
            return L"Frontera managed support\nSharing your primary monitor and allowing control";
        if (handoff_.role() == managed::Role::assigned)
            return L"Frontera assigned computer\nSharing your primary monitor and allowing control";
        return active_label;
    }

    bool show_banner() {
        RECT work{};
        const auto caption = sharing_label();
        if (banner_font_ || !banner_work_area(work) || !SetWindowTextW(banner_label_, caption) ||
            // Set the hidden popup on the captured primary monitor before querying its DPI.
            !SetWindowPos(banner_, HWND_TOPMOST, work.left, work.top, 1, 1, SWP_NOACTIVATE)) return false;
        const auto dpi = GetDpiForWindow(banner_);
        if (!dpi || MonitorFromWindow(banner_, MONITOR_DEFAULTTONULL) != screen_->monitor ||
            GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(banner_)) != DPI_AWARENESS_PER_MONITOR_AWARE)
            return false;
        const auto scale = [dpi](int dip) { return static_cast<int>(indicator::scale(dip, dpi)); };
        banner_font_ = CreateFontW(-scale(15), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, FF_DONTCARE, L"Segoe UI");
        if (!banner_font_) return false;

        const auto dc = GetDC(banner_);
        if (!dc) return false;
        const auto previous = SelectObject(dc, banner_font_);
        RECT text{};
        const int measured = previous && previous != HGDI_ERROR
            ? DrawTextW(dc, caption, -1, &text, DT_CALCRECT | DT_NOPREFIX) : 0;
        if (previous && previous != HGDI_ERROR) SelectObject(dc, previous);
        ReleaseDC(banner_, dc);
        if (!measured || IsRectEmpty(&text)) return false;
        SendMessageW(banner_label_, WM_SETFONT, reinterpret_cast<WPARAM>(banner_font_), TRUE);
        SendMessageW(banner_stop_, WM_SETFONT, reinterpret_cast<WPARAM>(banner_font_), TRUE);

        const int margin = scale(8);
        const int button_width = scale(indicator::stop_width_dip);
        const int label_width = text.right - text.left + scale(4);
        const int label_height = text.bottom - text.top + scale(2);
        const int child_height = std::max(scale(indicator::stop_height_dip), label_height);
        RECT outer{0, 0, label_width + button_width + 3 * margin, child_height + 2 * margin};
        if (!AdjustWindowRectExForDpi(&outer, banner_style, FALSE, banner_ex_style, dpi)) return false;
        const int width = outer.right - outer.left;
        const int height = outer.bottom - outer.top;
        if (width > work.right - work.left || height > work.bottom - work.top) return false;
        if (!SetWindowPos(banner_, HWND_TOPMOST, work.right - width, work.top, width, height, SWP_NOACTIVATE) ||
            !MoveWindow(banner_label_, margin, margin, label_width, child_height, TRUE) ||
            !MoveWindow(banner_stop_, label_width + 2 * margin, margin, button_width, child_height, TRUE) ||
            stopping_ ||
            !SetWindowPos(banner_, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW))
            return false;
        banner_label_width_ = label_width;
        banner_label_height_ = label_height;
        banner_dpi_ = dpi;
        return true;
    }

    bool banner_usable() const {
        RECT work{}, banner{}, client{}, label{}, button{};
        if (!banner_dpi_ || !banner_work_area(work) || !visible_window(banner_) || !IsWindowEnabled(banner_) ||
            GetDpiForWindow(banner_) != banner_dpi_ ||
            MonitorFromWindow(banner_, MONITOR_DEFAULTTONULL) != screen_->monitor ||
            !GetWindowRect(banner_, &banner) || !GetClientRect(banner_, &client) ||
            !GetWindowRect(banner_label_, &label) || !GetWindowRect(banner_stop_, &button)) return false;

        POINT origin{client.left, client.top};
        POINT end{client.right, client.bottom};
        if (!ClientToScreen(banner_, &origin) || !ClientToScreen(banner_, &end)) return false;
        client = {origin.x, origin.y, end.x, end.y};
        const indicator::Geometry area{indicator_rect(work), indicator_rect(banner), indicator_rect(client),
                                       indicator_rect(label), indicator_rect(button), banner_dpi_,
                                       banner_label_width_, banner_label_height_};
        const auto style = GetWindowLongPtrW(banner_, GWL_STYLE);
        const auto extended = GetWindowLongPtrW(banner_, GWL_EXSTYLE);
        const auto owned = local_window(banner_, banner_class) && GetWindow(banner_, GW_OWNER) == window_ &&
                           GetWindowLongPtrW(banner_, GWLP_USERDATA) == reinterpret_cast<LONG_PTR>(this) &&
                           (style & banner_style) == banner_style && !(style & (WS_CHILD | WS_DISABLED)) &&
                           (extended & banner_ex_style) == banner_ex_style && !(extended & blocked_ex_styles);
        const bool label_ready = owned && indicator_control(banner_label_, banner_, banner_label_id, L"Static", sharing_label(), banner_font_);
        const bool stop_ready = label_ready && indicator_control(banner_stop_, banner_, stop_id, L"Button", stop_label, banner_font_);
        const auto middle = indicator::center(area.stop);
        const bool hit = stop_ready && WindowFromPoint({static_cast<LONG>(middle.x), static_cast<LONG>(middle.y)}) == banner_stop_;
        return indicator::usable(area, {
            true, owned, label_ready, stop_ready, hit, hit && controls_unobscured(banner_, area.stop, area.label),
        });
    }

    bool main_stop_usable() const {
        const auto font = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        if (!main_stop_positioned_ || !local_window(window_, host_class) || !IsWindowEnabled(window_) ||
            (GetWindowLongPtrW(window_, GWL_EXSTYLE) & blocked_ex_styles) ||
            !indicator_control(stop_button_, window_, stop_id, L"Button", stop_label, font)) return false;
        RECT button{}, client{};
        if (!GetWindowRect(stop_button_, &button) || !GetClientRect(window_, &client)) return false;
        POINT origin{client.left, client.top};
        POINT end{client.right, client.bottom};
        if (!ClientToScreen(window_, &origin) || !ClientToScreen(window_, &end)) return false;

        MONITORINFO monitor{sizeof(monitor)};
        const auto dpi = GetDpiForWindow(window_);
        const auto bounds = indicator_rect(button);
        if (!dpi || !GetMonitorInfoW(MonitorFromRect(&button, MONITOR_DEFAULTTONULL), &monitor) ||
            !indicator::contains(indicator_rect(monitor.rcWork), bounds) ||
            !indicator::contains({origin.x, origin.y, end.x, end.y}, bounds) ||
            bounds.width() < indicator::scale(68, dpi) || bounds.height() < indicator::scale(28, dpi)) return false;
        const auto middle = indicator::center(bounds);
        return WindowFromPoint({static_cast<LONG>(middle.x), static_cast<LONG>(middle.y)}) == stop_button_ &&
               controls_unobscured(window_, bounds);
    }

    void layout() {
        RECT client{};
        GetClientRect(window_, &client);
        const int dpi = static_cast<int>(GetDpiForWindow(window_));
        const auto scale = [dpi](int value) { return MulDiv(value, dpi, 96); };
        const int width = std::max<int>(0, client.right - scale(28));
        if (title_) {
            MoveWindow(title_, scale(14), scale(10), width, scale(22), TRUE);
            MoveWindow(status_, scale(14), scale(32), std::max(0, width - scale(94)), scale(40), TRUE);
            main_stop_positioned_ = MoveWindow(stop_button_, std::max(scale(14), static_cast<int>(client.right) - scale(88)),
                                                scale(26), scale(74), scale(30), TRUE) != FALSE;
        }
        if (question_) {
            MoveWindow(question_, scale(14), scale(76), width, scale(48), TRUE);
            MoveWindow(accept_, scale(14), scale(128), scale(188), scale(34), TRUE);
            MoveWindow(decline_, scale(214), scale(128), scale(88), scale(34), TRUE);
        }
        if (web_) {
            const int web_top = scale(session_.phase() == Phase::asking ? 172 : 72);
            RECT web_bounds{0, web_top, client.right, std::max<LONG>(web_top, client.bottom)};
            web_->layout(web_bounds, !idle_stop_ && visible_window(window_));
        }
    }

    void show_prompt(bool visible) {
        const int command = visible ? SW_SHOW : SW_HIDE;
        if (question_) {
            ShowWindow(question_, command);
            ShowWindow(accept_, command);
            ShowWindow(decline_, command);
        }
        layout();
        if (visible && decline_) SetFocus(decline_);
    }

    void set_status(const wchar_t* status) const { SetWindowTextW(status_, status); }

    bool local_desktop() const {
        return visible_window(window_) && desktop_available(console_session_);
    }

    bool managed_visible() const {
        return local_desktop() && (banner_dpi_ ? banner_usable() : main_stop_usable());
    }

    bool managed_current() const {
        return link_ && link_->current() && managed_visible() && web_ && web_->current() && link_->current();
    }

    bool require_managed() {
        if (stopping_) return false;
        if (managed_current()) return !stopping_;
        stop(L"The managed session ended. Local authorization or Stop became unavailable.", L"managed");
        return false;
    }

    bool require_request_wait() {
        if (!managed_window_.begin_expired(handoff_.has_ticket(), GetTickCount64())) return true;
        stop(L"The managed request timed out while waiting for authorization.", L"managed");
        return false;
    }

    bool may_start_web() {
        return !stopping_ && presentation_.may_start() && require_request_wait();
    }

    void web_ready() {
        if (!may_start_web()) return;
        ready_ = true;
        if (!route_) {
            set_status(L"Ready. No screen is shared.");
            EnableWindow(stop_button_, TRUE);
            return;
        }
        if (!web_->current() || !managed_visible()) {
            stop(L"Managed support needs a visible Stop on the unlocked local desktop.", L"managed");
            return;
        }
        if (!may_start_web()) return;
        try {
            link_.emplace();
            if (link_->start(window_, session_pending, session_ended, managed_window_.opening())) return;
        } catch (...) {
            // A failed local link cannot grant capture or input.
        }
        stop(L"Managed authorization is unavailable.", L"managed");
    }

    bool handle_managed_command(const managed::Command& command) {
        if (stopping_ || !managed_current() || (screen_ && !screen_unchanged(*screen_))) return false;
        if (!require_request_wait()) return false;
        switch (command.kind) {
        case managed::Kind::check:
            return handoff_.permits_pulse(command.role);
        case managed::Kind::renew:
            return handoff_.has_ticket() && handoff_.permits_pulse(command.role);
        case managed::Kind::begin: {
            if (!command.role || session_.phase() != Phase::waiting || !handoff_.begin(*command.role)) return false;
            auto packet = managed::begin_message(*command.role, command.session, command.host_key, *route_);
            if (packet.empty()) return false;
            set_status(*command.role == managed::Role::staff ? L"Connecting for managed support.\nNo screen is shared."
                                                            : L"Connecting to your assigned computer.\nNo screen is shared.");
            const bool sent = web_->send_managed_begin(packet.c_str());
            SecureZeroMemory(packet.data(), packet.size() * sizeof(wchar_t));
            return sent && !stopping_;
        }
        }
        return false;
    }

    bool require_banner() {
        if (stopping_) return false;
        if (banner_usable()) return !stopping_;
        stop(L"Session stopped. The sharing indicator or its Stop button became unavailable.", L"indicator");
        return false;
    }

    bool active() {
        if (stopping_ || session_.phase() != Phase::active || !worker_) return false;
        const auto now = GetTickCount64();
        if (!session_.active(now) || !worker_->permitted(now) || !screen_ || !screen_unchanged(*screen_) ||
            (!route_ && !local_desktop())) {
            stop(L"Session stopped. The lease or local screen became unavailable.", L"session-ended");
            return false;
        }
        return route_ ? require_managed() : require_banner();
    }

    void receive(const Packet& packet) {
        if (stopping_) return;
        if (packet.type == PacketType::stop) {
            stop(route_ && !worker_ ? L"Connection cancelled locally." : L"Session stopped.");
            return;
        }
        if (!ready_) return;
        if (packet.type == PacketType::release) {
            if (!input_.empty() && active() && !input_.release()) {
                stop(L"Windows blocked release of a remote input.", L"input");
            }
            return;
        }
        if (packet.type == PacketType::consent) {
            if (route_) {
                // Here consent is the verified peer offer reported by the embedded view.
                if (handoff_.has_ticket() && require_managed() && session_.request(GetTickCount64())) approve();
            } else if (!local_desktop()) stop(L"An unlocked local Windows desktop is required.", L"desktop");
            else if (session_.request(GetTickCount64())) {
                set_status(L"Screen sharing and control requested. Review the request below.");
                show_prompt(true);
                FlashWindow(window_, TRUE);
            }
            return;
        }
        if (packet.type == PacketType::lease) {
            accept_lease(packet);
            return;
        }
        if (!active()) return;
        if (packet.type == PacketType::frame) {
            if (!frame_pending_) {
                const auto now = GetTickCount64();
                if (now < next_frame_) {
                    if (!web_->send(L"idle")) stop(L"Lost the connection to the Frontera web view.");
                } else {
                    frame_pending_ = true;
                    next_frame_ = now + 33;
                    worker_->request_frame();
                }
            }
            return;
        }
        if (!input_.dispatch(packet, *screen_)) stop(L"Windows blocked remote input. Session stopped.", L"input");
    }

    void approve() {
        if (stopping_ || session_.phase() != Phase::asking) return;
        if (route_ && (!handoff_.has_ticket() || !require_managed())) return;
        screen_ = primary_screen();
        if (!screen_ || !local_desktop() || !session_.approve(GetTickCount64())) {
            stop(L"The primary monitor or local desktop is unavailable.", L"desktop");
            return;
        }
        show_prompt(false);
        if (!route_) {
            set_status(L"You allowed screen sharing and control. Connecting to Alex Morgan, an unverified 8 West Lab test name.");
        }
        wchar_t accepted[56];
        swprintf_s(accepted, L"accepted %u %u", screen_->width(), screen_->height());
        if (!web_->send(accepted)) stop(L"Lost the connection to the Frontera web view.");
    }

    void accept_lease(const Packet& lease) {
        const auto phase = session_.phase();
        if (phase != Phase::active && phase != Phase::granted) return;
        if (!screen_ || !local_desktop() || !screen_unchanged(*screen_)) {
            stop(L"The primary monitor or local desktop changed.", L"desktop");
            return;
        }
        if (route_) {
            if (!handoff_.has_ticket() || !require_managed()) return;
        } else if (worker_ && !require_banner()) return;
        const auto now = GetTickCount64();
        if (session_.expired(now)) {
            stop(L"The remote session lease ended.", L"lease");
            return;
        }
        if (!session_.lease(lease.first, lease.second, now)) return;
        if (worker_) {
            if (!worker_->renew(session_.deadline(), GetTickCount64())) stop(L"The remote session lease ended.", L"lease");
            return;
        }
        const auto confirm_indicator = [this] {
            if (managed_window_.opening() == managed::Opening::request && topmost_style(window_) != false) return false;
            if (!(route_ ? require_managed() : require_banner())) return false;
            if (session_.active(GetTickCount64())) return true;
            stop(L"The remote session lease ended.", L"lease");
            return false;
        };
        if (!presentation_.show_verified_banner(request_position(), [this] { return show_banner(); }, confirm_indicator)) {
            if (!stopping_) stop(L"The sharing indicator could not be displayed.", L"indicator");
            else if (IsWindow(window_)) finish_stop();
            return;
        }
        try {
            worker_ = std::make_unique<CaptureWorker>(window_, capture_event, *screen_, console_session_, session_.deadline());
            set_status(route_ ? sharing_label() : L"Sharing your primary monitor and allowing keyboard and mouse control.");
        } catch (...) {
            stop(L"The primary monitor capture could not start.", L"capture");
        }
    }

    void handle_capture() {
        if (!worker_) return;
        if (stopping_) {
            finish_stop();
            return;
        }
        std::vector<std::uint8_t> pixels;
        const auto result = worker_->take_result(pixels);
        if (result == CaptureWorker::Result::failure || worker_->finished()) {
            stop(L"The primary monitor capture ended.", L"capture");
        } else if (active() && frame_pending_) {
            bool sent = true;
            if (result == CaptureWorker::Result::pixels) sent = web_->send_frame(pixels);
            if (result == CaptureWorker::Result::idle) sent = web_->send(L"idle");
            if (result != CaptureWorker::Result::none) frame_pending_ = false;
            if (!sent) stop(L"The Frontera frame could not be delivered.", L"capture");
        }
        if (!pixels.empty()) SecureZeroMemory(pixels.data(), pixels.size());
    }

    void stop(const wchar_t* status, const wchar_t* error = nullptr) {
        if (stopping_) return;
        idle_stop_ = session_.phase() == Phase::waiting;
        stopping_ = true;
        if (route_) managed_stop_status_ = status;
        session_.stop();
        if (worker_) worker_->stop();
        handoff_.stop();
        if (link_) link_->stop();
        presentation_.stop(request_position());
        if (route_ && web_) web_->end_managed();
        frame_pending_ = false;
        set_status(route_ ? L"Ending the managed connection." : status);
        show_prompt(false);
        if (IsWindowVisible(banner_)) SetWindowTextW(banner_label_, L"Frontera | Ending the session");
        EnableWindow(stop_button_, FALSE);
        EnableWindow(banner_stop_, FALSE);
        if (error && web_) {
            wchar_t packet[40];
            swprintf_s(packet, L"error %s", error);
            web_->send(packet);
        }
        finish_stop();
    }

    void finish_stop() {
        if (presentation_.changing()) return;
        if (!worker_ || worker_->finished()) {
            worker_.reset();
            ShowWindow(banner_, SW_HIDE);
        }
        const bool released = input_.empty() || (desktop_available(console_session_) && input_.release());
        const auto now = GetTickCount64();
        const bool managed_completed = route_ && managed_window_.complete_stop(now, !worker_, released);
        if (worker_) return;
        if (!released) {
            set_status(L"Sharing stopped. To release held inputs, return to the shared desktop and focus a regular window.");
            if (!closing_ || now < closing_deadline_) return;
        }
        if (route_ ? managed_completed : released && !receipt_sent_) {
            receipt_sent_ = true;
            if (route_) {
                const auto outcome = std::wstring(managed_stop_status_) + L"\nNo screen is shared.";
                set_status(outcome.c_str());
            }
            if (web_) web_->send(L"stopped");
        }
        if (closing_ || presentation_.restore_failed() || (route_ && managed_window_.close_due(now))) DestroyWindow(window_);
    }

    void watchdog() {
        if (stopping_) {
            finish_stop();
            return;
        }
        const auto phase = session_.phase();
        if (route_ && phase != Phase::active) {
            if (!require_request_wait()) return;
            if (link_) {
                if (!require_managed()) return;
            } else if (!managed_visible()) {
                stop(L"Managed support needs a visible Stop on the unlocked local desktop.", L"managed");
                return;
            }
        }
        if (phase == Phase::waiting) return;
        if (session_.expired(GetTickCount64())) {
            stop(L"The Frontera session timed out.", L"lease");
        } else if (!local_desktop()) {
            stop(L"The local Windows desktop is unavailable.", L"desktop");
        } else if (phase == Phase::active) {
            active();
        }
    }

    LRESULT dispatch(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        switch (message) {
        case WM_COMMAND:
            if (HIWORD(wparam) != BN_CLICKED) break;
            if (LOWORD(wparam) == stop_id && reinterpret_cast<HWND>(lparam) == stop_button_) stop(L"Stopped locally.");
            if (!route_ && LOWORD(wparam) == accept_id && reinterpret_cast<HWND>(lparam) == accept_) approve();
            if (!route_ && LOWORD(wparam) == decline_id && reinterpret_cast<HWND>(lparam) == decline_ &&
                session_.phase() == Phase::asking) {
                web_->send(L"declined");
                stop(L"The local person declined the session.");
            }
            return 0;
        case WM_TIMER:
            if (wparam == watchdog_timer) watchdog();
            return 0;
        case capture_event:
            handle_capture();
            return 0;
        case session_pending:
            if (link_ && !stopping_ && !link_->dispatch([this](const managed::Command& command) {
                return handle_managed_command(command);
            })) stop(L"The managed session authorization ended.", L"managed");
            return 0;
        case session_ended:
            if (link_) stop(L"The managed session authorization ended.", L"managed");
            return 0;
        case close_faulted_view:
            if (web_) web_->close();
            return 0;
        case WM_GETMINMAXINFO: {
            auto& limits = *reinterpret_cast<MINMAXINFO*>(lparam);
            const auto dpi = GetDpiForWindow(window);
            limits.ptMinTrackSize = {MulDiv(510, dpi, 96), MulDiv(390, dpi, 96)};
            return 0;
        }
        case WM_SIZE:
            if (wparam == SIZE_MINIMIZED && (route_ || session_.phase() != Phase::waiting)) stop(L"Frontera was minimized.", L"indicator");
            if (web_) layout();
            return 0;
        case WM_SHOWWINDOW:
            if (!wparam && (route_ || session_.phase() != Phase::waiting)) stop(L"Frontera was hidden.", L"indicator");
            if (web_) layout();
            return 0;
        case WM_DPICHANGED: {
            if (route_ || session_.phase() != Phase::waiting) stop(L"The display configuration changed.", L"desktop");
            const auto& bounds = *reinterpret_cast<RECT*>(lparam);
            SetWindowPos(window, nullptr, bounds.left, bounds.top, bounds.right - bounds.left,
                         bounds.bottom - bounds.top, SWP_NOZORDER | SWP_NOACTIVATE);
            layout();
            return 0;
        }
        case WM_MOVE:
            if (web_) layout();
            return 0;
        case WM_DISPLAYCHANGE:
            if (route_ || session_.phase() != Phase::waiting) stop(L"The display configuration changed.", L"desktop");
            return 0;
        case WM_WTSSESSION_CHANGE:
            if ((route_ || session_.phase() != Phase::waiting) &&
                (wparam == WTS_SESSION_LOCK || wparam == WTS_CONSOLE_DISCONNECT || wparam == WTS_REMOTE_CONNECT ||
                 wparam == WTS_REMOTE_DISCONNECT || wparam == WTS_SESSION_LOGOFF)) {
                stop(L"The local Windows session locked or changed.", L"desktop");
            }
            return 0;
        case WM_POWERBROADCAST:
            if (wparam == PBT_APMSUSPEND && (route_ || session_.phase() != Phase::waiting)) stop(L"Windows is suspending.", L"desktop");
            return TRUE;
        case WM_QUERYENDSESSION:
            stop(L"Windows is closing the session.");
            return TRUE;
        case WM_CLOSE:
            closing_ = true;
            closing_deadline_ = GetTickCount64() + 1500;
            if (stopping_) finish_stop();
            else stop(L"Frontera is closing.");
            return 0;
        case WM_DESTROY:
            if (notifications_) WTSUnRegisterSessionNotification(window_);
            PostQuitMessage(0);
            return 0;
        default:
            break;
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    HINSTANCE instance_;
    const std::optional<managed::RoutePins> route_;
    managed::WindowLifetime managed_window_;
    managed::RequestPresentation presentation_;
    std::optional<managed::SessionLink> link_;
    managed::Handoff handoff_;
    HWND window_ = nullptr;
    HWND banner_ = nullptr;
    HWND banner_label_ = nullptr;
    HWND banner_stop_ = nullptr;
    HFONT banner_font_ = nullptr;
    unsigned banner_dpi_ = 0;
    int banner_label_width_ = 0;
    int banner_label_height_ = 0;
    HWND title_ = nullptr;
    HWND status_ = nullptr;
    HWND question_ = nullptr;
    HWND accept_ = nullptr;
    HWND decline_ = nullptr;
    HWND stop_button_ = nullptr;
    const wchar_t* managed_stop_status_ = nullptr;
    DWORD console_session_ = MAXDWORD;
    bool notifications_ = false;
    bool ready_ = false;
    bool stopping_ = false;
    bool idle_stop_ = false;
    bool receipt_sent_ = false;
    bool closing_ = false;
    bool frame_pending_ = false;
    bool main_stop_positioned_ = false;
    std::uint64_t closing_deadline_ = 0;
    std::uint64_t next_frame_ = 0;
    Session session_;
    HeldInput input_;
    std::optional<Screen> screen_;
    std::unique_ptr<WebSurface> web_;
    std::unique_ptr<CaptureWorker> worker_;
};

} // namespace
} // namespace frontera

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    if (!frontera::unelevated()) {
        MessageBoxW(nullptr, L"Open Frontera from your standard Windows session.", L"Frontera", MB_OK | MB_ICONERROR);
        return 16;
    }
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    std::optional<frontera::managed::RoutePins> route;
    auto opening = frontera::managed::Opening::manual;
    int arguments = 0;
    if (const auto argv = CommandLineToArgvW(GetCommandLineW(), &arguments)) {
        const auto launch = frontera::foreground::select_launch(arguments, argv);
        LocalFree(argv);
        if (launch == frontera::foreground::Launch::support) return frontera::run_support_status(instance);
        if (launch == frontera::foreground::Launch::refused) return 19;
        if (launch == frontera::foreground::Launch::managed || launch == frontera::foreground::Launch::request) {
            constexpr frontera::managed::RoutePins compiled{frontera::managed::compiled_origin, frontera::managed::compiled_relay};
            if (!compiled.configured()) {
                MessageBoxW(nullptr, L"Managed sessions are unavailable in this Frontera package. No screen is shared.",
                            L"Frontera", MB_OK | MB_ICONERROR);
                return 20;
            }
            route = compiled;
            if (launch == frontera::foreground::Launch::request) opening = frontera::managed::Opening::request;
        }
    } else {
        return 19;
    }
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return 17;

    int code = 0;
    {
        frontera::Host host(instance, route, opening);
        code = host.start(show);
        if (code == 0) {
            MSG message{};
            int wait_result = 0;
            while ((wait_result = GetMessageW(&message, nullptr, 0, 0)) > 0) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            code = wait_result == 0 ? static_cast<int>(message.wParam) : 18;
        } else {
            MessageBoxW(nullptr, L"Frontera could not start its visible Windows session.", L"Frontera", MB_OK | MB_ICONERROR);
        }
        if (!host.cleanup() && code == 0) code = 4;
    }
    CoUninitialize();
    return code;
}
