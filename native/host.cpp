#include "desktop.hpp"
#include "foreground.hpp"
#include "foreground_protocol.hpp"
#include "indicator.hpp"
#include "managed_host.hpp"
#include "managed_panel_win32.hpp"
#include "managed_stop.hpp"
#include "request_window.hpp"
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
constexpr auto panel_class = L"Frontera.ManagedPanel";
constexpr UINT capture_event = WM_APP + 1;
constexpr UINT close_faulted_view = WM_APP + 2;
constexpr UINT session_pending = WM_APP + 3;
constexpr UINT session_ended = WM_APP + 4;
constexpr UINT inline_drain = WM_APP + 5;
constexpr UINT_PTR watchdog_timer = 1;
constexpr int accept_id = 100;
constexpr int decline_id = 101;
constexpr int stop_id = 102;
constexpr int banner_label_id = 103;
constexpr int panel_title_id = 104;
constexpr int panel_toggle_id = 105;
constexpr int panel_viewport_id = 106;
constexpr int panel_status_id = 107;
constexpr DWORD banner_style = WS_POPUP | WS_BORDER | WS_CLIPCHILDREN;
constexpr DWORD banner_ex_style = WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE;
constexpr DWORD blocked_ex_styles = WS_EX_TRANSPARENT | WS_EX_LAYERED;
constexpr auto active_label = L"Frontera | 8 West IT 365\nSharing your primary monitor and allowing control";
constexpr auto stop_label = managed_panel::stop_caption;

struct EndNotice { const wchar_t* detail; const wchar_t* code; const wchar_t* panel; };

constexpr EndNotice worker_notice(CaptureEnd reason) {
    switch (reason) {
    case CaptureEnd::deadline: return {L"The capture worker lease expired.", L"worker-lease-expired", L"Capture timed out"};
    case CaptureEnd::desktop: return {L"The capture desktop became unavailable.", L"capture-desktop", L"Desktop lost"};
    case CaptureEnd::primary: return {L"The captured primary monitor changed.", L"capture-primary", L"Display changed"};
    case CaptureEnd::duplication_open: return {L"Windows could not start screen duplication.", L"dxgi-start", L"Capture failed"};
    case CaptureEnd::duplication_read: return {L"Windows screen duplication failed.", L"dxgi-read", L"Capture failed"};
    case CaptureEnd::delivery: return {L"The capture worker could not deliver a result.", L"worker-delivery", L"Connection ended"};
    default: return {L"The capture worker stopped.", L"worker-stopped", L"Capture ended"};
    }
}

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

using request_window::local_window;

bool indicator_control(HWND child, HWND parent, int id, std::wstring_view type, std::wstring_view text, HFONT font) {
    if (!local_window(child, type) || GetParent(child) != parent || GetDlgCtrlID(child) != id ||
        GetDlgItem(parent, id) != child || !IsWindowVisible(child) || !IsWindowEnabled(child)) return false;
    const auto style = GetWindowLongPtrW(child, GWL_STYLE);
    constexpr auto required = WS_CHILD | WS_VISIBLE;
    if ((style & required) != required || (style & (WS_DISABLED | WS_MINIMIZE)) ||
        (GetWindowLongPtrW(child, GWL_EXSTYLE) & (blocked_ex_styles | WS_EX_NOACTIVATE))) return false;
    const bool button = id == stop_id || id == panel_toggle_id;
    if (button ? (style & BS_TYPEMASK) != BS_PUSHBUTTON : (style & SS_TYPEMASK) != SS_LEFT) return false;
    wchar_t caption[128]{};
    return GetWindowTextW(child, caption, ARRAYSIZE(caption)) > 0 && std::wstring_view(caption) == text &&
           reinterpret_cast<HFONT>(SendMessageW(child, WM_GETFONT, 0, 0)) == font;
}

indicator::Rect indicator_rect(const RECT& rect) {
    return {rect.left, rect.top, rect.right, rect.bottom};
}

bool controls_unobscured(HWND banner, const indicator::Rect& stop, const indicator::Rect& label = {},
                         const indicator::Rect& toggle = {}) {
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
            const auto area = indicator_rect(other);
            return indicator::overlaps(label, area) || indicator::overlaps(stop, area) || indicator::overlaps(toggle, area);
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

// The managed scan reads only these two DWM attributes of another window. A failed read stays empty.
std::optional<indicator::Rect> dwm_frame(HWND window) {
    RECT visible{};
    if (FAILED(DwmGetWindowAttribute(window, DWMWA_EXTENDED_FRAME_BOUNDS, &visible, sizeof(visible)))) return std::nullopt;
    return indicator_rect(visible);
}

std::optional<bool> dwm_cloaked(HWND window) {
    DWORD cloaked = 0;
    if (FAILED(DwmGetWindowAttribute(window, DWMWA_CLOAKED, &cloaked, sizeof(cloaked)))) return std::nullopt;
    return cloaked != 0;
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
public:
    Host(HINSTANCE instance, std::optional<managed::RoutePins> route, managed::Opening opening)
        : instance_(instance), route_(route), managed_window_(opening, GetTickCount64()) {}
    ~Host() {
        if (banner_font_) DeleteObject(banner_font_);
        if (panel_font_) DeleteObject(panel_font_);
    }

    int start(int show) {
        WNDCLASSW main_class{};
        main_class.lpfnWndProc = main_proc;
        main_class.hInstance = instance_;
        main_class.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        main_class.hbrBackground = GetSysColorBrush(route_ ? COLOR_INFOBK : COLOR_BTNFACE);
        main_class.lpszClassName = route_ ? panel_class : host_class;
        if (!RegisterClassW(&main_class)) return 10;

        window_ = request_window::create_host(instance_, main_class.lpszClassName,
            route_ ? L"Frontera | Managed session" : L"Frontera | 8 West IT 365", route_.has_value(), this);
        if (!window_) return 11;

        if (route_ ? !make_panel_controls() : !make_controls() || !make_banner()) return 13;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &console_session_)) return 14;
        notifications_ = WTSRegisterSessionNotification(window_, NOTIFY_FOR_THIS_SESSION);
        if (!notifications_) return 15;
        if (!SetTimer(window_, watchdog_timer, 50, nullptr)) return 13;
        if (route_) {
            if (!desktop_available(console_session_)) {
                stop(managed::StopCause::desktop_unavailable, L"An unlocked local Windows desktop is required.", L"desktop",
                     L"Desktop unavailable");
                DestroyWindow(window_);
                return 0;
            }
            screen_ = primary_screen();
            if (!screen_ || !require_request_wait() || !change_panel(managed_panel::Stage::waiting, false, true)) {
                if (!stopping_) stop_indicator();
                if (IsWindow(window_)) DestroyWindow(window_);
                return 0;
            }
        } else {
            // A launch shortcut that requests minimization must not conceal the host.
            ShowWindow(window_, show == SW_SHOWMAXIMIZED ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL);
        }
        if (!may_start_web()) return 0;

        WebSurface::Events events{
            [this](Packet packet, managed::Ingress seen) { receive(packet, seen); },
            [this] { web_ready(); },
            [this] {
                stop(managed::StopCause::transport, L"The Frontera web view closed or became unavailable.",
                     route_ ? L"transport" : nullptr, L"Connection ended");
                PostMessageW(window_, close_faulted_view, 0, 0);
            },
            {}
        };
        // The view reads this as each managed message begins to arrive. It only reads the presentation.
        events.ingress = [this] { return presentation_.ingress(); };
        web_ = std::make_unique<WebSurface>(route_ ? panel_viewport_ : window_, bundled_ui(), std::move(events),
                                            false, 0, route_);

        layout();
        if (!may_start_web()) return 0;
        if (!web_->start()) {
            stop(managed::StopCause::transport,
                 L"The local Frontera web view could not start. Check the packaged UI and WebView2 Runtime.",
                 route_ ? L"transport" : nullptr, L"Connection unavailable");
        }
        return 0;
    }

    bool cleanup() {
        if (link_) link_->stop();
        presentation_.stop();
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

    const wchar_t* toggle_label() const { return managed_panel::toggle_caption(panel_collapsed_); }

    bool make_panel_controls() {
        using namespace managed_panel;
        const auto text = captions(panel_stage_);
        title_ = control(window_, L"STATIC", text.title, WS_VISIBLE | SS_LEFT, panel_title_id);
        status_ = control(window_, L"STATIC", text.status, WS_VISIBLE | SS_LEFT, panel_status_id);
        stop_button_ = control(window_, L"BUTTON", stop_label, WS_VISIBLE | BS_PUSHBUTTON, stop_id);
        panel_toggle_ = control(window_, L"BUTTON", toggle_label(), WS_VISIBLE | BS_PUSHBUTTON, panel_toggle_id);
        // A clipped child keeps the controller programmatically visible at nonempty bounds.
        // No part of the WebView can appear within the panel or cover its native controls.
        panel_viewport_ = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"STATIC", L"",
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            viewport_left, 0, viewport_width, viewport_height, window_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(panel_viewport_id)), instance_, nullptr);
        return title_ && status_ && stop_button_ && panel_toggle_ && panel_viewport_;
    }

    bool panel_work_area(RECT& work) const {
        MONITORINFO info{sizeof(info)};
        if (!screen_ || !GetMonitorInfoW(screen_->monitor, &info) || !(info.dwFlags & MONITORINFOF_PRIMARY) ||
            !EqualRect(&info.rcMonitor, &screen_->bounds) ||
            !indicator::contains(indicator_rect(info.rcMonitor), indicator_rect(info.rcWork))) return false;
        work = info.rcWork;
        return true;
    }

    bool place_panel(managed_panel::Stage stage, bool collapsed, bool first, managed_panel::Check& failure) {
        RECT work{};
        const auto dpi = GetDpiForWindow(window_);
        if (!dpi || !screen_ || MonitorFromWindow(window_, MONITOR_DEFAULTTONULL) != screen_->monitor ||
            GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(window_)) != DPI_AWARENESS_PER_MONITOR_AWARE ||
            !panel_work_area(work)) return false;
        if (!panel_font_) {
            panel_font_ = managed_panel::create_font(dpi);
            if (!panel_font_) return false;
            panel_dpi_ = dpi;
            for (const auto child : {title_, status_, stop_button_, panel_toggle_})
                SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(panel_font_), TRUE);
        }
        if (dpi != panel_dpi_) return false;
        const auto dc = GetDC(window_);
        if (!dc) return false;
        const auto plan = managed_panel::verified_layout(indicator_rect(work), dpi, collapsed, stage, dc, panel_font_);
        ReleaseDC(window_, dc);
        if (!plan) return false;
        const auto text = managed_panel::captions(stage);
        panel_collapsed_ = collapsed;
        panel_stage_ = stage;
        if (!SetWindowTextW(title_, text.title) || !SetWindowTextW(status_, text.status) ||
            !SetWindowTextW(panel_toggle_, toggle_label())) return false;

        const auto place = [](HWND window, const indicator::Rect& area, const indicator::Point& origin) {
            return SetWindowPos(window, nullptr, static_cast<int>(area.left - origin.x), static_cast<int>(area.top - origin.y),
                static_cast<int>(area.width()), static_cast<int>(area.height()), request_window::managed_move_flags) != FALSE;
        };
        const indicator::Point origin{plan->client.left, plan->client.top};
        if (!place(title_, plan->title, origin) || !place(status_, plan->status, origin) ||
            !place(panel_toggle_, plan->toggle, origin) || !place(stop_button_, plan->stop, origin) ||
            !place(window_, plan->window, {}) || stopping_) return false;
        if (first && !SetWindowPos(window_, nullptr, 0, 0, 0, 0, request_window::managed_show_flags)) return false;
        panel_layout_ = plan;
        panel_work_ = work;
        if (web_) layout();
        if (stopping_) return false;
        // A visibility failure is inspected once more inside this placement. A structural one is final.
        failure = panel_check();
        return failure == managed_panel::Check::clear ||
               (managed_panel::occluded(failure) && presentation_.repair([&] { return reinspect_panel(failure); }));
    }

    // One fresh inspection of the placed panel. Structure is checked first. Both center hits and the
    // scan of the windows above always run, so each result is complete.
    managed_panel::Check panel_check() const {
        using managed_panel::Check;
        if (!panel_layout_ || !screen_ || !request_window::panel_identity(window_, panel_class, this) ||
            !visible_window(window_) || GetDpiForWindow(window_) != panel_dpi_ ||
            MonitorFromWindow(window_, MONITOR_DEFAULTTONULL) != screen_->monitor) return Check::structural;
        managed_panel::Layout actual{};
        const auto bounds = [](HWND window, indicator::Rect& result) {
            RECT rect{};
            if (!GetWindowRect(window, &rect)) return false;
            result = indicator_rect(rect);
            return true;
        };
        RECT client{};
        if (!GetClientRect(window_, &client) || !bounds(window_, actual.window) ||
            !bounds(title_, actual.title) || !bounds(status_, actual.status) || !bounds(stop_button_, actual.stop) ||
            !bounds(panel_toggle_, actual.toggle) || !bounds(panel_viewport_, actual.viewport)) return Check::structural;
        POINT origin{client.left, client.top};
        POINT end{client.right, client.bottom};
        if (!ClientToScreen(window_, &origin) || !ClientToScreen(window_, &end)) return Check::structural;
        actual.client = {origin.x, origin.y, end.x, end.y};
        const auto hit = [](HWND window, const indicator::Rect& rect) {
            const auto middle = indicator::center(rect);
            return WindowFromPoint({static_cast<LONG>(middle.x), static_cast<LONG>(middle.y)}) == window;
        };
        constexpr auto viewport_style = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
        const bool viewport = local_window(panel_viewport_, L"Static") && GetParent(panel_viewport_) == window_ &&
            GetDlgCtrlID(panel_viewport_) == panel_viewport_id && GetDlgItem(window_, panel_viewport_id) == panel_viewport_ &&
            IsWindowVisible(panel_viewport_) && (GetWindowLongPtrW(panel_viewport_, GWL_STYLE) & viewport_style) == viewport_style;
        const indicator::Rect text{actual.title.left, actual.title.top, actual.status.right, actual.status.bottom};
        const auto captions = managed_panel::captions(panel_stage_);
        managed_panel::Presence presence{
            true,
            indicator_control(title_, window_, panel_title_id, L"Static", captions.title, panel_font_),
            indicator_control(status_, window_, panel_status_id, L"Static", captions.status, panel_font_),
            indicator_control(panel_toggle_, window_, panel_toggle_id, L"Button", toggle_label(), panel_font_),
            indicator_control(stop_button_, window_, stop_id, L"Button", stop_label, panel_font_),
            viewport, hit(stop_button_, actual.stop), hit(panel_toggle_, actual.toggle), false,
        };
        const auto scan = managed_panel::scan_windows_above(window_, {text, actual.toggle, actual.stop}, dwm_frame, dwm_cloaked);
        presence.unobscured = scan == managed_panel::Scan::clear;
        return managed_panel::classify(*panel_layout_, actual, presence, scan);
    }

    // A visibility failure stops as an occlusion. Anything else, including a failed repair that turned
    // structural, stops as an unusable panel.
    void stop_indicator(managed_panel::Check check = managed_panel::Check::structural) {
        stop(managed_panel::occluded(check) ? managed::StopCause::indicator_occluded : managed::StopCause::indicator_unusable,
             L"The visible Frontera Stop became unavailable.", L"indicator", L"Stop unavailable");
    }

    void stop_desktop() {
        stop(managed::StopCause::desktop_unavailable, L"The local Windows desktop is unavailable.", L"desktop",
             L"Desktop unavailable");
    }

    void stop_display() {
        stop(managed::StopCause::display_changed, L"The primary monitor changed.", L"primary-screen", L"Display changed");
    }

    // The ground of a repair, read afresh: the desktop, the primary monitor with its bounds, and the work
    // area that the panel was placed in, which place_panel records for both the first placement and every
    // update. A lost desktop or display stops here with its own cause and is never repaired. A work area
    // that only changed stops nothing here, but a repair cannot recover on it.
    bool placed_ground() {
        if (stopping_) return false;
        if (!desktop_available(console_session_)) {
            stop_desktop();
            return false;
        }
        RECT work{};
        if (!panel_work_area(work)) {
            stop_display();
            return false;
        }
        return EqualRect(&work, &panel_work_) != FALSE;
    }

    // Runs inside the placement transaction after a visibility failure, with access suspended: exactly
    // one complete, fresh inspection, on the ground read directly before and after it. Only a clear
    // result there, with no stop, recovers. Nothing is raised, moved or retried.
    bool reinspect_panel(managed_panel::Check& failure) {
        return managed_panel::recover(failure, [this] { return placed_ground(); }, [this] { return panel_check(); },
                                      [this] { return stopping_; });
    }

    // A visibility failure outside placement is inspected once more in its own update, so access stays
    // suspended until it returns. What it deferred settles afterward, as after any placement.
    bool repair_panel(managed_panel::Check found) {
        auto failure = found;
        const bool ok = presentation_.repair([&] { return reinspect_panel(failure); });
        return settle_panel(ok, failure);
    }

    bool change_panel(managed_panel::Stage stage, bool collapsed, bool first = false) {
        auto failure = managed_panel::Check::structural;
        const auto verify = [&] { return place_panel(stage, collapsed, first, failure); };
        const bool ok = first ? presentation_.present(verify) : presentation_.update(verify);
        return settle_panel(ok, failure);
    }

    // Ends one placement transaction. A failure stops with the cause of the last inspection, and a stop
    // that began inside can finish now.
    bool settle_panel(bool ok, managed_panel::Check failure) {
        if (!ok && !stopping_) stop_indicator(failure);
        if (stopping_ && IsWindow(window_)) finish_stop();
        if (!ok) return false;
        if (capture_deferred_) {
            capture_deferred_ = false;
            if (!PostMessageW(window_, capture_event, 0, 0)) {
                stop(managed::StopCause::worker_delivery, L"The capture result could not be delivered.", L"worker-delivery",
                     L"Connection ended");
                return false;
            }
        }
        return settle_inline();
    }

    // A placement was verified, or a packet was handled to its end. Unless an outer one is still
    // running, an owed release completes here, before any other input. The rest drains from a
    // clean stack, and a drain that cannot be posted ends the session.
    bool settle_inline() {
        inline_.settle(presentation_.changing(), [this] { release_inputs(); });
        if (!stopping_ && inline_.pending() && !PostMessageW(window_, inline_drain, 0, 0)) {
            stop(managed::StopCause::input, L"Remote input could not be handled safely.", L"input", L"Connection ended");
        }
        return !stopping_;
    }

    bool require_managed_panel() {
        if (stopping_ || !presentation_.may_start()) return false;
        if (!desktop_available(console_session_)) {
            stop_desktop();
            return false;
        }
        RECT work{};
        if (!panel_work_area(work)) {
            stop_display();
            return false;
        }
        const auto check = panel_check();
        if (check == managed_panel::Check::clear)
            return !stopping_ && (EqualRect(&work, &panel_work_) || change_panel(panel_stage_, panel_collapsed_));
        // A visibility failure is inspected once more before it ends access. A structural one is final.
        if (!managed_panel::occluded(check)) {
            stop_indicator(check);
            return false;
        }
        // The repair reads the work area again and recovers only on the one the panel was placed in. The
        // reading above is older, so it cannot move the panel after the repair or let it pass.
        return repair_panel(check);
    }

    void collapse_panel(bool collapsed) {
        if (!require_managed_panel() || panel_collapsed_ == collapsed) return;
        change_panel(panel_stage_, collapsed);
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

    bool show_banner() {
        RECT work{};
        const auto caption = active_label;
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
        const bool label_ready = owned && indicator_control(banner_label_, banner_, banner_label_id, L"Static", active_label, banner_font_);
        const bool stop_ready = label_ready && indicator_control(banner_stop_, banner_, stop_id, L"Button", stop_label, banner_font_);
        const auto middle = indicator::center(area.stop);
        const bool hit = stop_ready && WindowFromPoint({static_cast<LONG>(middle.x), static_cast<LONG>(middle.y)}) == banner_stop_;
        return indicator::usable(area, {
            true, owned, label_ready, stop_ready, hit, hit && controls_unobscured(banner_, area.stop, area.label),
        });
    }

    void layout() {
        if (route_) {
            if (web_) web_->layout({0, 0, managed_panel::viewport_width, managed_panel::viewport_height},
                                   !idle_stop_ && IsWindowVisible(panel_viewport_));
            return;
        }
        RECT client{};
        GetClientRect(window_, &client);
        const int dpi = static_cast<int>(GetDpiForWindow(window_));
        const auto scale = [dpi](int value) { return MulDiv(value, dpi, 96); };
        const int width = std::max<int>(0, client.right - scale(28));
        if (title_) {
            MoveWindow(title_, scale(14), scale(10), width, scale(22), TRUE);
            MoveWindow(status_, scale(14), scale(32), std::max(0, width - scale(94)), scale(40), TRUE);
            MoveWindow(stop_button_, std::max(scale(14), static_cast<int>(client.right) - scale(88)),
                       scale(26), scale(74), scale(30), TRUE);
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

    void stop_link() {
        stop(managed::StopCause::link_ended, L"The local managed authorization ended.", L"authorization-link", L"Access ended");
    }

    // A page that is absent or no longer current is a transport failure. A current page whose controller
    // stopped rendering is a visibility loss.
    bool require_view(const wchar_t* panel_outcome) {
        return managed::require_view([this] { return stopping_; }, [this] { return web_ && web_->current(); },
            [this] { return web_->managed_rendering(); }, [&](managed::StopCause loss) {
                stop(loss, L"The embedded managed connection became unavailable.", L"transport", panel_outcome);
            });
    }

    bool require_managed() {
        if (!require_managed_panel()) return false;
        if (!link_ || !link_->current()) {
            stop_link();
            return false;
        }
        if (!require_view(L"Connection ended")) return false;
        if (!link_->current()) {
            stop_link();
            return false;
        }
        return !stopping_;
    }

    bool require_request_wait() {
        if (!managed_window_.begin_expired(handoff_.has_ticket(), GetTickCount64())) return true;
        stop(managed::StopCause::request_expired, L"The managed request timed out while waiting for authorization.",
             L"request-timeout", L"Request timed out");
        return false;
    }

    bool may_start_web() {
        return !stopping_ && (!route_ || presentation_.may_start()) && require_request_wait();
    }

    void web_ready() {
        if (!may_start_web()) return;
        ready_ = true;
        if (!route_) {
            set_status(L"Ready. No screen is shared.");
            EnableWindow(stop_button_, TRUE);
            return;
        }
        if (!require_managed_panel() || !require_view(L"Connection unavailable")) return;
        if (!may_start_web()) return;
        try {
            link_.emplace();
            if (link_->start(window_, session_pending, session_ended, managed_window_.opening())) return;
        } catch (...) {
            // A failed local link cannot grant capture or input.
        }
        stop_link();
    }

    bool handle_managed_command(const managed::Command& command) {
        if (!require_managed()) return false;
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
            const auto stage = *command.role == managed::Role::staff
                ? managed_panel::Stage::staff_setup : managed_panel::Stage::assigned_setup;
            if (!change_panel(stage, panel_collapsed_)) {
                SecureZeroMemory(packet.data(), packet.size() * sizeof(wchar_t));
                return false;
            }
            // The placement above and the page check inside this post can outlast the link, so
            // access is read again directly before the ticket.
            auto latest = managed::Access::live;
            const auto permitted = [&] {
                latest = ticket_access();
                return latest == managed::Access::live;
            };
            // A Stop can run inside this post. It revokes access at once, but its notice and
            // cleanup wait here until the outcome is known.
            const bool sent = stop_order_.post_ticket([&] { return web_->send_managed_begin(packet.c_str(), permitted); });
            SecureZeroMemory(packet.data(), packet.size() * sizeof(wchar_t));
            if (stopping_) {
                finish_stop();
            } else if (!sent) {
                stop_access(latest);
                stop(managed::StopCause::handoff_failed, L"The managed connection could not start.", L"transport",
                     L"Connection unavailable");
            }
            return sent && !stopping_;
        }
        }
        return false;
    }

    // Serves the link's waiting command under the link's own deadlines.
    void serve_link() {
        if (link_ && !stopping_ && !link_->dispatch([this](const managed::Command& command) {
            return handle_managed_command(command);
        })) stop_link();
    }

    bool require_banner() {
        if (stopping_) return false;
        if (banner_usable()) return !stopping_;
        stop(L"Session stopped. The sharing indicator or its Stop button became unavailable.", L"indicator");
        return false;
    }

    // The next three read access at this moment. They call neither WebView2 nor anything else that can
    // run a callback, so the caller can post or inject directly after them. current() on the link
    // does not take its lock, so this is also safe while the link dispatches a command.
    managed::Access ticket_access() const {
        return managed::ticket_access(stopping_ || presentation_.changing(),
            [this] { return desktop_available(console_session_); }, [this] { return link_ && link_->current(); });
    }

    // A worker that a callback finished is never touched.
    managed::Access media_access(const CaptureWorker* worker) {
        return managed::managed_access(stopping_ || presentation_.changing(), worker, worker_.get(), session_,
            GetTickCount64(), [this] { return desktop_available(console_session_); },
            [this] { return link_ && link_->current(); });
    }

    // An idle that began with `worker` needs that worker's whole access. One that began without any needs the ticket.
    managed::Access idle_access(const CaptureWorker* worker) {
        return managed::idle_access(stopping_ || presentation_.changing(), worker, worker_.get(), session_,
            GetTickCount64(), [this] { return desktop_available(console_session_); },
            [this] { return link_ && link_->current(); });
    }

    // Stops with the cause of the access that was lost, if any was. A stop that already began keeps
    // its first cause, and its worker may be gone.
    void stop_access(managed::Access lost) {
        using managed::Access;
        if (stopping_) return;
        switch (lost) {
        case Access::worker_ended:
            stop_worker(worker_->terminal_reason());
            break;
        case Access::session_expired:
            stop(managed::StopCause::session_expired, L"The remote session lease expired.", L"session-lease-expired",
                 L"Session timed out");
            break;
        case Access::worker_expired:
            stop_worker(CaptureEnd::deadline);
            break;
        case Access::desktop_lost:
            stop_desktop();
            break;
        case Access::link_ended:
            stop_link();
            break;
        case Access::live:
        case Access::gone:
            break;
        }
    }

    bool managed_live(const CaptureWorker* worker) {
        const auto latest = media_access(worker);
        stop_access(latest);
        return latest == managed::Access::live;
    }

    // Callers use input or pixels directly after this returns true. A managed panel or WebView
    // check can run callbacks, so every other fact is read again after it.
    bool active() {
        if (stopping_ || presentation_.changing() || session_.phase() != Phase::active || !worker_) return false;
        if (route_) {
            const auto* worker = worker_.get();
            // A repair inside these checks suspended access. What waited on them is dropped, never replayed.
            const auto repairs = presentation_.repairs();
            return managed::valid_through([&] { return managed_live(worker); }, [this] { return require_managed(); }) &&
                   repairs == presentation_.repairs();
        }
        const auto now = GetTickCount64();
        if (!session_.active(now) || !worker_->permitted(now) || !screen_ || !screen_unchanged(*screen_) || !local_desktop()) {
            stop(L"Session stopped. The lease or local screen became unavailable.", L"session-ended");
            return false;
        }
        return require_banner();
    }

    void stop_worker(CaptureEnd reason) {
        const auto notice = worker_notice(reason);
        stop(managed::capture_cause(reason), notice.detail, notice.code, notice.panel);
    }

    managed::Release release_held_input() {
        return release_guard_.release(input_, [this] { return desktop_available(console_session_); });
    }

    // Cleanup waits for every managed frame on the stack, which can be inside a slow WebView2 call. Held
    // input does not wait with it. The stop tries to release it once, before its own window calls, and each
    // watchdog tick retries what is still owed. This finishes nothing: cleanup still has to find it settled.
    void release_during_frame() {
        if (frame_flight_.active()) release_held_input();
    }

    // Releasing held input is cleanup. It never depends on the session still being live. Input that
    // cannot be released here stays owed, and the stop withholds its receipt until it is released.
    void release_inputs() {
        switch (release_held_input()) {
        case managed::Release::settled:
        case managed::Release::busy: // The injection on the stack completes this release.
            break;
        case managed::Release::desktop_lost:
            stop_desktop();
            break;
        case managed::Release::blocked:
            stop(managed::StopCause::input, L"Windows blocked release of a remote input.", L"input");
            break;
        }
    }

    // A managed idle answers the page's one outstanding frame demand. The view's own check can run a Stop,
    // outlast the link, or end the session's lease or worker, so the page and access are read after it,
    // directly before the post, and the demand's claim ends there. The worker this idle began with is
    // kept by identity only, and holds the idle to its whole access. `latest` keeps what was read.
    bool post_idle(managed::Access& latest) {
        if (!route_) return web_->send(L"idle");
        const auto* worker = worker_.get();
        return web_->send_managed_idle([&] {
            latest = idle_access(worker);
            if (latest != managed::Access::live) return false;
            inline_.answer_frame();
            return true;
        });
    }

    void send_idle() {
        auto latest = managed::Access::live;
        if (post_idle(latest)) return;
        stop_access(latest);
        stop(managed::StopCause::transport, L"Lost the connection to the Frontera web view.",
             route_ ? L"transport" : nullptr, L"Connection ended");
    }

    // Whether a managed page message began to arrive during a repair, or before one that began since.
    // Only the presentation is read.
    bool stale(const managed::Ingress& seen) const { return route_ && presentation_.stale(seen); }

    // The page keeps one frame demand outstanding. Answer every demand, with idle when
    // capture is not live, so the page cannot wait indefinitely. A stale managed demand is
    // answered with idle once while the session is still live, never with a fresh capture.
    // A managed demand arrives here claimed, and a capture keeps that claim until it is answered.
    void serve_frame(const managed::Ingress& seen) {
        if (frame_pending_) return;
        const bool live = active();
        if (stopping_) return;
        if (!live || stale(seen)) {
            send_idle();
            return;
        }
        const auto now = GetTickCount64();
        if (now < next_frame_) {
            send_idle();
        } else {
            frame_pending_ = true;
            frame_repairs_ = presentation_.repairs();
            next_frame_ = now + 33;
            worker_->request_frame();
        }
    }

    void drain_inline() {
        const auto drain = inline_.take(presentation_.changing());
        if (!drain || stopping_) return;
        inline_.run([&] {
            if (drain->release) release_inputs();
            if (drain->link) serve_link();
            if (drain->consent) handle_packet(Packet{PacketType::consent}, GetTickCount64(), presentation_.ingress());
            if (drain->lease && !stopping_) accept_lease(*drain->lease);
            // The work above can repair the panel, which makes the demand stale. A repeat meanwhile was
            // ignored, because the demand stays claimed until its answer begins.
            if (drain->frame && !stopping_) serve_frame(*drain->frame);
        }, [this] { release_inputs(); });
        settle_inline();
    }

    // `seen` is what the view read as this message began to arrive, before its own WebView2 calls.
    void receive(const Packet& packet, const managed::Ingress& seen) {
        if (stopping_) return;
        const auto received = GetTickCount64();
        // Placement, or the checks for another managed packet, can deliver WebView messages inline.
        // Only Stop is handled there. Everything else is dropped, or settled when that call returns.
        if (inline_.busy(presentation_.changing()) && inline_.admit(packet, received, seen) != managed::Inline::handle) return;
        if (packet.type == PacketType::stop) {
            stop(managed::StopCause::page_stop, route_ && !worker_ ? L"Connection cancelled locally." : L"Session stopped.",
                 nullptr, L"Connection ended");
            return;
        }
        if (!ready_) return;
        if (!route_) {
            handle_packet(packet, received, seen);
            return;
        }
        inline_.run([&] { handle_packet(packet, received, seen); }, [this] { release_inputs(); });
        settle_inline();
    }

    void handle_packet(const Packet& packet, std::uint64_t received, const managed::Ingress& seen) {
        if (stopping_) return;
        if (packet.type == PacketType::release) {
            release_inputs();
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
            accept_lease(managed::received_lease(packet, received));
            return;
        }
        if (packet.type == PacketType::frame) {
            // A managed demand is served only when it claims the page's one outstanding demand.
            if (!route_ || inline_.claim_frame(seen)) serve_frame(seen);
            return;
        }
        if (stale(seen) || !active()) {
            // Remote input is never queued or replayed, and stale input is never injected. An up that
            // cannot be injected releases all held input.
            if (!stopping_ && managed::releases_input(packet)) release_inputs();
            return;
        }
        // A release that a callback asks for inside this injection follows it directly.
        if (!release_guard_.inject([&] { return input_.dispatch(packet, *screen_); }, [this] { release_inputs(); })) {
            stop(managed::StopCause::input, L"Windows blocked remote input. Session stopped.", L"input");
        }
    }

    void approve() {
        if (stopping_ || session_.phase() != Phase::asking) return;
        if (route_ && (!handoff_.has_ticket() || !require_managed())) return;
        if (!route_) screen_ = primary_screen();
        const bool has_desktop = screen_ && local_desktop();
        if (!has_desktop || !session_.approve(GetTickCount64())) {
            stop(has_desktop ? managed::StopCause::session_expired : managed::StopCause::desktop_unavailable,
                 L"The primary monitor or local desktop is unavailable.", L"desktop");
            return;
        }
        show_prompt(false);
        if (!route_) {
            set_status(L"You allowed screen sharing and control. Connecting to Alex Morgan, an unverified 8 West Lab test name.");
        }
        wchar_t accepted[56];
        swprintf_s(accepted, L"accepted %u %u", screen_->width(), screen_->height());
        if (!web_->send(accepted)) {
            stop(managed::StopCause::transport, L"Lost the connection to the Frontera web view.",
                 route_ ? L"transport" : nullptr, L"Connection ended");
        }
    }

    void accept_lease(const managed::LeaseGrant& lease) {
        const auto phase = session_.phase();
        if (phase != Phase::active && phase != Phase::granted) return;
        if (!route_ && (!screen_ || !local_desktop() || !screen_unchanged(*screen_))) {
            stop(L"The primary monitor or local desktop changed.", L"desktop");
            return;
        }
        if (route_) {
            if (worker_ && worker_->terminal_reason() != CaptureEnd::none) {
                stop_worker(worker_->terminal_reason());
                return;
            }
            if (!handoff_.has_ticket() || !require_managed()) return;
        } else if (worker_ && !require_banner()) return;
        const auto now = GetTickCount64();
        const auto lease_error = route_ ? L"session-lease-expired" : L"lease";
        // A managed lease is applied after the checks above, but only until its receipt deadline.
        const bool leased = route_ ? session_.lease_until(lease.sequence, lease.deadline, now)
                                   : session_.lease(lease.sequence, lease.ttl, now);
        if (session_.phase() == Phase::stopped) {
            stop(managed::StopCause::session_expired, L"The remote session lease ended.", lease_error, L"Session timed out");
            return;
        }
        if (!leased) return;
        if (worker_) {
            if (!worker_->renew(session_.deadline(), GetTickCount64())) {
                if (route_) stop_worker(CaptureEnd::deadline);
                else stop(L"The remote session lease ended.", L"lease");
            }
            return;
        }
        if (route_) {
            const auto stage = handoff_.role() == managed::Role::staff
                ? managed_panel::Stage::staff_sharing : managed_panel::Stage::assigned_sharing;
            if (!change_panel(stage, panel_collapsed_) || !require_managed()) return;
        } else if (!show_banner() || !require_banner()) {
            if (!stopping_) stop(L"The sharing indicator could not be displayed.", L"indicator");
            return;
        }
        if (!session_.active(GetTickCount64())) {
            stop(managed::StopCause::session_expired, L"The remote session lease ended.", lease_error, L"Session timed out");
            return;
        }
        try {
            worker_ = std::make_unique<CaptureWorker>(window_, capture_event, *screen_, console_session_, session_.deadline());
            if (!route_) set_status(L"Sharing your primary monitor and allowing keyboard and mouse control.");
        } catch (...) {
            stop(managed::StopCause::worker_start, L"The primary monitor capture could not start.",
                 route_ ? L"worker-start" : L"capture", L"Capture failed");
        }
    }

    void handle_capture() {
        if (!worker_) return;
        if (presentation_.changing()) {
            capture_deferred_ = true;
            return;
        }
        if (stopping_) {
            finish_stop();
            return;
        }
        if (!route_) {
            deliver_capture();
            return;
        }
        // A stop that begins inside this delivery ends access and tries to release held input at once. Its
        // notice, cleanup and receipt wait until the shared buffer is released and the pixels are wiped.
        frame_flight_.run([this] { deliver_capture(); }, [this] {
            if (stopping_) finish_stop();
        });
    }

    void deliver_capture() {
        std::vector<std::uint8_t> pixels;
        const auto result = worker_->take_result(pixels);
        if (result == CaptureWorker::Result::failure || worker_->finished()) {
            if (route_) stop_worker(worker_->terminal_reason());
            else stop(L"The primary monitor capture ended.", L"capture");
        } else if (frame_pending_ && result != CaptureWorker::Result::none) {
            // Answer the page's one outstanding demand. Pixels go out only while access is live. Managed
            // access is read again after the frame's own WebView2 calls, and once more after the copy.
            // A managed frame that is refused there stops the session inside the send: after its copy
            // is wiped and before its buffer is released, because that release can run a click or
            // WM_CLOSE. The call after the send then changes nothing. An attended frame stops only there.
            // A panel repair since the frame was requested refuses only its pixels. Any copy is wiped,
            // the buffer is released, and then idle answers the demand. That alone stops nothing.
            const auto* worker = worker_.get();
            const auto requested = frame_repairs_;
            const auto unrepaired = [&] { return requested == presentation_.repairs(); };
            const bool live = active() && unrepaired();
            if (!stopping_) {
                frame_pending_ = false;
                const bool send_pixels = live && result == CaptureWorker::Result::pixels;
                auto latest = managed::Access::live;
                bool repaired = false;
                const auto permitted = [&] {
                    if (route_) latest = media_access(worker);
                    repaired = !unrepaired();
                    return latest == managed::Access::live && !repaired;
                };
                // Only the post itself ends the claim, not either check above, so refused pixels keep it until
                // idle or a stop. A demand that arrives inside the post is the page's next one.
                const auto posting = [&] {
                    if (route_) inline_.answer_frame();
                };
                const auto refused = [&] {
                    if (repaired && latest == managed::Access::live) return;
                    stop_access(latest);
                    stop(send_pixels ? managed::StopCause::media : managed::StopCause::transport,
                         L"The Frontera frame could not be delivered.", route_ ? L"transport" : L"capture", L"Connection ended");
                };
                // A refused frame keeps the demand claimed until the idle below answers it.
                if (!(send_pixels ? web_->send_frame(pixels, permitted, refused, posting) : post_idle(latest))) refused();
                if (repaired && latest == managed::Access::live && !stopping_) send_idle();
            }
        }
        if (!pixels.empty()) SecureZeroMemory(pixels.data(), pixels.size());
    }

    // Publish the first cause on this panel. The stop tries once and each watchdog tick retries a
    // failed write, within a limit. The outcome never delays or changes the stop.
    void publish_cause() {
        if (route_) managed_panel::publish_stop(window_, panel_class, this, first_cause_, publication_);
    }

    void stop(const wchar_t* status, const wchar_t* error = nullptr, const wchar_t* panel_outcome = L"Session ended") {
        stop(managed::StopCause::unknown, status, error, panel_outcome);
    }

    void stop(managed::StopCause cause, const wchar_t* status, const wchar_t* error = nullptr,
              const wchar_t* panel_outcome = L"Session ended") {
        if (stopping_) return;
        if (route_ && worker_) {
            const auto first = worker_->terminal_reason();
            if (first != CaptureEnd::none && first != CaptureEnd::stopped) {
                const auto notice = worker_notice(first);
                status = notice.detail;
                error = notice.code;
                panel_outcome = notice.panel;
                cause = managed::capture_cause(first);
            }
        }
        // All access ends here, before any call that can run a callback.
        const auto stopped_at = GetTickCount64();
        idle_stop_ = session_.phase() == Phase::waiting;
        stopping_ = true;
        session_.stop();
        inline_.clear();
        frame_pending_ = false;
        if (worker_) worker_->stop();
        handoff_.stop();
        if (link_) link_->stop();
        presentation_.stop();
        if (route_ && web_) web_->end_managed();

        stop_error_ = error;
        if (route_) {
            managed_stop_status_ = panel_outcome;
            first_cause_.record(cause, stopped_at);
            publish_cause();
        }
        release_during_frame();
        // These calls can run a timer, a worker result or WM_CLOSE, which must not finish the stop early.
        stop_order_.begin([&] {
            set_status(route_ ? L"Ending connection" : status);
            show_prompt(false);
            if (IsWindowVisible(banner_)) SetWindowTextW(banner_label_, L"Frontera | Ending the session");
            EnableWindow(stop_button_, FALSE);
            if (panel_toggle_) EnableWindow(panel_toggle_, FALSE);
            EnableWindow(banner_stop_, FALSE);
        });
        finish_stop();
    }

    // Any callback can reach this. One notice is attempted before any cleanup, and neither starts
    // inside an earlier step of the same stop or while a ticket post or a managed frame is still running.
    void finish_stop() {
        if (frame_flight_.active()) return;
        stop_order_.settle([this](bool ticket_delivered) { notify_stop(ticket_delivered); }, [this] { complete_stop(); });
    }

    // After a delivered ticket, the panel's own Stop asks the page for its requested stop. Any other
    // cause sends its error code, if it has one. "stopped" still waits for cleanup.
    void notify_stop(bool ticket_delivered) {
        if (!web_) return;
        if (first_cause_.cause() && managed::sends_local_stop_intent(*first_cause_.cause(), ticket_delivered)) {
            web_->send(managed::local_stop_intent);
        } else if (stop_error_) {
            wchar_t packet[40];
            swprintf_s(packet, L"error %s", stop_error_);
            web_->send(packet);
        }
    }

    void complete_stop() {
        if (presentation_.changing()) return;
        if (!worker_ || worker_->finished()) {
            worker_.reset();
            if (banner_) ShowWindow(banner_, SW_HIDE);
        }
        const auto release = release_held_input();
        // An injection that is still on the stack is neither released nor refused. The next tick asks again.
        if (release == managed::Release::busy) return;
        const bool released = release == managed::Release::settled;
        const auto now = GetTickCount64();
        const bool managed_completed = route_ && managed_window_.complete_stop(now, !worker_, released);
        if (worker_) return;
        if (!released) {
            set_status(route_ ? L"Release pending" :
                L"Sharing stopped. To release held inputs, return to the shared desktop and focus a regular window.");
            if (!closing_ || now < closing_deadline_) return;
        }
        if (route_ ? managed_completed : released && !receipt_sent_) {
            receipt_sent_ = true;
            if (route_) set_status(managed_stop_status_);
            if (web_) web_->send(L"stopped");
        }
        if (closing_ || (route_ && managed_window_.close_due(now))) DestroyWindow(window_);
    }

    void watchdog() {
        if (stopping_) {
            publish_cause();
            release_during_frame();
            finish_stop();
            return;
        }
        const auto phase = session_.phase();
        if (route_) {
            if (phase == Phase::active) {
                active();
                return;
            }
            if (!require_request_wait()) return;
            if (link_) {
                if (!require_managed()) return;
            } else if (!require_managed_panel()) return;
        }
        if (phase == Phase::waiting) return;
        if (session_.expired(GetTickCount64())) {
            stop(managed::StopCause::session_expired, L"The Frontera session timed out.",
                 route_ ? L"session-lease-expired" : L"lease", L"Session timed out");
        } else if (!local_desktop()) {
            stop(managed::StopCause::desktop_unavailable, L"The local Windows desktop is unavailable.", L"desktop");
        } else if (phase == Phase::active) {
            active();
        }
    }

    LRESULT dispatch(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        switch (message) {
        case WM_COMMAND:
            if (HIWORD(wparam) != BN_CLICKED) break;
            if (LOWORD(wparam) == stop_id && reinterpret_cast<HWND>(lparam) == stop_button_)
                stop(managed::StopCause::local_stop, L"Stopped locally.", nullptr, L"Stopped locally");
            if (route_ && LOWORD(wparam) == panel_toggle_id && reinterpret_cast<HWND>(lparam) == panel_toggle_)
                collapse_panel(!panel_collapsed_);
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
            // During placement only this notification waits. The link keeps its command and deadlines,
            // and its end or a Stop is never deferred.
            if (!stopping_ && !inline_.defer_link(presentation_.changing())) serve_link();
            return 0;
        case session_ended:
            if (link_) stop_link();
            return 0;
        case inline_drain:
            drain_inline();
            return 0;
        case close_faulted_view:
            if (web_) web_->close();
            return 0;
        case WM_GETMINMAXINFO: {
            if (route_) break;
            auto& limits = *reinterpret_cast<MINMAXINFO*>(lparam);
            const auto dpi = GetDpiForWindow(window);
            limits.ptMinTrackSize = {MulDiv(510, dpi, 96), MulDiv(390, dpi, 96)};
            return 0;
        }
        case WM_MOUSEACTIVATE:
            if (route_) return request_window::managed_mouse_activate;
            break;
        case WM_ACTIVATE:
            if (route_) return 0;
            break;
        case WM_SYSCOMMAND:
            if (route_) {
                using request_window::PanelCommand;
                const auto command = request_window::panel_command(wparam);
                if (command != PanelCommand::system) {
                    collapse_panel(command == PanelCommand::collapse);
                    return 0;
                }
            }
            break;
        case WM_SIZE:
            if (wparam == SIZE_MINIMIZED && (route_ || session_.phase() != Phase::waiting)) {
                stop(managed::StopCause::indicator_minimized, L"Frontera was minimized.",
                     route_ ? L"indicator-iconic" : L"indicator", L"Panel minimized");
            }
            if (web_ && !route_) layout();
            return 0;
        case WM_SHOWWINDOW:
            if (!wparam && (route_ || session_.phase() != Phase::waiting)) {
                stop(managed::StopCause::indicator_hidden, L"Frontera was hidden.",
                     route_ ? L"indicator-hidden" : L"indicator", L"Panel hidden");
            }
            if (web_ && !route_) layout();
            return 0;
        case WM_DPICHANGED: {
            if (route_) {
                if (presentation_.may_start()) require_managed_panel();
                return 0;
            }
            if (session_.phase() != Phase::waiting) stop(managed::StopCause::display_changed, L"The display configuration changed.", L"desktop");
            const auto& bounds = *reinterpret_cast<RECT*>(lparam);
            SetWindowPos(window, nullptr, bounds.left, bounds.top, bounds.right - bounds.left,
                         bounds.bottom - bounds.top, SWP_NOZORDER | SWP_NOACTIVATE);
            layout();
            return 0;
        }
        case WM_MOVE:
            if (web_ && !route_) layout();
            return 0;
        case WM_DISPLAYCHANGE:
            if (route_) {
                if (presentation_.may_start()) require_managed_panel();
            } else if (session_.phase() != Phase::waiting) {
                stop(managed::StopCause::display_changed, L"The display configuration changed.", L"desktop");
            }
            return 0;
        case WM_SETTINGCHANGE:
            if (route_ && wparam == SPI_SETWORKAREA && presentation_.may_start()) require_managed_panel();
            break;
        case WM_WTSSESSION_CHANGE:
            if ((route_ || session_.phase() != Phase::waiting) &&
                (wparam == WTS_SESSION_LOCK || wparam == WTS_CONSOLE_DISCONNECT || wparam == WTS_REMOTE_CONNECT ||
                 wparam == WTS_REMOTE_DISCONNECT || wparam == WTS_SESSION_LOGOFF)) {
                stop(wparam == WTS_SESSION_LOCK ? managed::StopCause::session_locked : managed::StopCause::session_changed,
                     L"The local Windows session locked or changed.", L"desktop");
            }
            return 0;
        case WM_POWERBROADCAST:
            if (wparam == PBT_APMSUSPEND && (route_ || session_.phase() != Phase::waiting))
                stop(managed::StopCause::suspending, L"Windows is suspending.", L"desktop");
            return TRUE;
        case WM_QUERYENDSESSION:
            stop(managed::StopCause::session_ending, L"Windows is closing the session.");
            return TRUE;
        case WM_CLOSE:
            closing_ = true;
            closing_deadline_ = GetTickCount64() + 1500;
            if (stopping_) finish_stop();
            else stop(managed::StopCause::window_closed, L"Frontera is closing.");
            return 0;
        case WM_DESTROY:
            if (notifications_) WTSUnRegisterSessionNotification(window_);
            PostQuitMessage(0);
            return 0;
        case WM_NCDESTROY:
            managed_panel::withdraw_stop(window, publication_);
            break;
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
    HWND panel_toggle_ = nullptr;
    HWND panel_viewport_ = nullptr;
    HFONT panel_font_ = nullptr;
    unsigned panel_dpi_ = 0;
    RECT panel_work_{};
    std::optional<managed_panel::Layout> panel_layout_;
    managed_panel::Stage panel_stage_ = managed_panel::Stage::waiting;
    bool panel_collapsed_ = false;
    managed::FirstCause first_cause_;
    managed::StopPublication publication_;
    managed::StopOrder stop_order_;
    managed::FrameFlight frame_flight_;
    const wchar_t* stop_error_ = nullptr;
    managed::InlineGate inline_;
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
    bool capture_deferred_ = false;
    std::uint64_t closing_deadline_ = 0;
    std::uint64_t next_frame_ = 0;
    std::uint64_t frame_repairs_ = 0;
    Session session_;
    HeldInput input_;
    managed::ReleaseGuard release_guard_;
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
