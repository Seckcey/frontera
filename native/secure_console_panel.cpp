#include "secure_console_panel.hpp"

#include "managed_panel_win32.hpp"

#include <wtsapi32.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace frontera::secure_console {
namespace {

using managed_panel::Check;
using managed_panel::Rect;

constexpr UINT_PTR look_timer = 1, doubt_timer = 2;
constexpr UINT close_message = WM_APP + 41;
constexpr int title_id = 101, status_id = 102, pause_id = 103, stop_id = 104, viewport_id = 105;
constexpr auto stage = managed_panel::Stage::staff_sharing;
constexpr auto pause_caption = managed_panel::tunnel_pause_caption;

// What the panel's thread leaves for the others. It outlives both sides, because that thread can hang.
struct Shared {
    mutable std::mutex lock;
    PanelEvidence evidence;
    std::atomic<std::uint64_t> interruptions{0};
    HWND window = nullptr;
    bool closing = false;
};

// Everything in here happens on the panel's own thread.
class Panel {
public:
    Panel(std::shared_ptr<Shared> shared, PanelWorld world) : shared_(std::move(shared)), world_(std::move(world)) {}
    ~Panel() {
        closing_ = true;
        if (power_) UnregisterPowerSettingNotification(power_);
        if (notified_) WTSUnRegisterSessionNotification(window_);
        if (window_) DestroyWindow(window_);
        if (font_) DeleteObject(font_);
    }

    void run() {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); // Places and sizes are in real pixels.
        if (!make()) lose(PanelLoss::structure);
        {
            const std::scoped_lock held(shared_->lock);
            if (shared_->closing || shared_->evidence.state == PanelState::lost) { // Nobody could ever press anything there.
                shared_->evidence.closed = true;
                return;
            }
            shared_->window = window_;
        }
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        const std::scoped_lock held(shared_->lock);
        shared_->window = nullptr;
        shared_->evidence.closed = true;
    }

private:
    static LRESULT CALLBACK proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<const CREATESTRUCTW*>(lparam)->lpCreateParams));
        const auto panel = reinterpret_cast<Panel*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        return panel && panel->window_ == window ? panel->dispatch(message, wparam, lparam) : DefWindowProcW(window, message, wparam, lparam);
    }

    bool make() {
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSW type{};
        type.hInstance = instance;
        type.lpfnWndProc = proc;
        type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        type.hbrBackground = GetSysColorBrush(COLOR_INFOBK);
        type.lpszClassName = console_panel_class;
        if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
        window_ = request_window::create_host(instance, console_panel_class, L"Frontera", true, this);
        if (!window_) return false;
        const auto child = [&](const wchar_t* kind, const wchar_t* text, DWORD style, int id) {
            return CreateWindowExW(0, kind, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, window_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
        };
        title_ = managed_panel::staff_title(0).data();
        controls_ = {
            child(L"STATIC", title_.c_str(), SS_LEFT, title_id), child(L"STATIC", managed_panel::captions(stage).status, SS_LEFT, status_id),
            child(L"BUTTON", pause_caption, BS_PUSHBUTTON, pause_id), child(L"BUTTON", managed_panel::stop_caption, BS_PUSHBUTTON, stop_id),
            // The shared inspection knows the panel only with this empty part, which lies outside of what anybody can see.
            CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, managed_panel::viewport_left, 0, managed_panel::viewport_width,
                            managed_panel::viewport_height, window_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(viewport_id)), instance, nullptr),
            title_id, status_id, pause_id, stop_id, viewport_id,
        };
        if (!controls_.title || !controls_.status || !controls_.toggle || !controls_.stop || !controls_.viewport) return false;
        notified_ = WTSRegisterSessionNotification(window_, NOTIFY_FOR_THIS_SESSION) != FALSE;
        power_ = RegisterPowerSettingNotification(window_, &GUID_SESSION_DISPLAY_STATUS, DEVICE_NOTIFY_WINDOW_HANDLE); // Says right away how it is now.
        return notified_ && power_ && SetTimer(window_, look_timer, 100, nullptr);
    }

    // ---- what is true right now

    struct Place {
        HMONITOR monitor = nullptr;
        Rect bounds{}, work{};
        UINT dpi = 0;
        bool operator==(const Place&) const = default;
    };
    std::optional<Place> find_place() const {
        MONITORINFO info{sizeof(info)};
        const auto monitor = MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY);
        if (!monitor || !GetMonitorInfoW(monitor, &info) || !(info.dwFlags & MONITORINFOF_PRIMARY)) return std::nullopt;
        const auto rect = [](const RECT& it) { return Rect{it.left, it.top, it.right, it.bottom}; };
        const Place place{monitor, rect(info.rcMonitor), rect(info.rcWork), GetDpiForWindow(window_)};
        return place.dpi && managed_panel::contains(place.bounds, place.work) ? std::optional(place) : std::nullopt;
    }
    bool ground() const { return display_on_ && !locked_ && world_.ordinary(); }

    Check inspect() const {
        auto text = managed_panel::captions(stage);
        text.title = title_.c_str();
        return managed_panel::inspect(window_, console_panel_class, this, place_->monitor, place_->dpi, font_, *layout_, controls_, text, pause_caption);
    }

    // Puts the panel into the corner of the display that is there now. False when there is no room or Windows refused.
    bool settle(const Place& place) {
        placing_ = true;
        const bool done = put(place);
        placing_ = false;
        return done;
    }
    bool put(const Place& place) {
        place_.reset();
        if (MonitorFromWindow(window_, MONITOR_DEFAULTTONULL) != place.monitor) { // Its scale is known only once it is there.
            SetWindowPos(window_, nullptr, static_cast<int>(place.work.left), static_cast<int>(place.work.top), 1, 1, request_window::managed_move_flags);
            return false;
        }
        const HFONT font = managed_panel::create_font(place.dpi);
        if (!font) return false;
        for (const auto child : {controls_.title, controls_.status, controls_.toggle, controls_.stop}) SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        if (const auto old = std::exchange(font_, font)) DeleteObject(old);
        const auto dc = GetDC(window_);
        layout_ = dc ? managed_panel::verified_layout(place.work, place.dpi, false, stage, dc, font_, pause_caption, title_.c_str()) : std::nullopt;
        if (dc) ReleaseDC(window_, dc);
        if (!layout_) return false;
        const auto move = [](HWND window, const Rect& to, const Rect& origin) {
            return SetWindowPos(window, nullptr, static_cast<int>(to.left - origin.left), static_cast<int>(to.top - origin.top), static_cast<int>(to.width()), static_cast<int>(to.height()),
                                request_window::managed_move_flags) != FALSE;
        };
        if (!move(controls_.title, layout_->title, layout_->client) || !move(controls_.status, layout_->status, layout_->client) || !move(controls_.toggle, layout_->toggle, layout_->client) ||
            !move(controls_.stop, layout_->stop, layout_->client) || !move(window_, layout_->window, {}) ||
            !SetWindowPos(window_, nullptr, 0, 0, 0, 0, request_window::managed_show_flags) || !RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN)) return false;
        place_ = place;
        return true;
    }

    // ---- what is said about it

    PanelState state() const { const std::scoped_lock held(shared_->lock); return shared_->evidence.state; }

    // Not proven any more. It can be again.
    void doubt() {
        ++shared_->interruptions;
        {
            const std::scoped_lock held(shared_->lock);
            if (shared_->evidence.state != PanelState::visible) return;
            shared_->evidence.state = PanelState::starting;
            ++shared_->evidence.breaks;
        }
        world_.news();
    }

    // What somebody has done there counts more than what has happened to it.
    static int weight(PanelLoss reason) { return reason == PanelLoss::stop ? 2 : reason == PanelLoss::closed ? 1 : 0; }

    // For good. The first reason stays, except that somebody who pressed Stop or closed it is always heard.
    void lose(PanelLoss reason) {
        ++shared_->interruptions;
        {
            const std::scoped_lock held(shared_->lock);
            auto& now = shared_->evidence;
            if (now.state == PanelState::lost && weight(reason) <= weight(now.loss)) return;
            if (now.state == PanelState::visible) ++now.breaks;
            now.state = PanelState::lost;
            now.loss = reason;
        }
        world_.news();
        placing_ = true;
        if (window_) ShowWindow(window_, SW_HIDE);
    }

    void prove(std::uint64_t at) {
        {
            const std::scoped_lock held(shared_->lock);
            auto& now = shared_->evidence;
            now.state = PanelState::visible;
            now.at = at;
            ++now.sequence;
        }
        if (!shown_at_) shown_at_ = at;
        world_.news();
    }

    static PanelLoss named(Check check) { return check == Check::structural ? PanelLoss::structure : PanelLoss::covered; }

    // Certain, and not only a look that did not succeed.
    static bool certain(Check check) { return check == Check::covered || check == Check::structural; }

    // Looks once, and decides. A doubt gets one second look a moment later, which is `again`. A window that is certainly above the
    // panel ends it, also when it is gone by then. That waits for the second look as well, for one reason only: Windows can be about to
    // lock itself or to ask for an approval, and then the panel is covered before anybody is told why. That is nobody's Stop. Nothing is
    // allowed in between in any case.
    void look(bool again = false) {
        if (placing_ || state() == PanelState::lost) return;
        const auto at = world_.clock();
        {
            const std::scoped_lock held(shared_->lock);
            shared_->evidence.beat = at;
        }
        if (!ground()) return leave();
        const auto place = find_place();
        if (!place || !place_ || *place != *place_) { // Another display, scale or task bar. The panel goes to its new corner and starts over.
            doubt();
            if (!certain(failed_)) forgive(); // What was certain before it moved still is.
            if (!place || !settle(*place)) return wait(at, Check::structural);
        }
        tell_time(at);
        const auto seen = inspect();
        if (!ground()) return leave(); // It went away while we looked.
        if (failed_ != Check::clear) {
            if (certain(seen) && !certain(failed_)) failed_ = seen;
            if (!again) return;
            const auto first = forgive();
            if (certain(first) || seen != Check::clear) return lose(named(certain(first) ? first : seen));
        } else if (seen != Check::clear && state() == PanelState::visible) {
            doubt();
            failed_ = seen;
            if (!SetTimer(window_, doubt_timer, managed_panel::staff_hit_settle_ms, nullptr)) lose(named(seen));
            return;
        }
        if (seen != Check::clear) return wait(at, seen);
        waiting_since_ = 0;
        prove(at);
    }

    // The desktop is not there. That says nothing about the panel. A display that is merely off excuses nothing that was certain.
    void leave() {
        if (certain(failed_) && !locked_ && world_.ordinary()) return lose(named(failed_));
        doubt();
        forgive();
        waiting_since_ = 0;
    }
    Check forgive() {
        KillTimer(window_, doubt_timer);
        return std::exchange(failed_, Check::clear);
    }
    // An open desktop, and no proof yet.
    void wait(std::uint64_t at, Check why) {
        if (!waiting_since_) waiting_since_ = at;
        else if (at - waiting_since_ >= world_.patience_us) lose(named(why));
    }

    // How long it has been shown. It only informs, and it makes a quiet desktop change once a second.
    void tell_time(std::uint64_t at) {
        const std::wstring title = managed_panel::staff_title(shown_at_ ? (at - shown_at_) / 1'000'000 : 0).data();
        if (title == title_) return;
        title_ = title;
        SetWindowTextW(controls_.title, title_.c_str());
        RedrawWindow(controls_.title, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
    }

    LRESULT dispatch(UINT message, WPARAM wparam, LPARAM lparam) {
        switch (message) {
        case WM_MOUSEACTIVATE: return request_window::managed_mouse_activate;
        case WM_COMMAND:
            if (HIWORD(wparam) == BN_CLICKED && ((LOWORD(wparam) == stop_id && reinterpret_cast<HWND>(lparam) == controls_.stop) ||
                                                 (LOWORD(wparam) == pause_id && reinterpret_cast<HWND>(lparam) == controls_.toggle))) lose(PanelLoss::stop);
            return 0;
        case WM_CLOSE: lose(PanelLoss::closed); return 0;
        case close_message: {
            // Windows hands out posted messages before a click that came earlier. Whoever has already pressed Stop is heard first.
            MSG waiting{};
            for (int count = 0; count < 64 && PeekMessageW(&waiting, nullptr, 0, 0, PM_REMOVE | PM_QS_INPUT); ++count) {
                TranslateMessage(&waiting);
                DispatchMessageW(&waiting);
            }
            closing_ = true;
            PostQuitMessage(0);
            return 0;
        }
        case WM_DESTROY:
            if (!closing_) { lose(PanelLoss::destroyed); window_ = nullptr; PostQuitMessage(0); }
            return 0;
        case WM_TIMER:
            if (wparam == look_timer) look();
            if (wparam == doubt_timer) { KillTimer(window_, doubt_timer); look(true); }
            return 0;
        case WM_SHOWWINDOW: case WM_SIZE: case WM_ENABLE: case WM_DISPLAYCHANGE: look(); break;
        case WM_DPICHANGED: look(); return 0;
        case WM_SETTINGCHANGE: if (wparam == SPI_SETWORKAREA) look(); break;
        case WM_WTSSESSION_CHANGE:
            if (wparam == WTS_SESSION_LOCK) locked_ = true;
            if (wparam == WTS_SESSION_UNLOCK) locked_ = false;
            look();
            return 0;
        case WM_QUERYENDSESSION: leave(); return TRUE;
        case WM_POWERBROADCAST:
            if (wparam == PBT_APMSUSPEND) leave();
            if (wparam == PBT_POWERSETTINGCHANGE) {
                const auto setting = reinterpret_cast<const POWERBROADCAST_SETTING*>(lparam);
                DWORD value = 0;
                if (setting && setting->PowerSetting == GUID_SESSION_DISPLAY_STATUS && setting->DataLength == sizeof(value)) {
                    std::memcpy(&value, setting->Data, sizeof(value));
                    display_on_ = value == PowerMonitorOn || value == PowerMonitorDim;
                    look();
                }
            }
            return TRUE;
        default: break;
        }
        return DefWindowProcW(window_, message, wparam, lparam);
    }

    const std::shared_ptr<Shared> shared_;
    const PanelWorld world_;
    HWND window_ = nullptr;
    managed_panel::Controls controls_{};
    HFONT font_ = nullptr;
    std::wstring title_;
    std::optional<Place> place_;
    std::optional<managed_panel::Layout> layout_;
    HPOWERNOTIFY power_ = nullptr;
    bool notified_ = false, display_on_ = false, locked_ = false, placing_ = false, closing_ = false;
    Check failed_ = Check::clear; // What the first look found, while the second one is due.
    std::uint64_t waiting_since_ = 0, shown_at_ = 0;
};

class WindowsPanel final : public PanelPort {
public:
    explicit WindowsPanel(PanelWorld world) {
        shared_->evidence.state = PanelState::starting;
        shared_->evidence.beat = world.clock();
        thread_ = std::thread([shared = shared_, world = std::move(world)] { Panel(shared, world).run(); });
    }
    void close() override {
        const std::scoped_lock held(shared_->lock);
        if (std::exchange(shared_->closing, true)) return;
        if (shared_->window) PostMessageW(shared_->window, close_message, 0, 0);
    }
    ~WindowsPanel() override {
        close();
        // One that hangs ends with the process. It holds nothing of this object.
        if (WaitForSingleObject(thread_.native_handle(), 500) == WAIT_OBJECT_0) thread_.join(); else thread_.detach();
    }
    PanelEvidence now() const override { const std::scoped_lock held(shared_->lock); return shared_->evidence; }
    std::uint64_t interruptions() const noexcept override { return shared_->interruptions; }

private:
    const std::shared_ptr<Shared> shared_ = std::make_shared<Shared>();
    std::thread thread_;
};

} // namespace

std::unique_ptr<PanelPort> windows_panel(PanelWorld world) { return std::make_unique<WindowsPanel>(std::move(world)); }

} // namespace frontera::secure_console
