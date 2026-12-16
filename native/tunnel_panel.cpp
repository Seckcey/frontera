#include "tunnel_panel.hpp"

#include "managed_panel_win32.hpp"
#ifdef FRONTERA_STAFF_MEDIA
#include "staff_panel_session.hpp"
#endif

#include <WtsApi32.h>
#include <cstring>

namespace frontera::tunnel_panel {
namespace {

using managed_panel::Check;
using managed_panel::Rect;
using tunnel_foreground::startup_ms;
using tunnel_foreground::visibility_ms;

constexpr auto panel_class = L"Frontera.TunnelPanel";
#ifndef FRONTERA_STAFF_MEDIA
constexpr auto pause_caption = managed_panel::tunnel_pause_caption;
constexpr auto panel_stage = managed_panel::Stage::tunnel_waiting;
#endif
constexpr UINT_PTR watchdog_timer = 1;
constexpr int title_id = 101, status_id = 102, pause_id = 103, stop_id = 104, viewport_id = 105;

class Panel {
public:
    explicit Panel(HINSTANCE instance) : instance_(instance) {}

    ~Panel() {
        if (signals_) signals_->stop();
        if (power_) UnregisterPowerSettingNotification(power_);
        if (notifications_) WTSUnRegisterSessionNotification(window_);
        if (IsWindow(window_)) DestroyWindow(window_);
        if (font_) DeleteObject(font_);
    }

    int run(const Arguments& args, Time dispatched) {
        const auto process = GetCurrentProcessId();
        if (!ProcessIdToSessionId(process, &session_) || !session_ || !desktop_available(session_)) return 21;
        screen_ = primary_screen();
        if (!screen_) return 21;
        WNDCLASSW cls{};
        cls.hInstance = instance_;
        cls.lpfnWndProc = proc;
        cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        cls.hbrBackground = GetSysColorBrush(COLOR_INFOBK);
        cls.lpszClassName = panel_class;
        if (!RegisterClassW(&cls)) return 22;
        window_ = request_window::create_host(instance_, panel_class, L"Frontera", true, this);
        if (!window_ || !make_controls()) return 22;

        signals_ = std::make_shared<LinkSignals>(window_, dispatched + startup_ms);
        if (!signals_->ready()) return 22;
        notifications_ = WTSRegisterSessionNotification(window_, NOTIFY_FOR_THIS_SESSION) != FALSE;
        power_ = RegisterPowerSettingNotification(window_, &GUID_SESSION_DISPLAY_STATUS, DEVICE_NOTIFY_WINDOW_HANDLE);
        if (!notifications_ || !power_ || !SetTimer(window_, watchdog_timer, 100, nullptr)) return 22;
#ifdef FRONTERA_STAFF_MEDIA
        const auto start = staff_panel::local_clocks();
        const auto elapsed = ticks() - dispatched;
        if (!start || elapsed < 0 || elapsed >= startup_ms || start->mono <= elapsed) return 22;
        staff_panel::LinkConfig config{};
        config.generation = 1; // One STA and one launch per helper process.
        config.attempt = args.attempt;
        config.rendezvous = args.rendezvous;
        config.process = process;
        config.session = session_;
        config.dispatched_at = start->mono - elapsed;
        return staff_panel::run_session(std::move(config), {window_, controls_.viewport,
            [this] { return display_ == Display::on && !shown_ && show(); },
            [this] { return shown_ && visible(); },
            [this] { return authority_ != Authority::none && !signals_->stopped(); },
            [this] { return signals_->stopped(); },
            [this] { stop(); },
            [this](staff_panel::Time id, std::string_view role) {
                if (id <= 0 || (role != "admin" && role != "tech")) return false;
                return show_sharing(Authority::approved, (role == "admin" ? L"Admin #" : L"Tech #") + std::to_wstring(id));
            },
            [this] {
                if (!shown_ || !visible() || signals_->stopped() || panel_stage != managed_panel::Stage::staff_setup) return false;
                panel_stage = managed_panel::Stage::staff_consent;
                pause_caption = L"Allow";
                const auto text = managed_panel::captions(panel_stage);
                return SetWindowTextW(controls_.title, text.title) && SetWindowTextW(controls_.status, text.status)
                    && SetWindowTextW(controls_.toggle, pause_caption)
                    && RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN)
                    && visible() && !signals_->stopped();
            }, [this] { return loss_; }});
#else
        std::thread(run_link, signals_, args, process, session_, dispatched).detach();
        return pump();
#endif
    }

private:
    static LRESULT CALLBACK proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) {
            const auto creation = reinterpret_cast<const CREATESTRUCTW*>(lparam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
        }
        const auto panel = reinterpret_cast<Panel*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!panel || panel->window_ != window || !panel->signals_) return DefWindowProcW(window, message, wparam, lparam);
        return panel->dispatch(message, wparam, lparam);
    }

    bool make_controls() {
        const auto child = [&](const wchar_t* type, const wchar_t* text, DWORD style, int id) {
            return CreateWindowExW(0, type, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, window_,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance_, nullptr);
        };
        const auto text = managed_panel::captions(panel_stage);
        controls_ = {
            child(L"STATIC", text.title, SS_LEFT, title_id),
            child(L"STATIC", text.status, SS_LEFT, status_id),
            child(L"BUTTON", pause_caption, BS_PUSHBUTTON, pause_id),
            child(L"BUTTON", managed_panel::stop_caption, BS_PUSHBUTTON, stop_id),
            CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"STATIC", L"",
                WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, managed_panel::viewport_left, 0,
                managed_panel::viewport_width, managed_panel::viewport_height, window_,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(viewport_id)), instance_, nullptr),
            title_id, status_id, pause_id, stop_id, viewport_id,
        };
        return controls_.title && controls_.status && controls_.toggle && controls_.stop && controls_.viewport;
    }

    int pump() {
        const HANDLE done[]{signals_->done.get()};
        for (;;) {
            auto stopped = signals_->stopped_at.load();
            if (!stopped && !remaining(signals_->deadline.load())) {
                stop();
                stopped = signals_->stopped_at.load();
            }
            const auto deadline = stopped ? stopped + visibility_ms : signals_->deadline.load();
            if (stopped && !remaining(deadline)) return 23;
            const auto wake = MsgWaitForMultipleObjectsEx(ARRAYSIZE(done), done, remaining(deadline), QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            if (wake == WAIT_OBJECT_0) return 0;
            if (wake == WAIT_FAILED) { stop(); return 23; }
            if (wake != WAIT_OBJECT_0 + 1) continue;
            MSG item{};
            for (unsigned count = 0; count < 16 && PeekMessageW(&item, nullptr, 0, 0, PM_REMOVE); ++count) {
                if (item.message == WM_QUIT) stop();
                else {
                    TranslateMessage(&item);
                    DispatchMessageW(&item);
                }
            }
        }
    }

    bool work_area(RECT& work) const {
        MONITORINFO info{sizeof(info)};
        if (!GetMonitorInfoW(screen_->monitor, &info) || !(info.dwFlags & MONITORINFOF_PRIMARY) ||
            !EqualRect(&info.rcMonitor, &screen_->bounds) || !screen_unchanged(*screen_)) return false;
        work = info.rcWork;
        return managed_panel::contains({info.rcMonitor.left, info.rcMonitor.top, info.rcMonitor.right, info.rcMonitor.bottom},
                                       {work.left, work.top, work.right, work.bottom});
    }

    bool ground() {
        RECT work{};
        if (signals_->stopped()) return false;
#ifdef FRONTERA_STAFF_MEDIA
        if (display_ != Display::on) return lost(staff_panel::PanelLoss::display);
        if (!desktop_available(session_)) return lost(staff_panel::PanelLoss::desktop);
        if (!work_area(work) || !EqualRect(&work, &work_)) return lost(staff_panel::PanelLoss::work_area);
        return true;
#else
        return display_ == Display::on && desktop_available(session_) && work_area(work) && EqualRect(&work, &work_);
#endif
    }

    Check inspect() const {
        auto text = managed_panel::captions(panel_stage);
#ifdef FRONTERA_STAFF_MEDIA
        if (panel_stage == managed_panel::Stage::staff_sharing) text.title = sharing_title_.data();
#endif
        return managed_panel::inspect(window_, panel_class, this, screen_->monitor, dpi_, font_, *layout_,
                                       controls_, text, pause_caption);
    }

    bool visible() {
        if (!layout_ || !ground()) return false;
        auto check = inspect();
        if (check == Check::clear) return ground();
#ifdef FRONTERA_STAFF_MEDIA
        if (authority_ != Authority::none && !managed_panel::settle_staff_hit(check, signals_->cancellation.get()))
            return lost(staff_panel::PanelLoss::hit);
#endif
        if (managed_panel::recover(check, [this] { return ground(); }, [this] { return inspect(); },
                                   [this] { return signals_->stopped(); })) return true;
#ifdef FRONTERA_STAFF_MEDIA
        if (!signals_->stopped()) {
            using Loss = staff_panel::PanelLoss;
            switch (check) {
            case Check::structural: return lost(Loss::structure);
            case Check::uncertain: return lost(Loss::scan);
            case Check::missed: return lost(Loss::hit);
            case Check::covered: return lost(Loss::covered);
            case Check::clear: break;
            }
        }
#endif
        return false;
    }

    bool show() {
        if (!work_area(work_) || !ground() || MonitorFromWindow(window_, MONITOR_DEFAULTTONULL) != screen_->monitor ||
            !AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(window_), DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
            return false;
        dpi_ = GetDpiForWindow(window_);
        font_ = managed_panel::create_font(dpi_);
        if (!font_) return false;
        for (const auto child : {controls_.title, controls_.status, controls_.toggle, controls_.stop})
            SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
        const auto dc = GetDC(window_);
        if (!dc) return false;
        layout_ = managed_panel::verified_layout({work_.left, work_.top, work_.right, work_.bottom}, dpi_, false,
                                                panel_stage, dc, font_, pause_caption);
#ifdef FRONTERA_STAFF_MEDIA
        if (!managed_panel::verified_layout({work_.left, work_.top, work_.right, work_.bottom}, dpi_, false,
                managed_panel::Stage::staff_consent, dc, font_, L"Allow")) layout_.reset();
        if (!managed_panel::verified_layout({work_.left, work_.top, work_.right, work_.bottom}, dpi_, false,
                managed_panel::Stage::staff_sharing, dc, font_, managed_panel::tunnel_pause_caption,
                sharing_title_.data())) layout_.reset();
#endif
        ReleaseDC(window_, dc);
        if (!layout_) return false;
        const auto place = [](HWND window, const Rect& rect, const Rect& origin) {
            return SetWindowPos(window, nullptr, static_cast<int>(rect.left - origin.left),
                static_cast<int>(rect.top - origin.top), static_cast<int>(rect.width()), static_cast<int>(rect.height()),
                request_window::managed_move_flags) != FALSE;
        };
        if (!place(controls_.title, layout_->title, layout_->client) || !place(controls_.status, layout_->status, layout_->client) ||
            !place(controls_.toggle, layout_->toggle, layout_->client) || !place(controls_.stop, layout_->stop, layout_->client) ||
            !place(window_, layout_->window, {}) || !ground()) return false;
        shown_ = true;
        return SetWindowPos(window_, nullptr, 0, 0, 0, 0, request_window::managed_show_flags) &&
            RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN) && visible();
    }

    void stop() {
        if (signals_->stopped()) return;
        signals_->stop();
        if (shown_) ShowWindow(window_, SW_HIDE);
    }

    void observe(Notice notice) {
        if (signals_->stopped()) return;
        if (notice == Notice::show && !shown_ && display_ == Display::unknown) {
            waiting_for_display_ = true;
            return;
        }
        const bool ready = notice == Notice::show ? !shown_ && show() : notice == Notice::verify && shown_ && visible();
        if (!ready || signals_->stopped() || !remaining(signals_->deadline.load())) stop();
        else signals_->approve(ticks());
    }

    void display_change(LPARAM data) {
        const auto setting = reinterpret_cast<const POWERBROADCAST_SETTING*>(data);
        if (!setting || setting->PowerSetting != GUID_SESSION_DISPLAY_STATUS) return;
        DWORD state = 0;
        if (setting->DataLength == sizeof(state)) std::memcpy(&state, setting->Data, sizeof(state));
        display_ = state == 1 || state == 2 ? Display::on : Display::off;
        if (display_ == Display::off) stop();
        else if (std::exchange(waiting_for_display_, false)) observe(Notice::show);
    }

#ifdef FRONTERA_STAFF_MEDIA
    enum class Authority { none, attended, approved };
    std::wstring sharing_title(std::uint64_t seconds) const {
        const auto title = managed_panel::staff_title(seconds);
        return identity_.empty() ? std::wstring(title.data()) : identity_ + L" " + (title.data() + title.size() - 6);
    }

    bool show_sharing(Authority source, std::wstring identity = {}) {
        if (!shown_ || !visible() || signals_->stopped() || authority_ != Authority::none
            || (source == Authority::approved && panel_stage != managed_panel::Stage::staff_setup)
            || (source == Authority::attended && panel_stage != managed_panel::Stage::staff_consent)) return false;
        identity_ = std::move(identity);
        sharing_title_ = sharing_title(0);
        panel_stage = managed_panel::Stage::staff_sharing;
        pause_caption = managed_panel::tunnel_pause_caption;
        const auto dc = GetDC(window_);
        if (!dc) return false;
        const auto layout = managed_panel::verified_layout({work_.left, work_.top, work_.right, work_.bottom},
            dpi_, false, panel_stage, dc, font_, pause_caption, sharing_title_.c_str());
        ReleaseDC(window_, dc);
        if (!layout || layout != layout_) return false;
        const auto text = managed_panel::captions(panel_stage);
        sharing_started_ = ticks();
        if (!SetWindowTextW(controls_.title, sharing_title_.c_str()) || !SetWindowTextW(controls_.status, text.status) ||
            !SetWindowTextW(controls_.toggle, pause_caption) ||
            !RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN) ||
            !visible() || signals_->stopped()) return false;
        authority_ = source;
        return true;
    }
#endif

    LRESULT dispatch(UINT message, WPARAM wparam, LPARAM lparam) {
        switch (message) {
            case observe_message: observe(static_cast<Notice>(wparam)); return 0;
            case WM_MOUSEACTIVATE: return request_window::managed_mouse_activate;
            case WM_COMMAND:
#ifdef FRONTERA_STAFF_MEDIA
                if (panel_stage == managed_panel::Stage::staff_consent && authority_ == Authority::none &&
                    HIWORD(wparam) == BN_CLICKED && LOWORD(wparam) == pause_id &&
                    reinterpret_cast<HWND>(lparam) == controls_.toggle) {
                    if (!show_sharing(Authority::attended)) stop();
                    return 0;
                }
#endif
                if (HIWORD(wparam) == BN_CLICKED &&
                    ((LOWORD(wparam) == stop_id && reinterpret_cast<HWND>(lparam) == controls_.stop) ||
                     (LOWORD(wparam) == pause_id && reinterpret_cast<HWND>(lparam) == controls_.toggle))) stop();
                return 0;
            case WM_CLOSE: case WM_DISPLAYCHANGE: case WM_DPICHANGED: case WM_DESTROY: stop(); return 0;
            case WM_QUERYENDSESSION: stop(); return TRUE;
            case WM_SIZE: if (wparam == SIZE_MINIMIZED) stop(); return 0;
            case WM_SHOWWINDOW: if (!wparam && shown_) stop(); return 0;
            case WM_TIMER:
                if (wparam != watchdog_timer || signals_->stopped()) return 0;
                if (shown_ ? !visible() : !desktop_available(session_)) { stop(); return 0; }
#ifdef FRONTERA_STAFF_MEDIA
                // A quiet DXGI output otherwise produces only IDLE. Show elapsed
                // sharing time so the compositor presents a real change each second.
                if (authority_ != Authority::none) {
                    const auto next = sharing_title((ticks() - sharing_started_) / 1000);
                    if (next != sharing_title_) {
                        sharing_title_ = next;
                        if (!SetWindowTextW(controls_.title, sharing_title_.data()) ||
                            !RedrawWindow(controls_.title, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW) ||
                            !visible()) stop();
                    }
                }
#endif
                return 0;
            case WM_SETTINGCHANGE: if (wparam == SPI_SETWORKAREA) stop(); break;
            case WM_WTSSESSION_CHANGE:
                if (wparam == WTS_SESSION_LOCK || wparam == WTS_CONSOLE_DISCONNECT || wparam == WTS_REMOTE_CONNECT ||
                    wparam == WTS_REMOTE_DISCONNECT || wparam == WTS_SESSION_LOGOFF) stop();
                return 0;
            case WM_POWERBROADCAST:
                if (wparam == PBT_APMSUSPEND) stop();
                else if (wparam == PBT_POWERSETTINGCHANGE) display_change(lparam);
                return TRUE;
            default: break;
        }
        return DefWindowProcW(window_, message, wparam, lparam);
    }

#ifdef FRONTERA_STAFF_MEDIA
    staff_panel::PanelLoss loss_ = staff_panel::PanelLoss::none;
    bool lost(staff_panel::PanelLoss reason) {
        if (loss_ == staff_panel::PanelLoss::none) loss_ = reason;
        return false;
    }

    Authority authority_ = Authority::none;
    Time sharing_started_ = 0;
    std::wstring identity_;
    std::wstring sharing_title_ = managed_panel::staff_title(0).data();
    managed_panel::Stage panel_stage = managed_panel::Stage::staff_setup;
    const wchar_t* pause_caption = L"Cancel";
#endif
    enum class Display { unknown, on, off };
    const HINSTANCE instance_;
    HWND window_ = nullptr;
    managed_panel::Controls controls_{};
    HFONT font_ = nullptr;
    UINT dpi_ = 0;
    DWORD session_ = 0;
    HPOWERNOTIFY power_ = nullptr;
    Display display_ = Display::unknown;
    std::optional<Screen> screen_;
    std::optional<managed_panel::Layout> layout_;
    RECT work_{};
    std::shared_ptr<LinkSignals> signals_;
    bool notifications_ = false, waiting_for_display_ = false, shown_ = false;
};

} // namespace

int run_panel(HINSTANCE instance, const Arguments& args, Time dispatched) {
    try {
        return Panel(instance).run(args, dispatched);
    } catch (...) {
        return 24;
    }
}

} // namespace frontera::tunnel_panel
