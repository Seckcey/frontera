#include "secure_console_panel.hpp"

#include "secure_console_observation.hpp"
#include "secure_console_panel_drawing.hpp"
#include "secure_console_glow.hpp"

#include <initguid.h> // The names in the next one are made here.
#include <oleacc.h>
#include <wtsapi32.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "oleacc.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace frontera::secure_console {
namespace {

using managed_panel::Check;
using managed_panel::Rect;
using Microsoft::WRL::ComPtr;

constexpr UINT_PTR look_timer = 1, doubt_timer = 2;
constexpr UINT close_message = WM_APP + 41;
constexpr int focus_tab = 1;
constexpr auto previous_class = L"Frontera.PreviousStop";
constexpr std::uint64_t step_interval_us = 1'000'000, previous_us = 400'000;

struct TabStep {
    bool down;
    std::uint64_t requested;
    std::function<bool()> valid;
};

// What the panel's thread leaves for the others. It outlives both sides, because that thread can hang.
struct Shared {
    mutable std::mutex lock;
    PanelEvidence evidence;
    std::optional<TabStep> step;
    std::atomic<bool> deciding{false};
    std::atomic<std::uint64_t> interruptions{0};
    HWND window = nullptr;
    bool closing = false;
};

// Everything in here happens on the panel's own thread.
class Panel {
public:
    Panel(std::shared_ptr<Shared> shared, PanelWorld world) : shared_(std::move(shared)), world_(std::move(world)) {
        if (world_.position && world_.position <= panel::anchor_units + 1) anchor_ = world_.position - 1;
    }
    ~Panel() {
        closing_ = true;
        retire_previous();
        glow_.clear();
        if (hotkey_) UnregisterHotKey(window_, focus_tab);
        if (power_) UnregisterPowerSettingNotification(power_);
        if (notified_) WTSUnRegisterSessionNotification(window_);
        if (said_aloud_) said_aloud_->ClearHwndProps(controls_.toggle, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF, &PROPID_ACC_STATE, 1);
        if (said_aloud_ && controls_.fold) {
            const MSAAPROPID props[]{PROPID_ACC_DESCRIPTION, PROPID_ACC_KEYBOARDSHORTCUT};
            said_aloud_->ClearHwndProps(controls_.fold, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF, props, ARRAYSIZE(props));
        }
        if (window_) DestroyWindow(window_);
        said_aloud_.Reset();
        if (com_) CoUninitialize();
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
        // Read one from each queue per pass. Posted mouse/key messages keep their original queue
        // even when their message number and coordinates match a physical event exactly.
        MSG message{};
        for (;;) {
            const bool input = PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE | PM_QS_INPUT) != FALSE;
            if (input) {
                if (message.message == WM_QUIT) break;
                contacts_.hear(message.message, message.wParam);
                handle(message, true);
            }
            if (previous_ && world_.clock() >= previous_until_ && !input && !queued()) retire_previous();
            if (shared_->deciding) viewer_step(input);
            if (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE | PM_QS_PAINT | PM_QS_SENDMESSAGE)) {
                if (message.message == WM_QUIT) break;
                handle(message, false);
            } else if (!input && MsgWaitForMultipleObjectsEx(0, nullptr, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_FAILED) {
                lose(PanelLoss::structure);
                break;
            }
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

    // Let the button see the original source of movement and activation keys before the dialog manager turns them into commands.
    void handle(MSG& message, bool input) {
        const bool direct_key = (message.message == WM_KEYDOWN || message.message == WM_KEYUP) && message.hwnd == focused() &&
            (message.wParam == VK_UP || message.wParam == VK_DOWN || message.wParam == VK_HOME || message.wParam == VK_END ||
             message.wParam == VK_RETURN || message.wParam == VK_SPACE);
        if (direct_key || (panel::pointer_message(message.message) &&
                    (message.hwnd == window_ || message.hwnd == previous_ || message.hwnd == controls_.toggle || message.hwnd == controls_.fold))) {
            input_ = input ? &message : nullptr;
            DispatchMessageW(&message);
            input_ = nullptr;
            return;
        }
        if (window_ && IsDialogMessageW(window_, &message)) return;
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    // Consume the exact dispatch once, before capture, focus, or drawing can reenter a window procedure.
    PanelInput take_input(HWND to, UINT message, WPARAM wparam, LPARAM lparam) {
        const auto original = std::exchange(input_, nullptr);
        const bool sent = InSendMessage() != FALSE;
        if (sent && world_.local_input) return world_.local_input();
        const bool queued = original && original->hwnd == to && original->message == message &&
                            original->wParam == wparam && original->lParam == lparam;
        INPUT_MESSAGE_SOURCE source{};
        if (queued && !sent && !GetCurrentInputMessageSource(&source)) return PanelInput::other;
        return panel::local_source(message, source, queued, sent);
    }

    // During a move Windows can route the press to the real Stop but the release elsewhere.
    static LRESULT CALLBACK button_proc(HWND button, UINT message, WPARAM wparam, LPARAM lparam) {
        const auto panel = reinterpret_cast<Panel*>(GetWindowLongPtrW(GetParent(button), GWLP_USERDATA));
        if (!panel) return DefWindowProcW(button, message, wparam, lparam);
        if (button == panel->controls_.stop && panel->previous_ &&
            (message == WM_LBUTTONDOWN || message == WM_LBUTTONDBLCLK || message == WM_POINTERDOWN)) {
            panel->press(button);
            return 0;
        }
        if (button != panel->controls_.stop && panel->pointer(button, message, wparam, lparam)) return 0;
        if (message == WM_KEYDOWN && button == panel->focused()) {
            const bool local = panel->take_input(button, message, wparam, lparam) == PanelInput::keyboard;
            if (wparam == VK_RETURN || (wparam == VK_SPACE && (button != panel->controls_.stop || panel->previous_))) {
                if (button == panel->controls_.stop || (!(lparam & (1L << 30)) && local)) panel->press(button);
                return 0;
            }
            if (panel->key(wparam, local)) return 0;
        }
        const auto done = CallWindowProcW(panel->button_proc_, button, message, wparam, lparam);
        if (message == WM_MOUSEMOVE && panel->hover_ != button) {
            TRACKMOUSEEVENT leaving{sizeof(leaving), TME_LEAVE, button, 0};
            if (TrackMouseEvent(&leaving)) panel->hover(button);
        }
        if (message == WM_MOUSELEAVE && panel->hover_ == button) panel->hover(nullptr);
        if (message == WM_SETFOCUS || message == WM_KILLFOCUS) panel->keyboard_moved();
        return done;
    }
    void hover(HWND button) {
        for (const auto changed : {std::exchange(hover_, button), button}) if (changed) InvalidateRect(changed, nullptr, FALSE);
    }
    void keyboard_moved() {
        RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
        say_folded();
    }
    HWND focused() const {
        const auto it = GetForegroundWindow() == window_ ? GetFocus() : nullptr;
        return it && IsWindowVisible(it) && (it == controls_.toggle || it == controls_.stop || it == controls_.fold) ? it : nullptr;
    }
    // Tells a screen reader whether the tab is folded. It only informs, so it may fail.
    void say_folded() {
        if (!said_aloud_) return;
        VARIANT state{};
        state.vt = VT_I4;
        const bool compact = drawn_as_ ? drawn_as_->folded : folded_;
        state.lVal = STATE_SYSTEM_FOCUSABLE | (compact ? STATE_SYSTEM_COLLAPSED : STATE_SYSTEM_EXPANDED) | (focused() == controls_.toggle ? STATE_SYSTEM_FOCUSED : 0);
        if (SUCCEEDED(said_aloud_->SetHwndProp(controls_.toggle, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF, PROPID_ACC_STATE, state)))
            NotifyWinEvent(EVENT_OBJECT_STATECHANGE, controls_.toggle, OBJID_CLIENT, CHILDID_SELF);
    }

    bool make() {
        com_ = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED));
        if (com_) CoCreateInstance(CLSID_AccPropServices, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&said_aloud_));
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSW type{};
        type.hInstance = instance;
        type.lpfnWndProc = proc;
        type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        type.lpszClassName = console_panel_class;
        if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
        window_ = request_window::create_host(instance, console_panel_class, L"Frontera", true, this);
        if (!window_) return false;
        title_ = panel::title_text(folded_, 0);
        controls_ = panel::make_controls(window_, instance, title_);
        if (!controls_.title || !controls_.status || !controls_.toggle || !controls_.stop || !controls_.fold || !drawing_.make()) return false;
        for (const auto button : {controls_.toggle, controls_.stop, controls_.fold}) {
            button_proc_ = reinterpret_cast<WNDPROC>(SetWindowLongPtrW(button, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(button_proc)));
            if (!button_proc_) return false;
        }
        corners_ = panel::round_window(window_, world_.system_corners);
        register_shortcut();
        notified_ = WTSRegisterSessionNotification(window_, NOTIFY_FOR_THIS_SESSION) != FALSE;
        power_ = RegisterPowerSettingNotification(window_, &GUID_SESSION_DISPLAY_STATUS, DEVICE_NOTIFY_WINDOW_HANDLE); // Says right away how it is now.
        return notified_ && power_ && SetTimer(window_, look_timer, 100, nullptr);
    }

    void register_shortcut() {
        const wchar_t* shortcut = nullptr;
        for (const auto other : {MOD_ALT, MOD_SHIFT}) {
            if (!RegisterHotKey(window_, focus_tab, MOD_CONTROL | other | MOD_NOREPEAT, VK_F10)) continue;
            hotkey_ = true;
            shortcut = other == MOD_ALT ? L"Ctrl+Alt+F10" : L"Ctrl+Shift+F10";
            break;
        }
        if (said_aloud_ && (shortcut || !retry_shortcut_)) {
            if (shortcut) said_aloud_->SetHwndPropStr(controls_.fold, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF,
                                                       PROPID_ACC_KEYBOARDSHORTCUT, shortcut);
            said_aloud_->SetHwndPropStr(controls_.fold, static_cast<DWORD>(OBJID_CLIENT), CHILDID_SELF, PROPID_ACC_DESCRIPTION,
                shortcut ? L"Use Up and Down to move the tab. Home and End move it to the top or bottom."
                         : L"Both focus shortcuts are unavailable. Select the tab and use Up, Down, Home or End to move it.");
        }
        if (!shortcut) retry_shortcut_ = world_.clock() + 5'000'000;
    }

    // ---- what is true right now

    struct Place { // Everything that the look of the tab depends on.
        HMONITOR monitor = nullptr;
        Rect bounds{}, work{};
        UINT dpi = 0;
        unsigned text_scale = 0;
        panel::Colors colors;
        bool folded = false, handle = false;
        bool operator==(const Place&) const = default;
    };
    std::optional<Place> find_place() const {
        MONITORINFO info{sizeof(info)};
        const auto monitor = MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY);
        if (!monitor || !GetMonitorInfoW(monitor, &info) || !(info.dwFlags & MONITORINFOF_PRIMARY)) return std::nullopt;
        const auto rect = [](const RECT& it) { return Rect{it.left, it.top, it.right, it.bottom}; };
        const Place place{monitor, rect(info.rcMonitor), rect(info.rcWork), GetDpiForWindow(window_), panel::windows_text_scale(), colors(), folded_, handle_};
        return place.dpi && managed_panel::contains(place.bounds, place.work) ? std::optional(place) : std::nullopt;
    }
    panel::Colors colors() const {
        switch (world_.theme ? world_.theme() : PanelTheme::windows) {
        case PanelTheme::light: return panel::light_colors;
        case PanelTheme::dark: return panel::dark_colors;
        case PanelTheme::contrast: return panel::contrast_colors(GetSysColor);
        default: return panel::windows_colors();
        }
    }
    bool ground() const { return display_on_ && !locked_ && world_.ordinary(); }

    Check inspect() const {
        const auto required = layout_->handle ? under_drawn | fold_drawn : all_drawn;
        const panel::Expected known{place_->monitor, place_->dpi, corners_, letters_->fonts(), title_, status_,
                                    panel::toggle_text(drawn_as_->folded), fold_caption_, (drawn_ & required) == required};
        return panel::inspect(window_, console_panel_class, this, known, *layout_, controls_);
    }

    // Puts the tab at the edge of the display that is there now. False when there is no room or Windows refused.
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
        auto letters = panel::Lettering::make(drawing_.words(), place.dpi, place.text_scale);
        if (!letters) return false;
        auto style = place;
        auto needs = letters->needs(place.dpi, style.folded);
        auto layout = needs ? panel::dock(place.work, place.dpi, style.folded, *needs, anchor_) : std::nullopt;
        if (!layout && !style.folded) { // Keep Stop available when details no longer fit after a scale change.
            style.folded = true;
            needs = letters->needs(place.dpi, true);
            if (needs) layout = panel::dock(place.work, place.dpi, true, *needs, anchor_);
        }
        if (!layout) return false;
        if (style.handle) {
            if (const auto edge = panel::as_handle(place.work, place.dpi, *layout, needs->handle, anchor_)) layout = edge;
            else style.handle = false;
        }
        drawn_as_ = style;
        layout_ = layout;
        std::swap(letters_, letters); // The old fonts go when no control has them any more.
        drawn_ = 0;
        if (corners_ == panel::Corners::system) DwmSetWindowAttribute(window_, DWMWA_BORDER_COLOR, &place.colors.border, sizeof(place.colors.border));
        write_down(world_.clock(), false);
        SetWindowTextW(controls_.toggle, panel::toggle_text(style.folded));
        say_folded();
        if (!panel::arrange(window_, controls_, *layout_, letters_->fonts(), corners_, place.dpi)) return false;
        place_ = place;
        return true;
    }

    // ---- how it is drawn

    static constexpr unsigned under_drawn = 1, fold_drawn = 32, all_drawn = 63;

    void note(unsigned part, bool done) { drawn_ = done ? drawn_ | part : drawn_ & ~part; }
    void draw_under() {
        PAINTSTRUCT paint{};
        const auto dc = BeginPaint(window_, &paint);
        if (layout_ && letters_) {
            const auto on = focused();
            const auto ring = !on ? nullptr : on == controls_.stop ? &layout_->stop : on == controls_.fold ? &layout_->fold : &layout_->toggle;
            note(under_drawn, dc && drawing_.under(dc, drawn_as_->colors, *layout_, drawn_as_->dpi, drawn_as_->folded, corners_, ring));
        }
        EndPaint(window_, &paint);
    }
    bool draw_part(const DRAWITEMSTRUCT& item) {
        const auto part = item.CtlID == panel::title_id ? 2u : item.CtlID == panel::status_id ? 4u : item.CtlID == panel::toggle_id ? 8u :
                          item.CtlID == panel::stop_id ? 16u : item.CtlID == panel::fold_id ? fold_drawn : 0u;
        if (!part || !layout_ || !letters_) return false;
        wchar_t text[128]{}; // What the control says, which is what the look compares. Nothing else is ever drawn.
        GetWindowTextW(item.hwndItem, text, ARRAYSIZE(text));
        note(part, drawing_.part(item, drawn_as_->colors, *letters_, drawn_as_->dpi, drawn_as_->folded, hover_ == item.hwndItem, focused() == item.hwndItem, text));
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
        retire_previous();
        glow_.clear();
        if (window_) ShowWindow(window_, SW_HIDE);
    }

    void prove(std::uint64_t at) {
        {
            const std::scoped_lock held(shared_->lock);
            auto& now = shared_->evidence;
            if (now.state == PanelState::lost) return;
            now.state = PanelState::visible;
            now.at = at;
            now.quiet = shared_->interruptions; // They all happen on this thread as well.
            now.control = control_;
            now.position = moved_ || world_.position ? static_cast<std::uint32_t>(anchor_ + 1) : 0;
            ++now.sequence;
        }
        if (!shown_at_) shown_at_ = at;
        world_.news();
    }

    // Looks once, and decides.
    //
    // Something that does not belong to the tab as it was made ends it. That waits for a second look a moment later, which is `again`,
    // for one reason only: Windows can be about to lock itself or to ask for an approval, and nobody has been told yet. Nothing is
    // allowed in between in any case, and it ends as well when everything is right again by then.
    //
    // Something that is in front of it, or that keeps a click from it, only interrupts. It ends the tab when that goes on for too long.
    void look(bool again = false) {
        if (placing_ || state() == PanelState::lost) return;
        const auto at = world_.clock();
        {
            const std::scoped_lock held(shared_->lock);
            shared_->evidence.beat = at;
        }
        if (!ground()) return leave();
        const auto place = find_place();
        if (!place || !place_ || *place != *place_) { // Another size, color, display, scale or task bar. The tab starts over.
            doubt();
            covering_.interrupted();
            cancel_drag();
            if (!place || !settle(*place)) return wait(at, PanelLoss::structure);
        }
        glow_.show(window_, place_->bounds, place_->dpi);
        write_down(at, true);
        const auto seen = inspect();
        if (!ground()) return leave(); // It went away while we looked.
        if (broken_) {
            if (again) lose(PanelLoss::structure);
            return;
        }
        if (seen == Check::structural) {
            if (state() != PanelState::visible && !covering_.open()) return wait(at, PanelLoss::structure);
            doubt();
            broken_ = true;
            if (!SetTimer(window_, doubt_timer, managed_panel::staff_hit_settle_ms, nullptr)) lose(PanelLoss::structure);
            return;
        }
        if (seen != Check::clear) {
            if (state() == PanelState::visible) doubt();
            if (!shown_at_) return wait(at, PanelLoss::covered); // Nobody has ever seen it. That has its own, shorter time.
            waiting_since_ = 0;
            if (covering_.found(at)) lose(PanelLoss::covered);
            return;
        }
        if (drag_ && drag_->moved) return; // Keep the beat and the cover clock, but authorize only the final position.
        if (!covering_.nothing(at)) return;
        waiting_since_ = 0;
        prove(at);
    }

    // The desktop is not there. That says nothing about the tab, and whatever was in front of it was the lock screen on its way. A
    // display that is merely off excuses nothing.
    void leave() {
        retire_previous();
        glow_.clear();
        cancel_drag();
        const bool open = !locked_ && world_.ordinary();
        if (broken_ && open) return lose(PanelLoss::structure);
        doubt();
        KillTimer(window_, doubt_timer);
        broken_ = false;
        waiting_since_ = 0;
        if (open) covering_.interrupted(); else covering_ = {};
    }
    // An open desktop, and no proof yet.
    void wait(std::uint64_t at, PanelLoss why) {
        if (!waiting_since_) waiting_since_ = at;
        else if (at - waiting_since_ >= world_.patience_us) lose(why);
    }

    std::uint64_t shown_for(std::uint64_t at) const { return shown_at_ && at > shown_at_ ? (at - shown_at_) / 1'000'000 : 0; }

    // How long it has been shown, and what the technician may do. Both only inform, so they change in place. The time also makes a
    // quiet desktop change once a second while the tab is large.
    void write_down(std::uint64_t at, bool show) {
        const auto write = [show](HWND control, std::wstring& now, std::wstring text) {
            if (now == text) return;
            now = std::move(text);
            SetWindowTextW(control, now.c_str());
            if (show) RedrawWindow(control, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
        };
        write(controls_.title, title_, panel::title_text(drawn_as_->folded, layout_->handle ? 0 : shown_for(at)));
        control_ = world_.control && world_.control();
        write(controls_.status, status_, panel::status_text(drawn_as_->folded, control_));
        write(controls_.fold, fold_caption_, layout_->handle ? panel::handle_text(control_) : panel::fold_text);
    }

    struct Drag {
        HWND from;
        std::int64_t start, center;
        PanelInput input;
        std::uint64_t last_pointer;
        bool moved = false;
    };

    bool stop_held() const {
        return GetCapture() == controls_.stop || (SendMessageW(controls_.stop, BM_GETSTATE, 0, 0) & BST_PUSHED);
    }

    bool primary_down() const {
        if (world_.primary_down) return world_.primary_down();
        return (GetAsyncKeyState(GetSystemMetrics(SM_SWAPBUTTON) ? VK_RBUTTON : VK_LBUTTON) & 0x8000) != 0;
    }

    void cancel_drag() {
        if (!drag_) return;
        const auto from = drag_->from;
        drag_.reset(); // ReleaseCapture can call us again.
        if (from != window_) SendMessageW(from, BM_SETSTATE, FALSE, 0);
        if (GetCapture() == from) ReleaseCapture();
    }

    static bool queued() {
        return GetInputState() || HIWORD(GetQueueStatus(QS_INPUT | QS_TOUCH | QS_POINTER | QS_HOTKEY | QS_SENDMESSAGE));
    }

    bool busy(const Rect& target) const {
        if (closing_ || !place_ || !layout_ || drag_ || contacts_.any() || queued() || GetCapture() || primary_down() || stop_held()) return true;
        PanelWorld::Hand hand{};
        if (world_.hand) hand = world_.hand();
        else {
            for (const auto key : {VK_LBUTTON, VK_RBUTTON, VK_MBUTTON, VK_XBUTTON1, VK_XBUTTON2})
                if (GetAsyncKeyState(key) & 0x8000) return true;
            CURSORINFO cursor{sizeof(cursor)};
            if (!GetCursorInfo(&cursor)) return true;
            hand = {cursor.ptScreenPos.x, cursor.ptScreenPos.y, (cursor.flags & CURSOR_SUPPRESSED) != 0, false};
        }
        const auto pad = managed_panel::scale(48, place_->dpi);
        const auto near_hand = [&](const Rect& area) {
            return hand.x >= area.left - pad && hand.x < area.right + pad && hand.y >= area.top - pad && hand.y < area.bottom + pad;
        };
        return hand.contact || hand.queued || near_hand(layout_->window) || near_hand(target) ||
               world_.clock() < next_step_ || queued();
    }

    // The queue and cursor checks cannot be atomic with SetWindowPos. Cover the
    // old footprint *before* moving, below the real tab, without activating or
    // capturing. Keep the old Stop target live while a racing press is delivered.
    static LRESULT CALLBACK previous_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<const CREATESTRUCTW*>(lparam)->lpCreateParams));
        const auto panel = reinterpret_cast<Panel*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!panel || panel->previous_ != window) return DefWindowProcW(window, message, wparam, lparam);
        switch (message) {
        case WM_CLOSE: return 0;
        case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
        case WM_PAINT: {
            PAINTSTRUCT paint{};
            const auto dc = BeginPaint(window, &paint);
            RECT box{};
            GetClientRect(window, &box);
            FillRect(dc, &box, GetSysColorBrush(COLOR_BTNFACE));
            auto button = panel->previous_button_;
            FillRect(dc, &button, GetSysColorBrush(COLOR_HIGHLIGHT));
            SetTextColor(dc, GetSysColor(COLOR_HIGHLIGHTTEXT));
            SetBkMode(dc, TRANSPARENT);
            DrawTextW(dc, panel->previous_handle_ ? L"Show Stop" : L"Stop", -1, &button, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            EndPaint(window, &paint);
            return 0;
        }
        case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK: case WM_POINTERDOWN: {
            POINT at{static_cast<short>(LOWORD(lparam)), static_cast<short>(HIWORD(lparam))};
            if (message == WM_POINTERDOWN && !ScreenToClient(window, &at)) return 0;
            if (panel->previous_handle_) {
                // Let Windows promote the primary contact for the normal local-source check.
                if (message == WM_POINTERDOWN) break;
                const auto input = panel->take_input(window, message, wparam, lparam);
                if ((input == PanelInput::mouse || input == PanelInput::contact) && panel->layout_ && panel->layout_->handle)
                    panel->press(panel->controls_.fold);
            } else if (PtInRect(&panel->previous_button_, at)) panel->lose(PanelLoss::stop);
            return 0;
        }
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    void retire_previous() {
        if (previous_) DestroyWindow(std::exchange(previous_, nullptr));
    }

    bool cover_previous() {
        WNDCLASSW type{};
        type.hInstance = GetModuleHandleW(nullptr);
        type.lpfnWndProc = previous_proc;
        type.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        type.lpszClassName = previous_class;
        if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
        const auto box = layout_->window;
        previous_handle_ = layout_->handle;
        const auto& button = previous_handle_ ? box : layout_->stop;
        previous_button_ = {static_cast<LONG>(button.left - box.left), static_cast<LONG>(button.top - box.top),
                            static_cast<LONG>(button.right - box.left), static_cast<LONG>(button.bottom - box.top)};
        previous_ = CreateWindowExW(request_window::managed_ex_style, previous_class, L"Frontera", WS_POPUP,
                                    static_cast<int>(box.left), static_cast<int>(box.top), static_cast<int>(box.width()), static_cast<int>(box.height()),
                                    nullptr, nullptr, type.hInstance, this);
        RECT actual{};
        return previous_ && SetWindowPos(previous_, window_, 0, 0, 0, 0, SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW) &&
               GetWindow(previous_, GW_HWNDPREV) == window_ && IsWindowVisible(previous_) && GetWindowRect(previous_, &actual) &&
               actual.left == box.left && actual.top == box.top && actual.right == box.right && actual.bottom == box.bottom &&
               UpdateWindow(previous_); // Paint while the real tab still covers it.
    }

    void viewer_step(bool input) {
        std::optional<TabStep> step;
        {
            const std::scoped_lock held(shared_->lock);
            step = std::exchange(shared_->step, std::nullopt);
            if (input || shared_->closing || !step || step->requested < next_step_ || !proven(shared_->evidence, world_.clock())) step.reset();
        }
        if (step && !previous_ && place_ && layout_ && control_ && !busy(layout_->window) && ground() && inspect() == Check::clear) {
            const auto distance = layout_->window.height() + managed_panel::scale(8, place_->dpi);
            const auto center = indicator::center(layout_->window).y;
            slide(panel::anchor_at(place_->work, center + (step->down ? distance : -distance)), &*step);
            look();
        }
        shared_->deciding = false;
        world_.news();
    }

    // Only translate the existing window during a gesture. Its fonts, child coordinates and region do not change.
    void slide(std::int64_t anchor, const TabStep* step = nullptr) {
        if (!place_ || !layout_ || placing_ || stop_held() || state() == PanelState::lost) return;
        const auto& work = place_->work;
        const auto height = layout_->window.height();
        const auto content = layout_->handle ? layout_->fold.height() :
            std::max(layout_->stop.height(), layout_->status.bottom - layout_->title.top);
        const auto top = panel::tab_top(work, place_->dpi, anchor, height, content);
        if (!top) return;
        const auto dy = *top - layout_->window.top;
        if (!dy) return;
        auto target = layout_->window;
        target.top += dy;
        target.bottom += dy;
        if (step && (busy(target) || panel::scan_above(window_, {target, target, target}) != managed_panel::Scan::clear ||
                     !ground() || find_place() != place_)) return;
        if (step && (!cover_previous() || !step->valid() || placing_ || !previous_ || !IsWindowVisible(previous_) || busy(target)))
            return retire_previous();
        doubt();
        covering_.interrupted();
        placing_ = true;
        if (step && busy(target)) {
            placing_ = false;
            return retire_previous();
        }
        const bool placed = SetWindowPos(window_, nullptr, static_cast<int>(target.left), static_cast<int>(*top), 0, 0,
                                         request_window::managed_move_flags | SWP_NOSIZE) != FALSE;
        placing_ = false;
        if (!placed) {
            place_.reset();
            return retire_previous();
        }
        if (step) {
            const auto now = world_.clock();
            next_step_ = now + step_interval_us;
            previous_until_ = now + previous_us;
        }
        anchor_ = anchor;
        moved_ = true;
        for (const auto part : {&layout_->window, &layout_->title, &layout_->status, &layout_->toggle, &layout_->stop, &layout_->fold}) {
            part->top += dy;
            part->bottom += dy;
        }
    }

    bool key(WPARAM code, bool local) {
        if (!place_ || !layout_) return false;
        const auto anchor = panel::key_anchor(code, place_->work, place_->dpi, indicator::center(layout_->window).y);
        if (!anchor) return false;
        if (!drag_ && local) { slide(*anchor); look(); }
        return true;
    }

    bool pointer(HWND from, UINT message, WPARAM buttons, LPARAM point) {
        if (message == WM_CAPTURECHANGED || message == WM_CANCELMODE) {
            if (drag_ && drag_->from == from) { cancel_drag(); look(); }
            return false;
        }
        if (!panel::pointer_message(message)) return false;
        const auto input = take_input(from, message, buttons, point);
        if (drag_ && panel::contact_expired(drag_->input, drag_->last_pointer, world_.clock())) {
            cancel_drag(); // A late up may beat the timer. Never turn it into a click.
            look();
        }
        if (message == WM_MOUSEMOVE && from == controls_.toggle && input == PanelInput::mouse && world_.local_hover)
            world_.local_hover();
        // A second down on Details is another click. On the fold button it would undo the first click.
        if (message == WM_LBUTTONDBLCLK && from != controls_.toggle) return true;
        if (message == WM_LBUTTONDOWN || message == WM_LBUTTONDBLCLK) {
            if ((input != PanelInput::mouse && input != PanelInput::contact) || !layout_ || !place_ ||
                placing_ || drag_ || stop_held() || !IsWindowVisible(from)) return true;
            POINT at{static_cast<short>(LOWORD(point)), static_cast<short>(HIWORD(point))};
            if (!ClientToScreen(from, &at)) return true;
            SetCapture(from);
            if (GetCapture() == from) {
                drag_ = Drag{from, at.y, indicator::center(layout_->window).y, input, world_.clock()};
                if (from != window_) SendMessageW(from, BM_SETSTATE, TRUE, 0);
            }
            return true;
        }
        if (!drag_ || drag_->from != from) return message == WM_LBUTTONUP;
        if (input != drag_->input) return true;
        drag_->last_pointer = world_.clock();
        POINT at{static_cast<short>(LOWORD(point)), static_cast<short>(HIWORD(point))};
        if (message == WM_LBUTTONUP || !(buttons & MK_LBUTTON)) {
            RECT client{};
            const bool click = message == WM_LBUTTONUP && !drag_->moved && (from != window_ || (layout_ && layout_->handle)) &&
                               GetClientRect(from, &client) && PtInRect(&client, at);
            cancel_drag();
            if (click) press(from == window_ ? controls_.fold : from); else look();
            return true;
        }
        if (!place_ || !layout_ || (from != window_ && !layout_->handle) || !ClientToScreen(from, &at)) return true;
        const auto dy = at.y - drag_->start;
        if (!drag_->moved && std::abs(dy) < panel::scale(4, place_->dpi)) return true;
        if (!std::exchange(drag_->moved, true)) doubt();
        slide(panel::anchor_at(place_->work, drag_->center + dy));
        // Continuous pointer traffic can keep WM_TIMER waiting. Still check the cover and the panel heartbeat.
        const auto now = world_.clock();
        if (now - last_motion_look_ >= 100'000) { last_motion_look_ = now; look(); }
        return true;
    }

    void press(HWND button) {
        if (button == controls_.stop) return lose(PanelLoss::stop);
        if (placing_ || !layout_ || state() == PanelState::lost || drag_ || stop_held() || !IsWindowVisible(button)) return;
        if (button == controls_.fold) handle_ = !layout_->handle;
        else if (button == controls_.toggle) {
            folded_ = !drawn_as_->folded;
            place_.reset(); // A forced compact layout may already have the requested flag.
        }
        else return;
        look();
    }

    LRESULT dispatch(UINT message, WPARAM wparam, LPARAM lparam) {
        switch (message) {
        case WM_HOTKEY:
            if (wparam == focus_tab && hotkey_ && !InSendMessage() && !((GetKeyState(VK_RMENU) | GetAsyncKeyState(VK_RMENU)) & 0x8000) &&
                ground() && IsWindowVisible(window_) && SetForegroundWindow(window_))
                SetFocus(controls_.fold);
            return 0;
        case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK: case WM_LBUTTONUP: case WM_MOUSEMOVE: case WM_CAPTURECHANGED: case WM_CANCELMODE:
            if (pointer(window_, message, wparam, lparam)) return 0;
            break;
        case WM_SETCURSOR:
            if (reinterpret_cast<HWND>(wparam) == window_ && LOWORD(lparam) == HTCLIENT) {
                SetCursor(LoadCursorW(nullptr, IDC_SIZENS));
                return TRUE;
            }
            break;
        case WM_MOUSEACTIVATE: return request_window::managed_mouse_activate;
        case WM_COMMAND: {
            const auto button = reinterpret_cast<HWND>(lparam);
            const bool stop = button && LOWORD(wparam) == panel::stop_id && button == controls_.stop;
            if (stop && (HIWORD(wparam) == BN_CLICKED || HIWORD(wparam) == BN_DOUBLECLICKED)) press(button);
            if (!lparam && LOWORD(wparam) == IDOK && focused() == controls_.stop) press(controls_.stop);
            return 0;
        }
        case WM_DRAWITEM: return draw_part(*reinterpret_cast<const DRAWITEMSTRUCT*>(lparam));
        case WM_PAINT: draw_under(); return 0;
        case WM_ERASEBKGND: return 1;
        case WM_CTLCOLORBTN: case WM_CTLCOLORSTATIC:
            if (drawn_as_) SetDCBrushColor(reinterpret_cast<HDC>(wparam), drawn_as_->colors.surface);
            return reinterpret_cast<LRESULT>(GetStockObject(DC_BRUSH));
        case WM_NCCALCSIZE: return 0; // The tab has no frame of the old kind, and nothing draws one.
        case WM_NCPAINT: return 0;
        case WM_NCACTIVATE: return TRUE;
        case WM_ACTIVATE: keyboard_moved(); return 0;
        case WM_CLOSE: lose(PanelLoss::closed); return 0;
        case close_message: {
            // Windows hands out posted messages before a click that came earlier. Whoever has already pressed Stop is heard first.
            MSG waiting{};
            for (int count = 0; count < 64 && PeekMessageW(&waiting, nullptr, 0, 0, PM_REMOVE | PM_QS_INPUT); ++count) handle(waiting, true);
            closing_ = true;
            PostQuitMessage(0);
            return 0;
        }
        case WM_DESTROY:
            if (!closing_) { lose(PanelLoss::destroyed); window_ = nullptr; PostQuitMessage(0); }
            return 0;
        case WM_TIMER:
            if (wparam == look_timer) {
                // A background window can miss the release outside its bounds. Never turn a missed release into a click.
                // A promoted touch or pen contact has no mouse switch. Bound a lost release by its last local contact.
                if (drag_ && (GetCapture() != drag_->from || (drag_->input == PanelInput::mouse && !primary_down()) ||
                              panel::contact_expired(drag_->input, drag_->last_pointer, world_.clock()))) cancel_drag();
                if (!hotkey_ && world_.clock() >= retry_shortcut_) register_shortcut();
                look();
            }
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
    panel::Controls controls_;
    WNDPROC button_proc_ = nullptr;
    const MSG* input_ = nullptr; // Only for the current dispatch from PM_QS_INPUT.
    HWND hover_ = nullptr; // The button under the mouse.
    ComPtr<IAccPropServices> said_aloud_;
    panel::Drawing drawing_;
    panel::Glow glow_;
    std::unique_ptr<panel::Lettering> letters_;
    panel::Corners corners_ = panel::Corners::own;
    bool folded_ = true, handle_ = false, hotkey_ = false, moved_ = false;
    std::int64_t anchor_ = panel::anchor_units / 3;
    std::optional<Drag> drag_;
    panel::Contacts contacts_;
    HWND previous_ = nullptr;
    RECT previous_button_{};
    bool previous_handle_ = false;
    std::uint64_t previous_until_ = 0, next_step_ = 0;
    std::uint64_t last_motion_look_ = 0;
    std::uint64_t retry_shortcut_ = 0;
    panel::Covering covering_;
    std::wstring title_, status_, fold_caption_;
    bool control_ = false; // What the second one says.
    std::optional<Place> place_, drawn_as_; // The second one stays while the first one is being changed.
    std::optional<panel::Layout> layout_;
    HPOWERNOTIFY power_ = nullptr;
    bool notified_ = false, display_on_ = false, locked_ = false, placing_ = false, closing_ = false, com_ = false;
    bool broken_ = false; // The first look found something that does not belong to the tab, and the second one is due.
    unsigned drawn_ = 0;  // Every part whose last drawing has succeeded.
    std::uint64_t waiting_since_ = 0, shown_at_ = 0;
};

class WindowsPanel final : public PanelPort {
public:
    explicit WindowsPanel(PanelWorld world) : clock_(world.clock) {
        shared_->evidence.state = PanelState::starting;
        shared_->evidence.beat = world.clock();
        thread_ = std::thread([shared = shared_, world = std::move(world)] { Panel(shared, world).run(); });
    }
    void move_tab(bool down, std::function<bool()> valid) override {
        const auto requested = clock_();
        const std::scoped_lock held(shared_->lock);
        if (shared_->closing || !shared_->window || shared_->deciding || !valid) return;
        shared_->step.emplace(TabStep{down, requested, std::move(valid)});
        shared_->deciding = true;
        if (!PostMessageW(shared_->window, WM_NULL, 0, 0)) { // Wake only. The panel reads the private request itself.
            shared_->step.reset();
            shared_->deciding = false;
        }
    }
    bool deciding_step() const noexcept override { return shared_->deciding; }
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
    const std::function<std::uint64_t()> clock_;
    const std::shared_ptr<Shared> shared_ = std::make_shared<Shared>();
    std::thread thread_;
};

} // namespace

std::unique_ptr<PanelPort> windows_panel(PanelWorld world) { return std::make_unique<WindowsPanel>(std::move(world)); }

std::unique_ptr<PanelPort> session_panel(std::uint32_t session, std::function<std::uint64_t()> clock, std::function<bool()> control, std::function<void()> news, std::uint32_t position) {
    PanelWorld world;
    world.clock = std::move(clock);
    world.ordinary = [session] { return ordinary_desktop(session); };
    world.news = std::move(news);
    world.control = std::move(control);
    world.position = position;
    return windows_panel(std::move(world));
}

} // namespace frontera::secure_console
