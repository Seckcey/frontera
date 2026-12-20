#pragma once

// The two sizes of the Stop tab and its edge handle. A handle is allowed only where the real tab also fits.

#include "managed_panel_win32.hpp"
#include "secure_console_panel.hpp"

#include <algorithm>
#include <cwchar>
#include <optional>
#include <set>
#include <string>

namespace frontera::secure_console::panel {

using managed_panel::Check;
using managed_panel::Rect;
using managed_panel::scale;

inline constexpr int title_id = 101, status_id = 102, toggle_id = 103, stop_id = 104, fold_id = 105;
inline constexpr auto stop_text = managed_panel::stop_caption;

// ---- what it says

inline constexpr std::wstring_view long_title = L"IT support connected", short_title = L"IT support";

// How long the tab has been there. It only informs.
inline std::wstring time_text(std::uint64_t seconds) {
    wchar_t text[32]{};
    if (seconds < 3'600) swprintf_s(text, L"%02llu:%02llu", seconds / 60, seconds % 60);
    else swprintf_s(text, L"%llu:%02llu:%02llu", seconds / 3'600, seconds / 60 % 60, seconds % 60);
    return text;
}
inline std::wstring title_text(bool folded, std::uint64_t seconds) {
    return folded ? std::wstring(short_title) : std::wstring(long_title) + L" " + time_text(seconds);
}
constexpr const wchar_t* status_text(bool folded, bool control) {
    return folded ? (control ? L"View + control" : L"View only") : (control ? L"Can see and control this PC" : L"Can see this PC");
}
// It is only drawn as an arrow. These words are for whoever has the screen read out.
constexpr const wchar_t* toggle_text(bool folded) { return folded ? L"Show details" : L"Hide details"; }
inline constexpr auto fold_text = L"Fold tab";
constexpr const wchar_t* handle_text(bool control) {
    return control ? L"Connected \u00b7 Control on \u00b7 Show Stop" : L"Connected \u00b7 View only \u00b7 Show Stop";
}

constexpr bool pointer_message(UINT message) {
    return message == WM_MOUSEMOVE || message == WM_LBUTTONDOWN || message == WM_LBUTTONDBLCLK || message == WM_LBUTTONUP;
}

// A previous hardware hover must never vouch for a posted or sent message, even with an identical source.
constexpr PanelInput local_source(UINT message, INPUT_MESSAGE_SOURCE source, bool input_queue, bool sent) {
    if (!input_queue || sent || source.originId != IMO_HARDWARE) return PanelInput::other;
    if (message == WM_KEYDOWN && source.deviceType == IMDT_KEYBOARD) return PanelInput::keyboard;
    if (!pointer_message(message)) return PanelInput::other;
    if (source.deviceType == IMDT_MOUSE || source.deviceType == IMDT_TOUCHPAD) return PanelInput::mouse;
    if (source.deviceType == IMDT_TOUCH || source.deviceType == IMDT_PEN) return PanelInput::contact;
    return PanelInput::other;
}

inline constexpr std::uint64_t contact_idle_us = 2'000'000;
constexpr bool contact_expired(PanelInput input, std::uint64_t last, std::uint64_t now) {
    return input == PanelInput::contact && now >= last && now - last >= contact_idle_us;
}

// Track every pointer on the panel, even when there is no promoted mouse
// message. A drag timing out is not evidence that the pen or finger lifted.
class Contacts {
public:
    void hear(UINT message, WPARAM flags) {
        const auto id = GET_POINTERID_WPARAM(flags);
        switch (message) {
        case WM_POINTERDOWN: case WM_POINTERUPDATE: case WM_POINTERUP: case WM_POINTERCAPTURECHANGED:
            if (message == WM_POINTERUP || message == WM_POINTERCAPTURECHANGED ||
                IS_POINTER_CANCELED_WPARAM(flags) || !IS_POINTER_INCONTACT_WPARAM(flags)) active_.erase(id);
            else active_.insert(id);
            break;
        }
    }
    bool any() const { return !active_.empty(); }
private:
    std::set<UINT32> active_;
};

// ---- where it is

struct Size {
    std::int64_t width = 0, height = 0;
    constexpr bool operator==(const Size&) const = default;
};
struct Needs { Size title, status, stop, handle; }; // The room that the words take up with the fonts of this very screen.

struct Layout {
    Rect window, title, status, toggle, stop, fold;
    bool handle = false;
    constexpr bool operator==(const Layout&) const = default;
};

// The colored bar in front of the words of the large size, and the space behind it.
inline constexpr int bar_width = 3, bar_height = 22, bar_space = 10;
// The tab cuts its own corners like this where Windows does not round them. Windows 11 does, by as much as it likes, and nobody can
// see by how much. So every part of the tab is clear of this larger arc in any case.
inline constexpr int own_corner = 12;

// The requested center belongs to the session. Clamp the actual window, without losing that request on a shorter display.
inline constexpr std::int64_t anchor_units = 3'000'000;
constexpr std::int64_t anchor_at(const Rect& work, std::int64_t y) {
    return ((std::clamp(y, work.top, work.bottom) - work.top) * anchor_units + work.height() - 1) / work.height();
}
constexpr std::int64_t center_at(const Rect& work, std::int64_t anchor) {
    return work.top + anchor * work.height() / anchor_units;
}
// Docking and a live slide must have identical limits. The obstruction check covers the text as well
// as the buttons. The two lines can extend a pixel beyond Stop, with the odd pixel at the bottom.
constexpr std::optional<std::int64_t> tab_top(const Rect& work, unsigned dpi, std::int64_t anchor,
                                               std::int64_t height, std::int64_t content) {
    const auto above = (height - content + 1) / 2;
    const auto below = height - content - above;
    const auto first = work.top + std::max(above, scale(8, dpi)) - above;
    const auto last = work.bottom - height - (std::max(below, scale(8, dpi)) - below);
    if (first > last) return std::nullopt;
    return std::clamp(center_at(work, anchor) - height / 2, first, last);
}
constexpr std::optional<std::int64_t> key_anchor(WPARAM key, const Rect& work, unsigned dpi, std::int64_t center) {
    switch (key) {
    case VK_HOME: return 0;
    case VK_END: return anchor_units;
    case VK_UP: return anchor_at(work, center - scale(24, dpi));
    case VK_DOWN: return anchor_at(work, center + scale(24, dpi));
    default: return std::nullopt;
    }
}

// Larger words make it larger, Stop too, and nothing is ever smaller than it was designed. Stop does not depend on the size of the tab.
constexpr std::optional<Layout> dock(const Rect& work, unsigned dpi, bool folded, const Needs& needs, std::int64_t anchor = anchor_units / 3) {
    if (!dpi || !work.nonempty()) return std::nullopt;
    const auto at = [dpi](int dip) { return scale(dip, dpi); };
    const auto stop_width = std::max(at(indicator::stop_width_dip), needs.stop.width + 2 * at(12));
    const auto stop_height = std::max(at(indicator::stop_height_dip), needs.stop.height + 2 * at(8));
    const auto measured = std::max(needs.title.width, needs.status.width);
    // On a narrow work area spend less room on the two arrows and margins. Keep all the words and the full Stop target.
    const bool narrow = folded && work.width() < at(12) + at(6) + at(32) + 3 * at(4) + stop_width + at(44) + std::max(at(110), measured) + at(12);
    const auto text_width = std::max(folded ? at(narrow ? 96 : 110) : at(238 - bar_width - bar_space), measured);
    const auto text_height = std::max(at(folded ? 40 : 48), needs.title.height + needs.status.height);

    const auto above = std::max(at(folded ? 6 : 17), (text_height - stop_height) / 2 + at(folded ? 5 : 12));
    const auto window_top = tab_top(work, dpi, anchor, stop_height + 2 * above, std::max(stop_height, text_height));
    if (!window_top) return std::nullopt;
    const auto arrow = at(narrow ? 24 : 32);
    const auto gap = at(narrow ? 3 : 4), margin = at(narrow ? 8 : 6);
    const auto right = work.right - (narrow ? 0 : at(12)) - margin - arrow - gap;
    const auto top = *window_top + above;
    const Rect stop{right - stop_width, top, right, top + stop_height};
    const Rect fold{right + gap, stop.top, right + gap + arrow, stop.bottom};
    const Rect toggle{stop.left - gap - at(narrow ? 24 : 44), stop.top, stop.left - gap, stop.bottom};
    const auto text_right = toggle.left - (folded ? gap : at(8)), text_left = text_right - text_width;
    const auto text_top = stop.top - (text_height - stop_height) / 2; // Both lines together are as high in the tab as Stop is.
    const auto line = text_top + (text_height + needs.title.height - needs.status.height) / 2;
    const Rect window{text_left - (folded ? at(narrow ? 5 : 12) : at(16) + at(bar_width) + at(bar_space)), stop.top - above, fold.right + margin, stop.bottom + above};
    const Layout made{window, {text_left, text_top, text_right, line}, {text_left, line, text_right, text_top + text_height}, toggle, stop, fold};

    for (const auto& part : {made.title, made.status, made.toggle, made.stop, made.fold})
        if (!managed_panel::contains(window, part)) return std::nullopt;
    if (!managed_panel::contains(work, window) || managed_panel::overlaps(made.title, made.status) || managed_panel::overlaps(made.title, toggle) ||
        managed_panel::overlaps(made.status, toggle) || managed_panel::overlaps(toggle, stop)) return std::nullopt;
    return made;
}

// The four hidden children stay at their verified restore coordinates. Only the fifth button is on the handle.
constexpr std::optional<Layout> as_handle(const Rect& work, unsigned dpi, Layout tab, Size words, std::int64_t anchor) {
    if (!dpi || !words.width || !words.height || !managed_panel::contains(work, tab.window)) return std::nullopt;
    const auto inset = scale(8, dpi); // Keep the entire restore target clear of the edge strips even at Home and End.
    const auto width = std::max(scale(40, dpi), words.height + scale(8, dpi) + 2 * inset);
    const auto height = words.width + scale(42, dpi) + 2 * inset;
    if (height > work.height() || width > work.width()) return std::nullopt;
    const auto top = std::clamp(center_at(work, anchor) - height / 2, work.top, work.bottom - height);
    tab.window = {work.right - width, top, work.right, top + height};
    tab.fold = {tab.window.left + inset, top + inset, work.right - inset, tab.window.bottom - inset};
    tab.handle = true;
    return tab;
}

// No round corner takes a pixel of anything that has to be seen or pressed. A part is clear of it when its own corner is inside the arc.
constexpr bool clear_of_corners(const Layout& layout, std::int64_t radius) {
    for (const auto& part : {layout.fold, layout.title, layout.status, layout.toggle, layout.stop}) {
        if (layout.handle && part != layout.fold) continue;
        const auto x = radius - std::min(part.left - layout.window.left, layout.window.right - part.right);
        const auto y = radius - std::min(part.top - layout.window.top, layout.window.bottom - part.bottom);
        if (x > 0 && y > 0 && x * x + y * y > radius * radius) return false;
    }
    return true;
}

// ---- when something is in front of it

// One time of being covered. It begins with the first look that finds something, and only a whole second of steady proof ends it. So
// something that comes and goes does not start the clock again.
class Covering {
public:
    static constexpr std::uint64_t limit_us = 30'000'000, agree_us = 100'000, steady_us = 1'000'000;

    constexpr bool open() const { return open_; }
    // Something is in front. True when it has been for too long.
    constexpr bool found(std::uint64_t at) {
        if (!std::exchange(open_, true)) since_ = at;
        interrupted();
        return at - since_ >= limit_us;
    }
    // Nothing is in front. True when that counts: at once when nothing ever was, otherwise with the second such look.
    constexpr bool nothing(std::uint64_t at) {
        if (!open_) return true;
        if (!clear_since_) clear_since_ = at;
        if (!steady_since_ && at - *clear_since_ >= agree_us) steady_since_ = at;
        if (!steady_since_) return false;
        if (at - *steady_since_ >= steady_us) *this = {};
        return true;
    }
    // The proof is gone for another reason, so both looks have to come again.
    constexpr void interrupted() { clear_since_.reset(); steady_since_.reset(); }

private:
    bool open_ = false;
    std::uint64_t since_ = 0;
    std::optional<std::uint64_t> clear_since_, steady_since_;
};

// ---- how it is put there

struct Controls { HWND title = nullptr, status = nullptr, toggle = nullptr, stop = nullptr, fold = nullptr; };
struct Fonts { HFONT strong = nullptr, fine = nullptr; }; // The title and both buttons have the strong one.

inline Controls make_controls(HWND window, HINSTANCE instance, const std::wstring& title) {
    const auto child = [&](const wchar_t* kind, const wchar_t* text, DWORD style, int id) {
        return CreateWindowExW(0, kind, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
    };
    return {child(L"STATIC", title.c_str(), SS_OWNERDRAW, title_id), child(L"STATIC", status_text(true, true), SS_OWNERDRAW, status_id),
            child(L"BUTTON", toggle_text(true), BS_OWNERDRAW | WS_TABSTOP, toggle_id), child(L"BUTTON", stop_text, BS_OWNERDRAW | WS_TABSTOP, stop_id),
            child(L"BUTTON", fold_text, BS_OWNERDRAW | WS_TABSTOP, fold_id)};
}

// How the corners of this window become round. `system` is what Windows 11 does itself: smooth, and the window stays whole.
enum class Corners { system, own };

inline HRGN corner_region(const Rect& window, unsigned dpi) {
    const auto across = static_cast<int>(2 * scale(own_corner, dpi));
    return CreateRoundRectRgn(0, 0, static_cast<int>(window.width()) + 1, static_cast<int>(window.height()) + 1, across, across); // Without its last row and column.
}

inline Corners round_window(HWND window, bool system) {
    const auto wanted = DWMWCP_ROUND;
    return system && SUCCEEDED(DwmSetWindowAttribute(window, DWMWA_WINDOW_CORNER_PREFERENCE, &wanted, sizeof(wanted))) ? Corners::system : Corners::own;
}

// Puts every part where it belongs and shows the tab, without taking the keyboard from anybody.
inline bool arrange(HWND window, const Controls& controls, const Layout& layout, const Fonts& fonts, Corners corners, unsigned dpi) {
    const auto move = [](HWND it, const Rect& to, std::int64_t left, std::int64_t top) {
        return SetWindowPos(it, nullptr, static_cast<int>(to.left - left), static_cast<int>(to.top - top), static_cast<int>(to.width()), static_cast<int>(to.height()),
                            request_window::managed_move_flags) != FALSE;
    };
    SendMessageW(controls.title, WM_SETFONT, reinterpret_cast<WPARAM>(fonts.strong), FALSE);
    SendMessageW(controls.status, WM_SETFONT, reinterpret_cast<WPARAM>(fonts.fine), FALSE);
    SendMessageW(controls.toggle, WM_SETFONT, reinterpret_cast<WPARAM>(fonts.strong), FALSE);
    SendMessageW(controls.stop, WM_SETFONT, reinterpret_cast<WPARAM>(fonts.strong), FALSE);
    SendMessageW(controls.fold, WM_SETFONT, reinterpret_cast<WPARAM>(fonts.fine), FALSE);
    if (layout.handle) {
        const auto focus = GetFocus();
        if (focus == controls.stop || focus == controls.toggle) SetFocus(controls.fold);
        for (const auto item : {controls.title, controls.status, controls.toggle, controls.stop}) ShowWindow(item, SW_HIDE);
    }
    DwmFlush(); // All of it goes into the next picture of the screen, so nobody sees it half done.
    if (!move(window, layout.window, 0, 0)) return false;
    const auto left = layout.window.left, top = layout.window.top;
    if (!move(controls.title, layout.title, left, top) || !move(controls.status, layout.status, left, top) || !move(controls.toggle, layout.toggle, left, top) ||
        !move(controls.stop, layout.stop, left, top) || !move(controls.fold, layout.fold, left, top)) return false;
    if (!layout.handle) for (const auto item : {controls.title, controls.status, controls.toggle, controls.stop})
        if (!(GetWindowLongPtrW(item, GWL_STYLE) & WS_VISIBLE)) ShowWindow(item, SW_SHOWNOACTIVATE);
    if (corners == Corners::own) {
        const HRGN region = corner_region(layout.window, dpi);
        if (!region) return false;
        if (!SetWindowRgn(window, region, TRUE)) { DeleteObject(region); return false; } // Otherwise it belongs to Windows now.
    }
    return SetWindowPos(window, nullptr, 0, 0, 0, 0, request_window::managed_show_flags) && RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
}

// ---- how it is proven

// What managed_panel::control_is asks, for a control that the tab draws itself. In addition nothing may be cut off from it.
inline bool control_is(HWND child, HWND parent, int id, bool button, std::wstring_view text, HFONT font, bool shown = true) {
    if (!request_window::local_window(child, button ? L"Button" : L"Static") || GetParent(child) != parent ||
        GetDlgCtrlID(child) != id || GetDlgItem(parent, id) != child || !!IsWindowVisible(child) != shown || !IsWindowEnabled(child)) return false;
    const auto style = GetWindowLongPtrW(child, GWL_STYLE);
    if (!(style & WS_CHILD) || !!(style & WS_VISIBLE) != shown || (style & (WS_DISABLED | WS_MINIMIZE)) ||
        (GetWindowLongPtrW(child, GWL_EXSTYLE) & (WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE))) return false;
    if (button ? (style & BS_TYPEMASK) != BS_OWNERDRAW : (style & SS_TYPEMASK) != SS_OWNERDRAW) return false;
    wchar_t caption[128]{};
    RECT cut{};
    return GetWindowTextW(child, caption, ARRAYSIZE(caption)) > 0 && std::wstring_view(caption) == text &&
        reinterpret_cast<HFONT>(SendMessageW(child, WM_GETFONT, 0, 0)) == font && GetWindowRgnBox(child, &cut) == ERROR;
}

// The window is whole where Windows rounds it, and otherwise cut exactly as it should be. Either way every part is clear of its corners.
inline bool corners_are(HWND window, const Layout& layout, Corners corners, unsigned dpi) {
    if (!clear_of_corners(layout, scale(own_corner, dpi))) return false;
    managed_panel::RegionScratch actual;
    if (!actual.get()) return false;
    const int kind = GetWindowRgn(window, actual.get());
    if (corners == Corners::system) return kind == ERROR; // It has none.
    const HRGN wanted = corner_region(layout.window, dpi);
    const bool same = wanted && kind == COMPLEXREGION && EqualRgn(actual.get(), wanted);
    if (wanted) DeleteObject(wanted);
    return same;
}

inline managed_panel::Scan scan_above(HWND window, const managed_panel::Protected& areas) {
    const auto frame = [](HWND item) -> std::optional<Rect> {
        RECT value{};
        if (FAILED(DwmGetWindowAttribute(item, DWMWA_EXTENDED_FRAME_BOUNDS, &value, sizeof(value)))) return std::nullopt;
        return Rect{value.left, value.top, value.right, value.bottom};
    };
    const auto cloaked = [](HWND item) -> std::optional<bool> {
        DWORD value = 0;
        if (FAILED(DwmGetWindowAttribute(item, DWMWA_CLOAKED, &value, sizeof(value)))) return std::nullopt;
        return value != 0;
    };
    return managed_panel::scan_windows_above(window, areas, frame, cloaked);
}

// What the tab knows about itself, next to its place.
struct Expected {
    HMONITOR monitor = nullptr;
    UINT dpi = 0;
    Corners corners = Corners::own;
    Fonts fonts;
    std::wstring_view title, status, toggle, fold;
    bool drawn = false; // Every part has been drawn since it was put there, and the last time without a fault.
};

// One complete look, with the rules and in the order of managed_panel::inspect and classify: first everything that the tab is, then
// what lies above it, and at last whether a click on one of the buttons reaches it.
inline Check inspect(HWND window, std::wstring_view type, const void* owner, const Expected& known, const Layout& layout, const Controls& controls) {
    if (!known.drawn || !request_window::panel_identity(window, type, owner) || !managed_panel::visible_window(window) || GetDpiForWindow(window) != known.dpi ||
        MonitorFromWindow(window, MONITOR_DEFAULTTONULL) != known.monitor) return Check::structural;
    const auto bounds = [](HWND item, Rect& into) {
        RECT rect{};
        if (!GetWindowRect(item, &rect)) return false;
        into = {rect.left, rect.top, rect.right, rect.bottom};
        return true;
    };
    Layout actual{};
    actual.handle = layout.handle;
    RECT client{};
    if (!GetClientRect(window, &client) || !bounds(window, actual.window) || !bounds(controls.title, actual.title) || !bounds(controls.status, actual.status) ||
        !bounds(controls.toggle, actual.toggle) || !bounds(controls.stop, actual.stop) || !bounds(controls.fold, actual.fold)) return Check::structural;
    POINT origin{client.left, client.top}, end{client.right, client.bottom};
    if (!ClientToScreen(window, &origin) || !ClientToScreen(window, &end)) return Check::structural;
    const Rect inside{origin.x, origin.y, end.x, end.y}; // The tab has no frame, so this is all of it.
    if (actual != layout || inside != layout.window || !corners_are(window, layout, known.corners, known.dpi) ||
        !control_is(controls.title, window, title_id, false, known.title, known.fonts.strong, !layout.handle) ||
        !control_is(controls.status, window, status_id, false, known.status, known.fonts.fine, !layout.handle) ||
        !control_is(controls.toggle, window, toggle_id, true, known.toggle, known.fonts.strong, !layout.handle) ||
        !control_is(controls.stop, window, stop_id, true, stop_text, known.fonts.strong, !layout.handle) ||
        !control_is(controls.fold, window, fold_id, true, known.fold, known.fonts.fine))
        return Check::structural;

    // The middle and four points close to the corners.
    const auto reached = [&](const Rect& part, auto&& found) {
        const auto in = scale(4, known.dpi);
        const auto middle = indicator::center(part);
        for (const auto& point : {middle, indicator::Point{part.left + in, part.top + in}, {part.right - 1 - in, part.top + in}, {part.left + in, part.bottom - 1 - in}, {part.right - 1 - in, part.bottom - 1 - in}})
            if (!found(POINT{static_cast<LONG>(point.x), static_cast<LONG>(point.y)})) return false;
        return true;
    };
    const auto pressed = [](HWND button) { return [button](POINT at) { return WindowFromPoint(at) == button; }; };
    // A line of text lets every click through, so Windows is asked which part of the tab is on top there.
    const auto read = [&](HWND line) { return [window, line, origin](POINT at) { return ChildWindowFromPointEx(window, {at.x - origin.x, at.y - origin.y}, CWP_SKIPINVISIBLE) == line; }; };
    const bool hit = reached(actual.fold, pressed(controls.fold)) && (layout.handle ||
        (reached(actual.stop, pressed(controls.stop)) && reached(actual.toggle, pressed(controls.toggle)) &&
         reached(actual.title, read(controls.title)) && reached(actual.status, read(controls.status))));
    const Rect text{actual.title.left, actual.title.top, actual.status.right, actual.status.bottom};
    const Rect buttons{actual.stop.left, actual.stop.top, actual.fold.right, actual.stop.bottom};
    const managed_panel::Protected areas = layout.handle ? managed_panel::Protected{actual.fold, actual.fold, actual.fold}
                                                       : managed_panel::Protected{text, actual.toggle, buttons};
    const auto scan = scan_above(window, areas);
    if (scan == managed_panel::Scan::covered) return Check::covered;
    if (scan != managed_panel::Scan::clear) return Check::uncertain;
    return hit ? Check::clear : Check::missed;
}

} // namespace frontera::secure_console::panel
