#pragma once

// What the Stop panel of the open desktop looks like, and how one look proves it: two lines of text and one button. It has the
// place and the size of the panel of the attended sessions, whose files belong to a program that is already accepted, so they are
// only read here. Everything that is on this panel is looked at, and one part that does not fit is enough for a no.

#include "managed_panel_win32.hpp"

#include <optional>
#include <string>

namespace frontera::secure_console::panel {

using managed_panel::Check;
using managed_panel::Rect;

inline constexpr int title_id = 101, status_id = 102, stop_id = 104;
inline constexpr auto status_text = L"Can see and control this PC", stop_text = managed_panel::stop_caption;

// How long the panel has been there. It only informs.
inline std::wstring title_text(std::uint64_t seconds) {
    const auto counted = managed_panel::staff_title(seconds);
    return std::wstring(L"IT support connected ") + (counted.data() + counted.size() - 6);
}

struct Layout {
    Rect window, client, title, status, stop;
    constexpr bool operator==(const Layout&) const = default;
};

// Both lines reach up to Stop.
constexpr std::optional<Layout> dock(const Rect& work, unsigned dpi, managed_panel::Insets frame) {
    const auto shared = managed_panel::dock(work, dpi, false, frame);
    if (!shared) return std::nullopt;
    Layout made{shared->window, shared->client, shared->title, shared->status, shared->stop};
    made.title.right = made.status.right = shared->toggle.right;
    if (!managed_panel::contains(made.client, made.title) || !managed_panel::contains(made.client, made.status) || !managed_panel::contains(made.client, made.stop) ||
        managed_panel::overlaps(made.title, made.stop) || managed_panel::overlaps(made.status, made.stop) || managed_panel::overlaps(made.title, made.status)) return std::nullopt;
    return made;
}

// Nothing when a word would be cut off with this very font.
inline std::optional<Layout> verified_layout(const Rect& work, unsigned dpi, HDC dc, HFONT font, const std::wstring& title) {
    RECT frame{};
    if (!dc || !font || !AdjustWindowRectExForDpi(&frame, request_window::managed_style, FALSE, request_window::managed_ex_style, dpi)) return std::nullopt;
    const auto plan = dock(work, dpi, {-frame.left, -frame.top, frame.right, frame.bottom});
    const auto before = plan ? SelectObject(dc, font) : nullptr;
    if (!before || before == HGDI_ERROR) return std::nullopt;
    const auto fits = [dc](std::wstring_view text, const Rect& into) {
        SIZE size{};
        return GetTextExtentPoint32W(dc, text.data(), static_cast<int>(text.size()), &size) && size.cx > 0 && size.cy > 0 && size.cx <= into.width() && size.cy <= into.height();
    };
    const bool all = fits(title, plan->title) && fits(status_text, plan->status) && fits(stop_text, plan->stop);
    SelectObject(dc, before);
    return all ? plan : std::nullopt;
}

struct Controls { HWND title = nullptr, status = nullptr, stop = nullptr; };

inline Controls make_controls(HWND window, HINSTANCE instance, const std::wstring& title) {
    const auto child = [&](const wchar_t* kind, const wchar_t* text, DWORD style, int id) {
        return CreateWindowExW(0, kind, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
    };
    return {child(L"STATIC", title.c_str(), SS_LEFT, title_id), child(L"STATIC", status_text, SS_LEFT, status_id), child(L"BUTTON", stop_text, BS_PUSHBUTTON, stop_id)};
}

// Puts every part where it belongs and shows the panel, without taking the keyboard from anybody.
inline bool arrange(HWND window, const Controls& controls, const Layout& layout, HFONT font) {
    const auto move = [](HWND it, const Rect& to, const Rect& origin) {
        return SetWindowPos(it, nullptr, static_cast<int>(to.left - origin.left), static_cast<int>(to.top - origin.top), static_cast<int>(to.width()), static_cast<int>(to.height()),
                            request_window::managed_move_flags) != FALSE;
    };
    for (const auto child : {controls.title, controls.status, controls.stop}) SendMessageW(child, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    return move(controls.title, layout.title, layout.client) && move(controls.status, layout.status, layout.client) && move(controls.stop, layout.stop, layout.client) && move(window, layout.window, {}) &&
           SetWindowPos(window, nullptr, 0, 0, 0, 0, request_window::managed_show_flags) && RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
}

// One complete look, with the rules and in the order of managed_panel::inspect and classify: first everything that the panel is,
// then what lies above it, and at last whether a click on Stop reaches Stop.
inline Check inspect(HWND window, std::wstring_view type, const void* owner, HMONITOR monitor, UINT dpi, HFONT font, const Layout& layout, const Controls& controls, const std::wstring& title) {
    if (!request_window::panel_identity(window, type, owner) || !managed_panel::visible_window(window) || GetDpiForWindow(window) != dpi ||
        MonitorFromWindow(window, MONITOR_DEFAULTTONULL) != monitor) return Check::structural;
    const auto bounds = [](HWND item, Rect& into) {
        RECT rect{};
        if (!GetWindowRect(item, &rect)) return false;
        into = {rect.left, rect.top, rect.right, rect.bottom};
        return true;
    };
    Layout actual{};
    RECT client{};
    if (!GetClientRect(window, &client) || !bounds(window, actual.window) || !bounds(controls.title, actual.title) || !bounds(controls.status, actual.status) || !bounds(controls.stop, actual.stop)) return Check::structural;
    POINT origin{client.left, client.top}, end{client.right, client.bottom};
    if (!ClientToScreen(window, &origin) || !ClientToScreen(window, &end)) return Check::structural;
    actual.client = {origin.x, origin.y, end.x, end.y};
    if (actual != layout || !managed_panel::control_is(controls.title, window, title_id, false, title, font) || !managed_panel::control_is(controls.status, window, status_id, false, status_text, font) ||
        !managed_panel::control_is(controls.stop, window, stop_id, true, stop_text, font)) return Check::structural;

    const auto middle = indicator::center(actual.stop);
    const bool hit = WindowFromPoint({static_cast<LONG>(middle.x), static_cast<LONG>(middle.y)}) == controls.stop;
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
    // The shared scan knows three places that nothing may cover. This panel has two, so Stop is named twice and none is left empty.
    const Rect text{actual.title.left, actual.title.top, actual.status.right, actual.status.bottom};
    const auto scan = managed_panel::scan_windows_above(window, {text, actual.stop, actual.stop}, frame, cloaked);
    if (scan == managed_panel::Scan::covered) return Check::covered;
    if (scan != managed_panel::Scan::clear) return Check::uncertain;
    return hit ? Check::clear : Check::missed;
}

} // namespace frontera::secure_console::panel
