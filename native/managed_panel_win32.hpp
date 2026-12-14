#pragma once

#include "managed_panel.hpp"
#include "managed_stop.hpp"
#include "request_window.hpp"

#include <cwchar>

namespace frontera::managed_panel {

// The value is a plain number, never a pointer. SetPropW can fail.
inline bool write_stop(HWND panel, const wchar_t* property, std::uint64_t number) {
    static_assert(sizeof(HANDLE) == sizeof(std::uint64_t), "the observer tick is one 64-bit window property");
    return SetPropW(panel, property, reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(number))) != FALSE;
}

// Attach the recorded first cause to the panel for a read-only observer. The panel can be gone by
// the time a retry runs, so ownership is checked each time. Only tests replace the writer.
template <class Write = decltype(&write_stop)>
bool publish_stop(HWND panel, std::wstring_view type, const void* owner, const managed::FirstCause& first,
                  managed::StopPublication& publication, Write write = &write_stop) {
    if (!publication.due(first) || !request_window::local_window(panel, type) ||
        GetWindowLongPtrW(panel, GWLP_USERDATA) != reinterpret_cast<LONG_PTR>(owner)) return publication.committed();
    return publication.attempt(first, [&](const wchar_t* property, std::uint64_t number) {
        return write(panel, property, number);
    });
}

// Window properties must be removed before WM_NCDESTROY returns. Nothing is attached after that.
inline void withdraw_stop(HWND panel, managed::StopPublication& publication) {
    publication.close();
    RemovePropW(panel, managed::stop_cause_property);
    RemovePropW(panel, managed::stop_tick_property);
}

// Reads the windows above our topmost panel for walk_above: the z-order, visibility and rectangle here,
// and the visible frame and cloaking through `frame` and `cloaked`, which the host reads from DWM only
// for a window whose rectangle touches a protected area. Nothing else of another window is read and
// nothing is changed. The top is known only from GW_HWNDFIRST of a valid topmost panel, and the walk
// ends only on that window once the same query still returns it and nothing is above it. A step that
// finds no window before then, including one from a window that no longer exists, is a failed step.
template <class Frame, class Cloaked>
Scan scan_windows_above(HWND panel, const Protected& areas, Frame frame, Cloaked cloaked) {
    const auto topmost = [panel] {
        return IsWindow(panel) && (GetWindowLongPtrW(panel, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
    };
    return walk_above(panel, areas,
        [&] { return topmost() ? GetWindow(panel, GW_HWNDFIRST) : HWND{}; },
        [](HWND window) { return GetWindow(window, GW_HWNDPREV); },
        [&](HWND top) {
            return GetWindow(panel, GW_HWNDFIRST) == top && !GetWindow(top, GW_HWNDPREV) && IsWindow(top) && topmost();
        },
        [&](HWND window) {
            return read_above(areas, [window] { return IsWindowVisible(window) && !IsIconic(window); },
                [window]() -> std::optional<Rect> {
                    RECT rect{};
                    if (!GetWindowRect(window, &rect)) return std::nullopt;
                    return Rect{rect.left, rect.top, rect.right, rect.bottom};
                },
                [&] { return frame(window); }, [&] { return cloaked(window); });
        });
}

inline HFONT create_font(unsigned dpi) {
    return dpi ? CreateFontW(-static_cast<int>(scale(15, dpi)), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, FF_DONTCARE, L"Segoe UI") : nullptr;
}

inline std::optional<Layout> verified_layout(const Rect& work, unsigned dpi, bool collapsed,
                                             Stage stage, HDC dc, HFONT font) {
    RECT frame{};
    if (!dc || !font || !AdjustWindowRectExForDpi(&frame, request_window::managed_style, FALSE,
                                                  request_window::managed_ex_style, dpi)) return std::nullopt;
    const auto plan = dock(work, dpi, collapsed, {-frame.left, -frame.top, frame.right, frame.bottom});
    if (!plan) return std::nullopt;
    const auto previous = SelectObject(dc, font);
    if (!previous || previous == HGDI_ERROR) return std::nullopt;
    const auto fits = [dc](const wchar_t* text, const Rect& bounds) {
        SIZE measured{};
        return GetTextExtentPoint32W(dc, text, static_cast<int>(wcslen(text)), &measured) &&
            measured.cx > 0 && measured.cy > 0 && measured.cx <= bounds.width() && measured.cy <= bounds.height();
    };
    const auto text = captions(stage);
    const bool ok = fits(text.title, plan->title) && fits(text.status, plan->status) &&
        fits(toggle_caption(collapsed), plan->toggle) && fits(stop_caption, plan->stop);
    SelectObject(dc, previous);
    return ok ? plan : std::nullopt;
}

} // namespace frontera::managed_panel
