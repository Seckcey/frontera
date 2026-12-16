#pragma once

#include "managed_panel.hpp"
#include "managed_stop.hpp"
#include "request_window.hpp"

#include <dwmapi.h>
#include <cwchar>

namespace frontera::managed_panel {

// Opening Start can temporarily divert both button hits even when the entire panel
// is unobscured. Only a hit miss with a complete clear scan may defer the existing
// single reinspection. The staff STA dispatches no messages, input, new frames or
// lease replies while waiting. Cancellation and local button input end the wait.
inline constexpr DWORD staff_hit_settle_ms = 120;
inline bool settle_staff_hit(Check failure, HANDLE cancellation) {
    if (failure != Check::missed) return true;
    constexpr DWORD input = QS_MOUSEBUTTON | QS_KEY | QS_TOUCH | QS_POINTER;
    return cancellation && MsgWaitForMultipleObjectsEx(1, &cancellation, staff_hit_settle_ms,
        input, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT;
}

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

// A region this code created itself, deleted on every path. No other GDI object is ever deleted here.
class RegionScratch {
public:
    RegionScratch() : handle_(CreateRectRgn(0, 0, 0, 0)) {}
    // Only for a rectangle already checked against GDI coordinates.
    explicit RegionScratch(const Rect& rect)
        : handle_(CreateRectRgn(static_cast<int>(rect.left), static_cast<int>(rect.top),
                                static_cast<int>(rect.right), static_cast<int>(rect.bottom))) {}
    RegionScratch(const RegionScratch&) = delete;
    RegionScratch& operator=(const RegionScratch&) = delete;
    ~RegionScratch() {
        if (handle_) DeleteObject(handle_);
    }
    HRGN get() const { return handle_; }

private:
    HRGN handle_;
};

// What must hold, unchanged, directly before and after the region reads of one window above the panel:
// the same live top-level window beside the panel, of the same thread and process, shown, not minimized,
// not a child and not mirrored, per-monitor v2 aware like the panel and this thread, at the panel's
// nonzero DPI, with the same rectangle. It is only compared, never kept or reported.
struct RegionFacts {
    DWORD thread = 0;
    DWORD process = 0;
    LONG_PTR style = 0;
    LONG_PTR ex_style = 0;
    UINT dpi = 0;
    Rect bounds{};
    bool operator==(const RegionFacts&) const = default;
};

inline std::optional<RegionFacts> region_facts(HWND panel, HWND window) {
    const auto aware = [](DPI_AWARENESS_CONTEXT context) {
        return context && AreDpiAwarenessContextsEqual(context, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    };
    const HWND parent = IsWindow(panel) ? GetAncestor(panel, GA_PARENT) : nullptr;
    if (!parent || !window || window == panel || !IsWindow(window) || GetAncestor(window, GA_ROOT) != window ||
        GetAncestor(window, GA_PARENT) != parent || !IsWindowVisible(window) || IsIconic(window) ||
        !aware(GetThreadDpiAwarenessContext()) || !aware(GetWindowDpiAwarenessContext(panel)) ||
        !aware(GetWindowDpiAwarenessContext(window))) return std::nullopt;
    RegionFacts facts;
    facts.thread = GetWindowThreadProcessId(window, &facts.process);
    // A zero style read is ambiguous, so it never passes: a shown window has WS_VISIBLE, and every
    // window above the topmost panel is itself topmost.
    facts.style = GetWindowLongPtrW(window, GWL_STYLE);
    facts.ex_style = GetWindowLongPtrW(window, GWL_EXSTYLE);
    facts.dpi = GetDpiForWindow(window);
    RECT rect{};
    if (!facts.thread || !facts.process || (facts.style & WS_VISIBLE) == 0 || (facts.style & (WS_CHILD | WS_MINIMIZE)) != 0 ||
        (facts.ex_style & WS_EX_TOPMOST) == 0 || (facts.ex_style & WS_EX_LAYOUTRTL) != 0 ||
        !facts.dpi || facts.dpi != GetDpiForWindow(panel) || !GetWindowRect(window, &rect)) return std::nullopt;
    facts.bounds = {rect.left, rect.top, rect.right, rect.bottom};
    if (!window_local(facts.bounds)) return std::nullopt;
    return facts;
}

// One read of the window's explicit region, in its window coordinates, into `into`. Only a simple or
// complex region that GetRgnBox reports with the same type, with a box inside the window, is accepted.
// Anything else, including no region and an empty one, is ERROR.
inline int window_region(HWND window, const Rect& local, HRGN into, Rect& box) {
    const int kind = GetWindowRgn(window, into);
    RECT extent{};
    if ((kind != SIMPLEREGION && kind != COMPLEXREGION) || GetRgnBox(into, &extent) != kind) return ERROR;
    box = {extent.left, extent.top, extent.right, extent.bottom};
    return contains(local, box) ? kind : ERROR;
}

// Whether `region`, in the coordinates of the screen rectangle `window`, holds no pixel of any protected
// area. Each area is clipped to the window, then translated. An area that misses the window has nothing
// to check, but at least one must be checked, and only an exact NULLREGION intersection counts.
inline bool region_misses(HRGN region, const Rect& window, const Protected& areas) {
    const Rect all[]{areas.text, areas.toggle, areas.stop};
    bool checked = false;
    for (const auto& area : all) {
        const auto part = window_part(window, area);
        if (!part) return false;
        if (!part->nonempty()) continue;
        RegionScratch clip(*part);
        RegionScratch overlap;
        if (!clip.get() || !overlap.get() || CombineRgn(overlap.get(), region, clip.get(), RGN_AND) != NULLREGION)
            return false;
        checked = true;
    }
    return checked;
}

// Refines only an otherwise definite cover. Its explicit window region proves it clear only when two
// independent reads of the region are exactly equal and miss every protected area, the visible frame
// and the uncloaked state read through the same readers between them match the first reads, and the
// facts directly before and after match the rectangle read first. Any failed, unknown, changed or
// unsupported read keeps the cover. Two samples narrow a race; they are not atomic. Nothing of the
// window is changed, kept or reported, and only this code's own regions are created and deleted.
template <class Frame, class Cloaked>
bool region_proves_clear(HWND panel, HWND window, const Protected& areas, const Above& above,
                         Frame& frame, Cloaked& cloaked) {
    if (judge(above, areas) != Scan::covered) return false;
    const auto before = region_facts(panel, window);
    if (!before || before->bounds != *above.bounds) return false;
    const auto local = window_local(before->bounds);
    RegionScratch first;
    RegionScratch second;
    Rect first_box{};
    Rect second_box{};
    if (!local || !first.get() || !second.get()) return false;
    const int kind = window_region(window, *local, first.get(), first_box);
    if (kind == ERROR || !region_misses(first.get(), before->bounds, areas)) return false;
    const auto frame_again = frame(window);
    const auto cloaked_again = cloaked(window);
    if (!frame_again || frame_again != above.frame || !cloaked_again || *cloaked_again) return false;
    if (window_region(window, *local, second.get(), second_box) != kind || second_box != first_box ||
        !EqualRgn(first.get(), second.get())) return false;
    return region_facts(panel, window) == before;
}

// Reads the windows above our topmost panel for walk_above: the z-order, visibility and rectangle here,
// and the visible frame and cloaking through `frame` and `cloaked`, which the host reads from DWM only
// for a window whose rectangle touches a protected area. Only a window that would otherwise cover the
// panel is read further, for region_proves_clear. Nothing is changed. The top is known only from
// GW_HWNDFIRST of a valid topmost panel, and the walk ends only on that window once the same query
// still returns it and nothing is above it. A step that finds no window before then, including one from
// a window that no longer exists, is a failed step.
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
            auto above = read_above(areas, [window] { return IsWindowVisible(window) && !IsIconic(window); },
                [window]() -> std::optional<Rect> {
                    RECT rect{};
                    if (!GetWindowRect(window, &rect)) return std::nullopt;
                    return Rect{rect.left, rect.top, rect.right, rect.bottom};
                },
                [&] { return frame(window); }, [&] { return cloaked(window); });
            above.region_disjoint = region_proves_clear(panel, window, areas, above, frame, cloaked);
            return above;
        });
}

inline HFONT create_font(unsigned dpi) {
    return dpi ? CreateFontW(-static_cast<int>(scale(15, dpi)), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, FF_DONTCARE, L"Segoe UI") : nullptr;
}

inline std::optional<Layout> verified_layout(const Rect& work, unsigned dpi, bool collapsed,
                                             Stage stage, HDC dc, HFONT font, const wchar_t* toggle = nullptr,
                                             const wchar_t* title = nullptr) {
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
    const bool ok = fits(title ? title : text.title, plan->title) && fits(text.status, plan->status) &&
        fits(toggle ? toggle : toggle_caption(collapsed), plan->toggle) && fits(stop_caption, plan->stop);
    SelectObject(dc, previous);
    return ok ? plan : std::nullopt;
}

struct Controls {
    HWND title, status, toggle, stop, viewport;
    int title_id, status_id, toggle_id, stop_id, viewport_id;
};

inline bool visible_window(HWND window) {
    DWORD cloaked = 0;
    return IsWindowVisible(window) && !IsIconic(window) &&
        SUCCEEDED(DwmGetWindowAttribute(window, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && !cloaked;
}

inline bool control_is(HWND child, HWND parent, int id, bool button, std::wstring_view text, HFONT font) {
    if (!request_window::local_window(child, button ? L"Button" : L"Static") || GetParent(child) != parent ||
        GetDlgCtrlID(child) != id || GetDlgItem(parent, id) != child || !IsWindowVisible(child) || !IsWindowEnabled(child)) return false;
    const auto style = GetWindowLongPtrW(child, GWL_STYLE);
    constexpr auto required = WS_CHILD | WS_VISIBLE;
    if ((style & required) != required || (style & (WS_DISABLED | WS_MINIMIZE)) ||
        (GetWindowLongPtrW(child, GWL_EXSTYLE) & (WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE))) return false;
    if (button ? (style & BS_TYPEMASK) != BS_PUSHBUTTON : (style & SS_TYPEMASK) != SS_LEFT) return false;
    wchar_t caption[128]{};
    return GetWindowTextW(child, caption, ARRAYSIZE(caption)) > 0 && std::wstring_view(caption) == text &&
        reinterpret_cast<HFONT>(SendMessageW(child, WM_GETFONT, 0, 0)) == font;
}

inline Check inspect(HWND window, std::wstring_view type, const void* owner, HMONITOR monitor, UINT dpi,
                     HFONT font, const Layout& layout, const Controls& control, Captions text, const wchar_t* toggle) {
    if (!request_window::panel_identity(window, type, owner) || !visible_window(window) || GetDpiForWindow(window) != dpi ||
        MonitorFromWindow(window, MONITOR_DEFAULTTONULL) != monitor) return Check::structural;
    const auto bounds = [](HWND item, Rect& result) {
        RECT rect{};
        if (!GetWindowRect(item, &rect)) return false;
        result = {rect.left, rect.top, rect.right, rect.bottom};
        return true;
    };
    Layout actual{};
    RECT client{};
    if (!GetClientRect(window, &client) || !bounds(window, actual.window) || !bounds(control.title, actual.title) ||
        !bounds(control.status, actual.status) || !bounds(control.toggle, actual.toggle) ||
        !bounds(control.stop, actual.stop) || !bounds(control.viewport, actual.viewport)) return Check::structural;
    POINT origin{client.left, client.top};
    POINT end{client.right, client.bottom};
    if (!ClientToScreen(window, &origin) || !ClientToScreen(window, &end)) return Check::structural;
    actual.client = {origin.x, origin.y, end.x, end.y};
    const auto hit = [](HWND item, const Rect& rect) {
        const auto middle = indicator::center(rect);
        return WindowFromPoint({static_cast<LONG>(middle.x), static_cast<LONG>(middle.y)}) == item;
    };
    constexpr auto viewport_style = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
    const bool viewport = request_window::local_window(control.viewport, L"Static") && GetParent(control.viewport) == window &&
        GetDlgCtrlID(control.viewport) == control.viewport_id && GetDlgItem(window, control.viewport_id) == control.viewport &&
        IsWindowVisible(control.viewport) && (GetWindowLongPtrW(control.viewport, GWL_STYLE) & viewport_style) == viewport_style;
    Presence present{
        true,
        control_is(control.title, window, control.title_id, false, text.title, font),
        control_is(control.status, window, control.status_id, false, text.status, font),
        control_is(control.toggle, window, control.toggle_id, true, toggle, font),
        control_is(control.stop, window, control.stop_id, true, stop_caption, font),
        viewport, hit(control.stop, actual.stop), hit(control.toggle, actual.toggle), false,
    };
    const Rect caption{actual.title.left, actual.title.top, actual.status.right, actual.status.bottom};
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
    const auto scan = scan_windows_above(window, {caption, actual.toggle, actual.stop}, frame, cloaked);
    present.unobscured = scan == Scan::clear;
    return classify(layout, actual, present, scan);
}

} // namespace frontera::managed_panel
