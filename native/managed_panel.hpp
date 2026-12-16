#pragma once

#include "indicator.hpp"

#include <array>
#include <optional>

namespace frontera::managed_panel {

using indicator::Point;
using indicator::Rect;
using indicator::contains;
using indicator::overlaps;
using indicator::scale;

inline constexpr int viewport_width = 320;
inline constexpr int viewport_height = 180;
inline constexpr int viewport_left = -viewport_width - 1;

enum class Stage { waiting, staff_setup, assigned_setup, staff_sharing, assigned_sharing, tunnel_waiting, staff_consent };

struct Captions { const wchar_t* title; const wchar_t* status; };

constexpr Captions captions(Stage stage) {
    switch (stage) {
    case Stage::staff_setup: return {L"Frontera \u00B7 Staff", L"Connecting"};
    case Stage::assigned_setup: return {L"Frontera \u00B7 Assigned", L"Connecting"};
    case Stage::staff_sharing: return {L"Frontera \u00B7 Staff", L"Sharing + control"};
    case Stage::assigned_sharing: return {L"Frontera \u00B7 Assigned", L"Sharing + control"};
    case Stage::staff_consent: return {L"Frontera Support", L"Share + control?"};
    case Stage::tunnel_waiting: return {L"Frontera", L"No screen is shared"};
    default: return {L"Frontera", L"Waiting for link"};
    }
}

constexpr const wchar_t* toggle_caption(bool collapsed) { return collapsed ? L"Details" : L"Minimize"; }
inline constexpr auto stop_caption = L"Stop";
inline constexpr auto tunnel_pause_caption = L"Pause";

// The staff session is bounded to 30 minutes. The visible counter is
// informational only and never substitutes for a frame or a lease.
constexpr auto staff_title(std::uint64_t elapsed_seconds) {
    auto title = std::to_array(L"Frontera Staff 00:00");
    const auto end = title.size() - 1;
    title[end - 1] = static_cast<wchar_t>(L'0' + elapsed_seconds % 10);
    title[end - 2] = static_cast<wchar_t>(L'0' + elapsed_seconds / 10 % 6);
    title[end - 4] = static_cast<wchar_t>(L'0' + elapsed_seconds / 60 % 10);
    title[end - 5] = static_cast<wchar_t>(L'0' + elapsed_seconds / 600 % 10);
    return title;
}

struct Insets { std::int64_t left, top, right, bottom; };

struct Layout {
    Rect window, client, title, status, toggle, stop, viewport;
    constexpr bool operator==(const Layout&) const = default;
};

constexpr std::optional<Layout> dock(const Rect& work, unsigned dpi, bool collapsed, Insets frame) {
    if (!dpi || !work.nonempty() || frame.left < 0 || frame.top < 0 || frame.right < 0 || frame.bottom < 0)
        return std::nullopt;
    const auto width = scale(collapsed ? 300 : 332, dpi);
    const auto height = scale(collapsed ? 56 : 72, dpi);
    const auto margin = scale(collapsed ? 6 : 10, dpi);
    const auto inset = scale(12, dpi);
    const auto gap = scale(6, dpi);
    const auto line_height = scale(22, dpi);
    const auto button_height = scale(indicator::stop_height_dip, dpi);
    const auto right = work.right - inset - frame.right;
    const auto bottom = work.bottom - inset - frame.bottom;
    const Rect client{right - width, bottom - height, right, bottom};
    const Rect window{client.left - frame.left, client.top - frame.top, right + frame.right, bottom + frame.bottom};
    const auto row = client.top + (height - button_height) / 2;
    const Rect stop{right - margin - scale(indicator::stop_width_dip, dpi), row, right - margin, row + button_height};
    const auto toggle_right = stop.left - gap;
    const Rect toggle{toggle_right - scale(collapsed ? 64 : 76, dpi), row, toggle_right, stop.bottom};
    const auto text_top = client.top + (height - 2 * line_height) / 2;
    const Rect title{client.left + margin, text_top, toggle.left - gap, text_top + line_height};
    const Rect status{title.left, title.bottom, title.right, title.bottom + line_height};
    const Rect viewport{client.left + viewport_left, client.top, client.left - 1, client.top + viewport_height};
    if (!contains(work, window) || !contains(client, title) || !contains(client, status) || !contains(client, toggle) ||
        !contains(client, stop) || !viewport.nonempty() || overlaps(client, viewport))
        return std::nullopt;
    return Layout{window, client, title, status, toggle, stop, viewport};
}

struct Presence {
    bool window, title, status, toggle, stop, viewport, stop_hit, toggle_hit, unobscured;
};

constexpr bool usable(const Layout& expected, const Layout& actual, const Presence& known) {
    return expected == actual && known.window && known.title && known.status && known.toggle && known.stop &&
           known.viewport && known.stop_hit && known.toggle_hit && known.unobscured;
}

// The result of one complete inspection. Structural covers placement, ownership, DPI, monitor, every
// control, the captions and the viewport. The rest are visibility failures: the scan of the windows
// above could not finish, a center hit missed its button, or a window above verifiably covers the panel.
enum class Check { clear, structural, uncertain, missed, covered };

// Only visibility failures stop as an occlusion, and only they are inspected once more.
constexpr bool occluded(Check check) {
    return check == Check::uncertain || check == Check::missed || check == Check::covered;
}

// The scan of the windows above the panel. A failed query or the traversal limit is never a cover.
enum class Scan { clear, uncertain, covered };

// Structure is decided first, so a structural loss is never reported as covered. Then a verified
// cover, an unfinished scan and a missed hit, in that order. Clear implies usable().
constexpr Check classify(const Layout& expected, const Layout& actual, const Presence& known, Scan scan) {
    auto intact = known;
    intact.stop_hit = intact.toggle_hit = intact.unobscured = true;
    if (!usable(expected, actual, intact)) return Check::structural;
    if (scan == Scan::covered) return Check::covered;
    if (scan != Scan::clear || !known.unobscured) return Check::uncertain;
    return known.stop_hit && known.toggle_hit ? Check::clear : Check::missed;
}

// What no other window may cover: both caption lines, the toggle and Stop.
struct Protected { Rect text, toggle, stop; };

constexpr bool touches(const Protected& areas, const Rect& other) {
    return overlaps(areas.text, other) || overlaps(areas.toggle, other) || overlaps(areas.stop, other);
}

// What the scan read about one window above the panel. A query that failed stays empty.
struct Above {
    bool shown = false;          // visible and not minimized
    std::optional<Rect> bounds;  // window rectangle
    std::optional<Rect> frame;   // visible DWM frame
    std::optional<bool> cloaked; // DWM cloaking
    bool region_disjoint = false; // proven: the window's explicit region misses every protected area
};

// A hidden or cloaked window, or one whose rectangle or visible frame misses every protected area, is
// clear. Only a window whose visible frame was read, overlaps and is known to be uncloaked covers the
// panel, unless its explicit window region was proven to miss every protected area. Anything else is
// uncertain. Without that proof, pass and fail match the attended scan.
constexpr Scan judge(const Above& above, const Protected& areas) {
    if (!above.shown) return Scan::clear;
    if (!above.bounds) return Scan::uncertain;
    if (!touches(areas, *above.bounds)) return Scan::clear;
    if (above.frame && !touches(areas, *above.frame)) return Scan::clear;
    if (!above.cloaked) return Scan::uncertain;
    if (*above.cloaked) return Scan::clear;
    if (!above.frame) return Scan::uncertain;
    return above.region_disjoint ? Scan::clear : Scan::covered;
}

// GDI keeps region coordinates in a signed 27-bit range. Every endpoint, including the exclusive right
// and bottom, must lie inside it.
inline constexpr std::int64_t gdi_min = -(std::int64_t{1} << 26);
inline constexpr std::int64_t gdi_max = (std::int64_t{1} << 26) - 1;

constexpr bool gdi_point(std::int64_t x, std::int64_t y) {
    return x >= gdi_min && x <= gdi_max && y >= gdi_min && y <= gdi_max;
}

constexpr bool long_value(std::int64_t value) {
    return value >= -std::int64_t{2147483647} - 1 && value <= std::int64_t{2147483647};
}

// A nonempty rectangle whose coordinates are all Win32 LONG values, checked before any arithmetic.
constexpr bool long_rect(const Rect& rect) {
    return long_value(rect.left) && long_value(rect.top) && long_value(rect.right) && long_value(rect.bottom) &&
           rect.left < rect.right && rect.top < rect.bottom;
}

// A window rectangle in its own coordinates, origin at its upper-left corner, as GetWindowRgn reports a
// region. Empty if the window is not a nonempty Win32 rectangle or does not fit GDI coordinates.
constexpr std::optional<Rect> window_local(const Rect& window) {
    if (!long_rect(window)) return std::nullopt;
    const Rect local{0, 0, window.right - window.left, window.bottom - window.top};
    if (!gdi_point(local.right, local.bottom)) return std::nullopt;
    return local;
}

// The part of the protected screen rectangle `area` inside the screen rectangle `window`, clipped to the
// window and then translated to its local coordinates. An empty Rect{} means it misses the window.
// Empty optional if either rectangle is unusable or any endpoint leaves GDI coordinates.
constexpr std::optional<Rect> window_part(const Rect& window, const Rect& area) {
    if (!window_local(window) || !long_rect(area)) return std::nullopt;
    const Rect clipped{area.left > window.left ? area.left : window.left, area.top > window.top ? area.top : window.top,
                       area.right < window.right ? area.right : window.right,
                       area.bottom < window.bottom ? area.bottom : window.bottom};
    if (clipped.left >= clipped.right || clipped.top >= clipped.bottom) return Rect{};
    const Rect part{clipped.left - window.left, clipped.top - window.top,
                    clipped.right - window.left, clipped.bottom - window.top};
    if (!gdi_point(part.left, part.top) || !gdi_point(part.right, part.bottom)) return std::nullopt;
    return part;
}

// Reads one window above the panel for judge(), in its order. DWM is asked for the visible frame only
// when the window's rectangle touches a protected area, and for cloaking only when that frame was not
// read or touches one too. What judge() would not use is never asked, and the verdict is the same.
template <class Shown, class Bounds, class Frame, class Cloaked>
Above read_above(const Protected& areas, Shown shown, Bounds bounds, Frame frame, Cloaked cloaked) {
    Above above{};
    above.shown = shown();
    if (!above.shown) return above;
    above.bounds = bounds();
    if (!above.bounds || !touches(areas, *above.bounds)) return above;
    above.frame = frame();
    if (!above.frame || touches(areas, *above.frame)) above.cloaked = cloaked();
    return above;
}

inline constexpr int scan_limit = 512;

enum class Walk { window, top, failed };

// Scans every window above the panel, nearest first, up to the top. `up` reads the next window into
// `above`, or reports the confirmed top or a failed step. Any uncertainty decides the scan, so a cover
// is only reported when the whole scan finished.
template <class Up>
Scan scan_above(const Protected& areas, Up up) {
    auto result = Scan::clear;
    for (int checked = 0; checked < scan_limit; ++checked) {
        Above above{};
        const auto step = up(above);
        if (step == Walk::top) return result;
        if (step != Walk::window) return Scan::uncertain;
        const auto verdict = judge(above, areas);
        if (verdict == Scan::uncertain) return Scan::uncertain;
        if (verdict == Scan::covered) result = Scan::covered;
    }
    return Scan::uncertain;
}

// The walk from the panel to the top of the z-order, for scan_above. `first` asks once, before the walk,
// which window is the top. That is the only positive evidence of the top: a missing answer fails the
// scan. `previous` reads the window directly above one, and `read` reads one window for judge(). The
// walk ends only on that same top, and only once `confirmed` finds it still the top above a valid
// panel. A step without a window before the top, a step back to the panel, or a top that changed is a
// failed step, even after a cover.
template <class Handle, class First, class Previous, class Confirmed, class Read>
Scan walk_above(Handle panel, const Protected& areas, First first, Previous previous, Confirmed confirmed, Read read) {
    const Handle top = first();
    auto current = panel;
    return scan_above(areas, [&](Above& above) {
        if (!top) return Walk::failed;
        if (current == top) return confirmed(top) ? Walk::top : Walk::failed;
        const Handle next = previous(current);
        if (!next || next == panel) return Walk::failed;
        current = next;
        above = read(next);
        return Walk::window;
    });
}

// The repair of one visibility failure, inside the placement transaction with access suspended. It is
// exactly one complete, fresh inspection, and `ground` is read directly before and after it. `ground`
// holds only on the desktop, primary monitor and work area that the panel was placed in. It stops a
// lost desktop or display with its own cause. A work area that merely changed is not recovered here.
// Only a clear inspection on that ground, with no stop, recovers. Otherwise `failure` keeps the last
// result that was not clear, so an unresolved visibility failure still stops as one. Nothing is moved,
// raised or retried.
template <class Ground, class Inspect, class Stopping>
bool recover(Check& failure, Ground ground, Inspect inspect, Stopping stopping) {
    if (stopping() || !ground() || stopping()) return false;
    const auto fresh = inspect();
    if (fresh != Check::clear) failure = fresh;
    return fresh == Check::clear && !stopping() && ground() && !stopping();
}

} // namespace frontera::managed_panel
