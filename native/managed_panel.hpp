#pragma once

#include "indicator.hpp"

#include <optional>

namespace frontera::managed_panel {

using indicator::Rect;
using indicator::contains;
using indicator::overlaps;
using indicator::scale;

inline constexpr int viewport_width = 320;
inline constexpr int viewport_height = 180;
inline constexpr int viewport_left = -viewport_width - 1;

enum class Stage { waiting, staff_setup, assigned_setup, staff_sharing, assigned_sharing };

struct Captions { const wchar_t* title; const wchar_t* status; };

constexpr Captions captions(Stage stage) {
    switch (stage) {
    case Stage::staff_setup: return {L"Frontera \u00B7 Staff", L"Connecting"};
    case Stage::assigned_setup: return {L"Frontera \u00B7 Assigned", L"Connecting"};
    case Stage::staff_sharing: return {L"Frontera \u00B7 Staff", L"Sharing + control"};
    case Stage::assigned_sharing: return {L"Frontera \u00B7 Assigned", L"Sharing + control"};
    default: return {L"Frontera", L"Waiting for link"};
    }
}

constexpr const wchar_t* toggle_caption(bool collapsed) { return collapsed ? L"Details" : L"Minimize"; }
inline constexpr auto stop_caption = L"Stop";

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

} // namespace frontera::managed_panel
