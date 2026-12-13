#pragma once

#include <cstdint>

namespace frontera::indicator {

struct Rect {
    std::int64_t left, top, right, bottom;
    constexpr bool operator==(const Rect&) const = default;
    constexpr std::int64_t width() const { return right - left; }
    constexpr std::int64_t height() const { return bottom - top; }
    constexpr bool nonempty() const { return width() > 0 && height() > 0; }
};

constexpr bool contains(const Rect& outer, const Rect& inner) {
    return inner.nonempty() && outer.left <= inner.left && outer.top <= inner.top &&
           outer.right >= inner.right && outer.bottom >= inner.bottom;
}

constexpr bool overlaps(const Rect& a, const Rect& b) {
    return a.nonempty() && b.nonempty() && a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
}

struct Point { std::int64_t x, y; };

constexpr Point center(const Rect& bounds) {
    return {bounds.left + bounds.width() / 2, bounds.top + bounds.height() / 2};
}

inline constexpr int stop_width_dip = 68;
inline constexpr int stop_height_dip = 38;

constexpr std::int64_t scale(int dip, unsigned dpi) {
    return (static_cast<std::int64_t>(dip) * dpi + 48) / 96;
}

struct Geometry {
    Rect work, banner, client, label, stop;
    unsigned dpi;
    int label_width, label_height;
};

struct Presence {
    bool positioned, banner, label, stop, center_hit, unobscured;
};

constexpr bool usable(const Geometry& area, const Presence& present) {
    return present.positioned && present.banner && present.label && present.stop &&
           present.center_hit && present.unobscured && area.dpi &&
           contains(area.work, area.banner) && contains(area.banner, area.client) &&
           contains(area.client, area.label) && contains(area.client, area.stop) &&
           !overlaps(area.label, area.stop) && area.label_width > 0 && area.label_height > 0 &&
           area.label.width() >= area.label_width && area.label.height() >= area.label_height &&
           area.stop.width() >= scale(stop_width_dip, area.dpi) &&
           area.stop.height() >= scale(stop_height_dip, area.dpi);
}

} // namespace frontera::indicator
