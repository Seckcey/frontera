#include "secure_console_page.hpp"

#include "staff_console_protocol.hpp"

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

namespace frontera::secure_console {
namespace {

// Every differing pixel lies inside the area. The unused fourth byte does not count.
bool differs_only_inside(std::span<const std::uint8_t> first, std::span<const std::uint8_t> now, std::uint32_t width, std::uint32_t height, const std::optional<Box>& area) {
    const std::size_t stride = std::size_t{width} * 4;
    const auto same = [](const std::uint8_t* left, const std::uint8_t* right) { return left[0] == right[0] && left[1] == right[1] && left[2] == right[2]; };
    for (std::uint32_t y = 0; y < height; ++y) {
        const auto* left = first.data() + y * stride;
        const auto* right = now.data() + y * stride;
        if (std::memcmp(left, right, stride) == 0) continue;
        const bool row = area && static_cast<std::int32_t>(y) >= area->top && static_cast<std::int32_t>(y) < area->bottom;
        for (std::uint32_t x = 0; x < width; ++x) {
            if (row && static_cast<std::int32_t>(x) == area->left) { x = static_cast<std::uint32_t>(area->right); if (x >= width) break; }
            if (!same(left + std::size_t{x} * 4, right + std::size_t{x} * 4)) return false;
        }
    }
    return true;
}

} // namespace

bool same_focus(const FocusShape& left, const FocusShape& right) {
    return left.process == right.process && left.kind == right.kind && left.edit == right.edit && left.masked == right.masked && left.box == right.box &&
           (!left.edit || left.identity == right.identity);
}

std::optional<Box> typing_area(const FocusShape& focus, std::uint32_t width, std::uint32_t height, std::uint32_t dpi) {
    if (!focus.edit || dpi < 96 || dpi > 480) return std::nullopt;
    const auto scaled = [&](int pixels) { return static_cast<std::int32_t>(std::int64_t{pixels} * dpi / 96); };
    const auto& box = focus.box;
    if (box.left < 0 || box.top < 0 || box.right <= box.left || box.bottom <= box.top || std::cmp_greater(box.right, width) || std::cmp_greater(box.bottom, height)) return std::nullopt;
    const auto across = box.right - box.left, down = box.bottom - box.top;
    if (across < scaled(60) || across > scaled(600) || down < scaled(20) || down > scaled(64)) return std::nullopt;
    const auto edge = scaled(5); // The frame, the accent line and the corners stay part of the page.
    return Box{box.left + edge, box.top + edge, box.right - edge, box.bottom - edge};
}

void PageComparer::forget() noexcept {
    if (!first_.empty()) SecureZeroMemory(first_.data(), first_.size());
    first_.clear();
    focus_ = {};
    width_ = height_ = dpi_ = 0;
}

void PageComparer::start_again() {
    forget();
    open_ = true;
}

PageReport PageComparer::doubt(PageReport report) {
    forget();
    open_ = false;
    report.revision = revision_;
    report.comparison = PageComparison::indeterminate;
    return report;
}

PageReport PageComparer::compare(const PageSample& sample) {
    PageReport report{++sequence_, sample.time_ms, revision_, PageComparison::indeterminate};
    const auto last = std::exchange(last_ms_, sample.time_ms);
    const bool complete = staff_console::valid_screen(sample.width, sample.height) && sample.pixels.size() == std::size_t{sample.width} * sample.height * 4 && sample.dpi &&
                          sample.before && sample.after && same_focus(*sample.before, *sample.after) && sample.before->process && (!sample.before->edit || !sample.before->identity.empty());
    if (!complete) return doubt(report);

    const auto take = [&](PageComparison comparison) {
        if (revision_ == std::numeric_limits<std::uint32_t>::max()) return doubt(report);
        forget();
        first_.assign(sample.pixels.begin(), sample.pixels.end());
        width_ = sample.width;
        height_ = sample.height;
        dpi_ = sample.dpi;
        focus_ = *sample.before;
        open_ = false;
        report.revision = ++revision_;
        report.comparison = comparison;
        return report;
    };
    if (first_.empty()) return open_ ? take(PageComparison::initial) : doubt(report);
    if (sample.time_ms < last || sample.time_ms - last > gap_ms) return doubt(report); // Anything may have happened in between.
    if (sample.width != width_ || sample.height != height_ || sample.dpi != dpi_ || !same_focus(*sample.before, focus_) ||
        !differs_only_inside(first_, sample.pixels, width_, height_, typing_area(focus_, width_, height_, dpi_))) return take(PageComparison::changed);
    report.comparison = PageComparison::same;
    return report;
}

} // namespace frontera::secure_console
