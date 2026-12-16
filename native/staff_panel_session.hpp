#pragma once

#include "staff_panel_link.hpp"
#include "staff_desktop.hpp"

namespace frontera::staff_panel {

// Fixed local event codes. Never collect window names, handles, pixels or input.
enum class PanelLoss : unsigned {
    none = 0, structure = 1, scan = 2, hit = 3, covered = 4,
    display = 5, desktop = 6, work_area = 7,
};

struct Controls {
    HWND panel;
    HWND viewport;
    std::function<bool()> show;
    std::function<bool()> visible;
    std::function<bool()> allowed;
    std::function<bool()> stopped;
    std::function<void()> hide;
    std::function<bool(Time, std::string_view)> show_approved_staff{};
    std::function<bool()> prompt_attended{};
    std::function<PanelLoss()> panel_loss{};
};

inline constexpr UINT link_message = WM_APP + 41;
inline constexpr UINT capture_message = WM_APP + 42;

// The tick sample precedes the QPC and UTC samples. Never extend a lease by
// the time spent sampling a second clock domain.
inline staff_desktop::DualDeadline to_ticks(std::uint64_t tick, Clocks now, Clocks end) {
    if (!tick || now.mono < 0 || now.unix_ms <= 0 || end.mono <= now.mono || end.unix_ms <= now.unix_ms) return {};
    const auto left = static_cast<std::uint64_t>(std::min(end.mono - now.mono, end.unix_ms - now.unix_ms));
    if (tick > UINT64_MAX - left) return {};
    return {tick + left, static_cast<std::uint64_t>(now.unix_ms) + left};
}

// IDLE consumes a browser request but does not consume an adapter pixel ID.
class FrameMap {
    struct Entry { Time grant, request; std::uint64_t pixel; };
    std::deque<Entry> entries_;
    Time last_request_ = 0;
    std::uint64_t last_pixel_ = 0;
public:
    bool issue(Time grant, Time request, std::uint64_t pixel) {
        if (grant <= 0 || request <= last_request_ || !pixel || pixel <= last_pixel_) return false;
        if (entries_.size() >= 64) entries_.pop_front();
        entries_.push_back({grant, request, pixel});
        last_request_ = request;
        last_pixel_ = pixel;
        return true;
    }
    std::uint64_t paint(Time grant, Time request) {
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->grant != grant || it->request != request) continue;
            const auto result = it->pixel;
            entries_.erase(entries_.begin(), std::next(it));
            return result;
        }
        return 0;
    }
};

int run_session(LinkConfig config, Controls controls);

} // namespace frontera::staff_panel
