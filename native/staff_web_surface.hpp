#pragma once

#include "staff_web_resources.hpp"

#include <array>
#include <charconv>
#include <functional>

namespace frontera::staff_web {

enum class Action { startup, message, prepare, begin, pixels, idle, control_socket, media_socket, stop, drained, cleanup };
enum class Cleanup { open, pending, removed, retained };
enum class BufferCloseDisposition { released_and_closed, unissued_discarded, failed_or_uncertain };

inline constexpr int viewport_control_id = 105;
inline constexpr int viewport_width = 320;
inline constexpr int viewport_height = 180;
inline constexpr int viewport_left = -viewport_width - 1;

struct Page {
    std::uint64_t generation;
    bool completed;
};

// Local timing observations only. A reply can neither renew a grant nor
// satisfy any of the browser, desktop or service cleanup obligations.
struct PulseSample {
    unsigned age = 9999;
    std::array<unsigned, 11> fields{9999, 9999, 9999, 9999, 9999, 9999, 9999, 9999, 9999, 9999, 9999};
};

class PulseTracker {
    std::uint64_t sent_at_ = 0, received_at_ = 0;
    unsigned sent_ = 0, received_ = 0;
    PulseSample last_;
public:
    bool due(std::uint64_t now) const {
        return sent_ < 999999 && (!sent_ || (now >= sent_at_ && now - sent_at_ >= 100));
    }

    std::string next(std::string_view run, std::uint64_t now) {
        if (run.size() != 32 || !due(now)) return {};
        sent_at_ = now;
        return "H2 PULSE " + std::string(run) + " " + std::to_string(++sent_);
    }

    bool record(std::string_view wire, std::string_view run, std::uint64_t now) {
        constexpr std::string_view prefix = "H2 SAMPLE ";
        if (run.size() != 32 || !wire.starts_with(prefix) || now < sent_at_) return false;
        wire.remove_prefix(prefix.size());
        if (!wire.starts_with(run)) return false;
        wire.remove_prefix(run.size());
        const auto number = [&wire](unsigned& value, unsigned limit) {
            if (wire.size() < 2 || wire.front() != ' ') return false;
            wire.remove_prefix(1);
            const char* first = wire.data();
            const auto [end, ec] = std::from_chars(first, first + wire.size(), value);
            if (ec != std::errc{} || value > limit || (end - first > 1 && *first == '0')) return false;
            wire.remove_prefix(static_cast<std::size_t>(end - first));
            return true;
        };
        unsigned ordinal = 0;
        if (!number(ordinal, sent_) || ordinal <= received_ || ordinal % 2 || sent_ - ordinal > 1) return false;
        PulseSample sample;
        for (auto& field : sample.fields) if (!number(field, 9999)) return false;
        if (!wire.empty() || sample.fields[8] > 2 || sample.fields[9] > 3 || sample.fields[10] > 1) return false;
        received_ = ordinal;
        received_at_ = now;
        last_ = sample;
        return true;
    }

    PulseSample sample(std::uint64_t now) const {
        auto result = last_;
        if (received_ && now >= received_at_)
            result.age = static_cast<unsigned>(std::min<std::uint64_t>(9998, now - received_at_));
        return result;
    }
};

struct BufferClosed {
    Page page{};
    std::string run;
    Time capture_grant = 0;
    Time frame_id = 0;
    BufferCloseDisposition disposition = BufferCloseDisposition::failed_or_uncertain;
};

struct ViewportRect {
    long left = 0;
    long top = 0;
    long right = 0;
    long bottom = 0;
};

struct BorrowedViewportSnapshot {
    bool panel_valid = false;
    bool viewport_valid = false;
    bool distinct_handles = false;
    bool panel_local = false;
    bool viewport_local = false;
    bool parent_matches = false;
    bool ancestor_matches = false;
    bool class_is_static = false;
    bool control_id_matches = false;
    bool dlg_item_matches = false;
    unsigned matching_id_children = 0;
    bool panel_clips_children = false;
    bool panel_rtl = false;
    bool viewport_style_valid = false;
    bool rects_valid = false;
    ViewportRect panel_client{};
    ViewportRect panel_client_screen{};
    ViewportRect viewport_screen{};
    ViewportRect viewport_client{};
};

inline bool valid_borrowed_viewport(const BorrowedViewportSnapshot& s) {
    if (!s.panel_valid || !s.viewport_valid || !s.distinct_handles ||
        !s.panel_local || !s.viewport_local ||
        !s.parent_matches || !s.ancestor_matches ||
        !s.class_is_static || !s.control_id_matches ||
        !s.dlg_item_matches || s.matching_id_children != 1u ||
        !s.panel_clips_children || s.panel_rtl ||
        !s.viewport_style_valid || !s.rects_valid) {
        return false;
    }
    if (s.panel_client.left != 0 || s.panel_client.top != 0 ||
        s.panel_client.right <= 0 || s.panel_client.bottom <= 0) {
        return false;
    }
    if (s.panel_client_screen.left >= s.panel_client_screen.right ||
        s.panel_client_screen.top >= s.panel_client_screen.bottom) {
        return false;
    }
    if (s.viewport_client.left != 0 || s.viewport_client.top != 0 ||
        s.viewport_client.right != viewport_width ||
        s.viewport_client.bottom != viewport_height) {
        return false;
    }
    const long top_left_x = s.panel_client_screen.left;
    const long top_left_y = s.panel_client_screen.top;
    if (s.viewport_screen.left != top_left_x + viewport_left ||
        s.viewport_screen.right != top_left_x - 1 ||
        s.viewport_screen.top != top_left_y ||
        s.viewport_screen.bottom != top_left_y + viewport_height) {
        return false;
    }
    const bool intersects =
        s.viewport_screen.left < s.panel_client_screen.right &&
        s.viewport_screen.right > s.panel_client_screen.left &&
        s.viewport_screen.top < s.panel_client_screen.bottom &&
        s.viewport_screen.bottom > s.panel_client_screen.top;
    return !intersects;
}

inline bool inspect_borrowed_viewport(HWND panel, HWND viewport, DWORD owner_thread) {
    if (!panel || !viewport || panel == viewport || !owner_thread || !IsWindow(panel) || !IsWindow(viewport)) {
        return false;
    }
    const DWORD current_pid = GetCurrentProcessId();
    const auto is_local = [owner_thread, current_pid](HWND window) {
        DWORD pid = 0;
        return GetWindowThreadProcessId(window, &pid) == owner_thread && pid == current_pid;
    };
    BorrowedViewportSnapshot snapshot{};
    snapshot.panel_valid = true;
    snapshot.viewport_valid = true;
    snapshot.distinct_handles = true;
    snapshot.panel_local = is_local(panel);
    snapshot.viewport_local = is_local(viewport);
    if (!snapshot.panel_local || !snapshot.viewport_local) return false;

    snapshot.parent_matches = GetParent(viewport) == panel;
    snapshot.ancestor_matches = GetAncestor(viewport, GA_PARENT) == panel;

    wchar_t class_name[16]{};
    wchar_t real_class_name[16]{};
    const int class_len = GetClassNameW(viewport, class_name, static_cast<int>(ARRAYSIZE(class_name)));
    const UINT real_len = RealGetWindowClassW(viewport, real_class_name, static_cast<UINT>(ARRAYSIZE(real_class_name)));
    snapshot.class_is_static = class_len == 6 && real_len == 6u &&
        CompareStringOrdinal(class_name, 6, L"STATIC", 6, TRUE) == CSTR_EQUAL &&
        CompareStringOrdinal(real_class_name, 6, L"STATIC", 6, TRUE) == CSTR_EQUAL;

    snapshot.control_id_matches =
        GetWindowLongPtrW(viewport, GWLP_ID) == static_cast<LONG_PTR>(viewport_control_id) &&
        GetDlgCtrlID(viewport) == viewport_control_id;
    snapshot.dlg_item_matches = GetDlgItem(panel, viewport_control_id) == viewport;

    unsigned matches = 0;
    for (HWND child = GetWindow(panel, GW_CHILD); child != nullptr; child = GetWindow(child, GW_HWNDNEXT)) {
        if (GetWindowLongPtrW(child, GWLP_ID) == static_cast<LONG_PTR>(viewport_control_id) ||
            GetDlgCtrlID(child) == viewport_control_id) {
            if (child != viewport) return false;
            ++matches;
        }
    }
    snapshot.matching_id_children = matches;

    const auto panel_style = static_cast<DWORD>(GetWindowLongPtrW(panel, GWL_STYLE));
    const auto panel_ex_style = static_cast<DWORD>(GetWindowLongPtrW(panel, GWL_EXSTYLE));
    snapshot.panel_clips_children = (panel_style & WS_CLIPCHILDREN) != 0u;
    snapshot.panel_rtl = (panel_ex_style & WS_EX_LAYOUTRTL) != 0u;

    constexpr DWORD required_viewport_style = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
    const auto viewport_style = static_cast<DWORD>(GetWindowLongPtrW(viewport, GWL_STYLE));
    snapshot.viewport_style_valid =
        (viewport_style & required_viewport_style) == required_viewport_style &&
        (viewport_style & WS_POPUP) == 0u;

    RECT panel_client{}, viewport_screen{}, viewport_client{};
    if (!GetClientRect(panel, &panel_client) ||
        !GetWindowRect(viewport, &viewport_screen) ||
        !GetClientRect(viewport, &viewport_client)) {
        return false;
    }
    POINT top_left{panel_client.left, panel_client.top};
    POINT bottom_right{panel_client.right, panel_client.bottom};
    if (!ClientToScreen(panel, &top_left) || !ClientToScreen(panel, &bottom_right)) {
        return false;
    }
    const RECT panel_client_screen{top_left.x, top_left.y, bottom_right.x, bottom_right.y};
    RECT overlap{};
    if (IntersectRect(&overlap, &viewport_screen, &panel_client_screen) != FALSE) {
        return false;
    }

    snapshot.rects_valid = true;
    snapshot.panel_client = {panel_client.left, panel_client.top, panel_client.right, panel_client.bottom};
    snapshot.panel_client_screen = {
        panel_client_screen.left, panel_client_screen.top, panel_client_screen.right, panel_client_screen.bottom};
    snapshot.viewport_screen = {viewport_screen.left, viewport_screen.top, viewport_screen.right, viewport_screen.bottom};
    snapshot.viewport_client = {viewport_client.left, viewport_client.top, viewport_client.right, viewport_client.bottom};
    return valid_borrowed_viewport(snapshot);
}

struct Callbacks {
    // Called on the owning STA. Check this exact generation and the current grants/deadlines.
    // Stop and cleanup use the owner's local cleanup authority after sharing has ceased.
    std::function<bool(Action, Page, std::string_view)> authorize;
    std::function<void(Page, std::string_view)> message;
    std::function<void(BufferClosed)> buffer_closed;
};

// Borrows the panel-owned clipped STATIC viewport child (ID 105) and owns one InPrivate generation.
// The coordinator must keep the surface through close() and poll_cleanup() while pumping its own STA.
// A retained profile makes cleanup uncertain.
class Surface {
public:
    static std::unique_ptr<Surface> create(HWND panel, HWND viewport, std::uint64_t generation,
                                           std::string attempt, Callbacks callbacks);
    ~Surface();
    Surface(const Surface&) = delete;
    Surface& operator=(const Surface&) = delete;

    bool start();
    std::optional<Page> current() const;
    const char* failure() const;
    // dispatched records the actual COM result even when a nested Stop
    // invalidates the operation before the caller regains control.
    bool post(std::string_view command, bool* dispatched = nullptr);
    void pulse();
    PulseSample sample() const;
    std::string socket_origin() const;
    tunnel_web::PixelPost post_pixels(std::string_view metadata, std::shared_ptr<const std::vector<std::uint8_t>> rgba);
    void revoke();
    void close();
    Cleanup poll_cleanup();

private:
    class State;
    explicit Surface(std::shared_ptr<State> state) : state_(std::move(state)) {}
    const std::shared_ptr<State> state_;
};

} // namespace frontera::staff_web
