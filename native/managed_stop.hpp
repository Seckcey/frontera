#pragma once

#include "capture_state.hpp"

#include <array>
#include <cstdint>
#include <optional>

namespace frontera::managed {

// Observer contract v1.
//
// When a managed panel begins to stop, the helper first revokes access. Before it cleans up, it
// tries to attach two window properties to its top-level panel window (class
// "Frontera.ManagedPanel", the window that owns Stop control 102).
//   stop_tick_property   GetTickCount64() when the first cause was recorded. Never zero.
//   stop_cause_property  The numeric StopCause below. Never zero.
// The tick is written first and the cause last, so the cause commits the pair. Read the cause,
// then the tick, and ignore a tick without a cause. Both values describe only the first cause,
// and a later cause never replaces them.
//
// An absent cause is unknown. It does not show that the panel is still sharing or that no stop
// began. Attaching a property can fail. The helper then retries the same pair for about a second,
// without delaying the stop. The panel stays open for about eight seconds after its cleanup
// receipt, but a close request or a refused start destroys it as soon as cleanup allows, which
// can be at once. Both properties are removed during WM_NCDESTROY. An observer can therefore see
// no pair, only the tick, or a panel that disappears first.
//
// A 64-bit, same-user observer on the same desktop can read the values with GetPropW while the
// panel exists. The values contain no session, user, network or screen data.
inline constexpr wchar_t stop_cause_property[] = L"Frontera.Managed.StopCause.v1";
inline constexpr wchar_t stop_tick_property[] = L"Frontera.Managed.StopTick.v1";

// Stable values. Each multiple of ten starts a family. Only local_stop is the panel's own Stop.
// One event can be noticed in more than one place, and only the first notice is kept. A lock can
// appear as 30, 31 or 51, a display change as 22, 35 or 52, and a remote stop as 41 or 70.
enum class StopCause : std::uint16_t {
    unknown = 1,              // A stop this build does not classify.
    local_stop = 10,          // BN_CLICKED from the panel's own Stop control, ID 102.
    indicator_hidden = 20,    // The panel received WM_SHOWWINDOW(FALSE).
    indicator_minimized = 21, // The panel was minimized.
    indicator_unusable = 22,  // Placing or verifying the panel, its captions or Stop failed.
    indicator_occluded = 23,  // Another window covered Stop, the toggle or the captions.
    desktop_unavailable = 30, // The unlocked local input desktop or console session was unavailable.
    session_locked = 31,      // Windows locked the session.
    session_changed = 32,     // Console or remote connection changed, or the user logged off.
    suspending = 33,          // Windows began to suspend.
    session_ending = 34,      // Windows began to end the session.
    display_changed = 35,     // The primary monitor or its bounds changed. A new work area alone only moves the panel.
    window_closed = 36,       // The panel received WM_CLOSE.
    view_hidden = 40,         // The embedded view stopped rendering in its clipped viewport.
    link_ended = 41,          // The local authorization link ended.
    request_expired = 42,     // A request opening expired before its ticket.
    session_expired = 43,     // The consent window or the session lease expired.
    handoff_failed = 44,      // The ticket could not be transferred to the managed page.
    worker_expired = 50,      // The capture worker's lease expired.
    capture_desktop = 51,     // The capture desktop became unavailable.
    capture_display = 52,     // The captured primary monitor changed.
    duplication_start = 53,   // Windows could not start screen duplication.
    duplication_read = 54,    // Windows screen duplication failed.
    worker_delivery = 55,     // The capture worker could not deliver a result.
    worker_stopped = 56,      // The capture worker stopped for another reason.
    worker_start = 57,        // The capture worker could not start.
    transport = 60,           // The web view or its page failed, closed or refused a message.
    media = 61,               // A frame could not be delivered to the page.
    input = 62,               // Windows blocked remote input or its release, or inline input was unsafe.
    page_stop = 70,           // The managed page asked to stop: a remote or service stop, or a page failure.
};

inline constexpr std::array stop_causes{
    StopCause::unknown, StopCause::local_stop,
    StopCause::indicator_hidden, StopCause::indicator_minimized, StopCause::indicator_unusable, StopCause::indicator_occluded,
    StopCause::desktop_unavailable, StopCause::session_locked, StopCause::session_changed, StopCause::suspending,
    StopCause::session_ending, StopCause::display_changed, StopCause::window_closed,
    StopCause::view_hidden, StopCause::link_ended, StopCause::request_expired, StopCause::session_expired,
    StopCause::handoff_failed,
    StopCause::worker_expired, StopCause::capture_desktop, StopCause::capture_display, StopCause::duplication_start,
    StopCause::duplication_read, StopCause::worker_delivery, StopCause::worker_stopped, StopCause::worker_start,
    StopCause::transport, StopCause::media, StopCause::input,
    StopCause::page_stop,
};

constexpr bool allowlisted(StopCause cause) {
    for (const auto known : stop_causes) {
        if (known == cause) return true;
    }
    return false;
}

constexpr StopCause capture_cause(CaptureEnd reason) {
    switch (reason) {
    case CaptureEnd::deadline: return StopCause::worker_expired;
    case CaptureEnd::desktop: return StopCause::capture_desktop;
    case CaptureEnd::primary: return StopCause::capture_display;
    case CaptureEnd::duplication_open: return StopCause::duplication_start;
    case CaptureEnd::duplication_read: return StopCause::duplication_read;
    case CaptureEnd::delivery: return StopCause::worker_delivery;
    default: return StopCause::worker_stopped;
    }
}

// Checks the embedded view once, its page before its controller. Both checks call WebView2, which can
// run a callback. A stop that began before them or inside one keeps its own cause and ends the check.
// Otherwise the first failed check is the loss, and `lost` gets it at once. Nothing is asked again to
// classify it, because another WebView2 call could run a click or WM_CLOSE that takes its place.
template <class Stopping, class Current, class Rendering, class Lost>
bool require_view(Stopping stopping, Current page_current, Rendering rendering, Lost lost) {
    const auto passes = [&](auto& check, StopCause loss) {
        const bool passed = check();
        if (stopping()) return false;
        if (!passed) lost(loss);
        return passed;
    };
    return !stopping() && passes(page_current, StopCause::transport) && passes(rendering, StopCause::view_hidden);
}

// Keeps only the first cause. A value outside the allowlist is recorded as unknown.
class FirstCause {
public:
    constexpr bool record(StopCause cause, std::uint64_t now) {
        if (cause_) return false;
        cause_ = allowlisted(cause) ? cause : StopCause::unknown;
        at_ = now ? now : 1;
        return true;
    }
    constexpr std::optional<StopCause> cause() const { return cause_; }
    constexpr std::uint64_t at() const { return at_; }

private:
    std::optional<StopCause> cause_;
    std::uint64_t at_ = 0;
};

// Attaches the first cause to the panel. Each attempt writes the same tick, then the cause as the
// commit marker. A committed pair is never written again. Attempts are bounded and end with the
// panel, and nothing else waits for them.
class StopPublication {
public:
    static constexpr unsigned attempt_limit = 20; // About one second of 50 ms watchdog ticks.

    constexpr bool committed() const { return committed_; }
    constexpr bool due(const FirstCause& first) const {
        return first.cause() && !committed_ && !closed_ && attempts_ < attempt_limit;
    }
    constexpr void close() { closed_ = true; }

    template <class Write>
    bool attempt(const FirstCause& first, Write write) {
        if (!due(first)) return committed_;
        ++attempts_;
        committed_ = write(stop_tick_property, first.at()) &&
                     write(stop_cause_property, static_cast<std::uint64_t>(*first.cause()));
        return committed_;
    }

private:
    unsigned attempts_ = 0;
    bool committed_ = false;
    bool closed_ = false;
};

// Orders one stop against the callbacks that its own calls can run. Window, panel and WebView
// calls can dispatch a timer, a worker result, WM_CLOSE or a click before they return. The host
// revokes access first. Then one notice is attempted at most, and only after that can cleanup
// send its receipt or destroy the panel. No step overtakes one that is still on the stack.
class StopOrder {
public:
    // A stop can arrive while the ticket is being posted. Its notice and cleanup then wait for the
    // outcome, because the page can take an intent only after it received a ticket.
    template <class Post>
    bool post_ticket(Post post) {
        if (begun_ || ticket_ != Ticket::none) return false;
        ticket_ = Ticket::posting;
        const bool sent = post();
        ticket_ = sent ? Ticket::delivered : Ticket::refused;
        return sent;
    }

    // The first stop makes its own window calls here, after it revoked access.
    template <class Present>
    void begin(Present present) {
        if (begun_) return;
        begun_ = owed_ = held_ = true;
        present();
        held_ = false;
    }

    // Any callback can call this at any time. `notify` runs at most once and learns whether the
    // page received its ticket. `cleanup` runs again on later calls until the host is done.
    template <class Notify, class Cleanup>
    void settle(Notify notify, Cleanup cleanup) {
        if (!begun_ || held_ || ticket_ == Ticket::posting) return;
        held_ = true;
        if (owed_) {
            owed_ = false;
            notify(ticket_ == Ticket::delivered);
        }
        cleanup();
        held_ = false;
    }

private:
    enum class Ticket { none, posting, delivered, refused };

    Ticket ticket_ = Ticket::none;
    bool begun_ = false;
    bool owed_ = false;
    bool held_ = false;
};

// The panel's own Stop sends this fixed notice to the managed page, but only after the page
// received its ticket. The page then takes its existing requested-stop path once. The helper
// still sends "stopped" only after capture and held input are released.
inline constexpr wchar_t local_stop_intent[] = L"local-stop";

constexpr bool sends_local_stop_intent(StopCause first, bool ticket_delivered) {
    return ticket_delivered && first == StopCause::local_stop;
}

} // namespace frontera::managed
