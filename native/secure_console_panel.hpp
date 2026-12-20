#pragma once

// The small Stop tab at the edge of the ordinary desktop. Whoever sits at the PC sees that the screen is shared and can end it there.
// Nothing of that desktop is shown to anybody unless the tab has just been proven: its own thread looks at the real window and its
// buttons, and at everything above them, about ten times a second.
//
// It starts small. Either person can move it. Only the person at the PC can fold it into the button that brings Stop back.
//
// The panel permits nothing. It says what it has found out and when. Losing the proof counts at once, for everybody who asks. Every
// change of its size, its colors, its scale or its display loses it first, so one count of interruptions stands for one such look.

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>

namespace frontera::secure_console {

enum class PanelState : std::uint8_t {
    none,     // This helper has no panel.
    starting, // Not proven right now. It can still be, or again.
    visible,  // Proven.
    lost,     // For good. The session on this desktop is over.
};

enum class PanelLoss : std::uint8_t {
    none,
    stop,      // Somebody pressed Stop.
    closed,    // Its window was asked to close.
    covered,   // Something was above it or kept clicks from it, for 30 seconds with no whole second in between.
    structure, // It was hidden, disabled, moved or changed, or it could not be made.
    silent,    // Its thread has said nothing for too long. Only the helper can find that out.
    destroyed,
};

struct PanelEvidence {
    PanelState state = PanelState::none;
    PanelLoss loss = PanelLoss::none;
    std::uint64_t sequence = 0; // Of the last proof. Counts up.
    std::uint64_t at = 0;       // When that one was begun, on the shared clock.
    std::uint64_t beat = 0;     // When the panel's thread was last at work, whatever it found.
    std::uint32_t breaks = 0;   // How often it has stopped being proven. Leave from before a break never counts after it.
    bool closed = false;        // It was taken down on request, and nothing of this changes any more.
    std::uint64_t quiet = 0;    // The interruptions that there had been at the last proof. It holds for no other number, see PanelPort.
    bool control = false;       // At the last proof the tab said that the technician can control this PC. Nobody types while it says anything else.
    std::uint32_t position = 0; // A position, in memory for this attempt. Never part of permission.
    bool operator==(const PanelEvidence&) const = default;
};

inline constexpr std::uint64_t panel_fresh_us = 250'000;
// Without any sign of its thread for this long the panel is not coming back. Nothing is allowed long before that.
inline constexpr std::uint64_t panel_silent_us = 2'000'000;

inline bool proven(const PanelEvidence& panel, std::uint64_t now) {
    return panel.state == PanelState::visible && panel.at <= now && now - panel.at < panel_fresh_us;
}

class PanelPort {
public:
    virtual ~PanelPort() = default;
    virtual PanelEvidence now() const = 0; // From any thread. Takes the short snapshot lock.
    // Goes up with Stop and with everything else that ends or interrupts the proof, before `now` says so. From any thread, and nobody
    // ever waits here, not even for a lock. So it can still be asked when there is no time for anything else.
    virtual std::uint64_t interruptions() const noexcept = 0;
    // Private to the helper. No message to a window carries or authorizes a request.
    virtual void move_tab(bool, std::function<bool()>) {}
    virtual bool deciding_step() const noexcept { return false; }
    // Takes it down, after everything that somebody has already pressed there. Returns at once, and `closed` says when it is done.
    virtual void close() = 0;
};

enum class PanelTheme : std::uint8_t { windows, light, dark, contrast }; // The first one is whatever Windows is set to.
enum class PanelInput : std::uint8_t { other, mouse, contact, keyboard };

struct PanelWorld { // Tests replace these, because nobody locks a PC for a test.
    std::function<std::uint64_t()> clock;  // The shared clock.
    std::function<bool()> ordinary;        // This is the open desktop of this session, and it has the input.
    std::function<void()> news;            // There is something new. Called on the panel's thread.
    std::uint64_t patience_us = 8'000'000; // How long it may take to be proven on an open desktop, for example while Windows is still building it.
    // Whether the technician may type and click in this connection at all. The tab says so, and without this it says no. It is not
    // about whether that rests for a moment. Asked on the panel's thread, about ten times a second.
    std::function<bool()> control;
    std::function<PanelTheme()> theme; // Only tests have one.
    bool system_corners = true;        // False only in tests: as on a Windows that does not round windows.
    std::function<PanelInput()> local_input; // Only tests play gestures with synchronous messages.
    std::uint32_t position = 0;
    std::function<bool()> primary_down; // Tests can release outside the window without touching a real mouse.
    std::function<void()> local_hover; // Optional manual test. A physical mouse moved over Details.
    struct Hand { long x, y; bool contact, queued; };
    std::function<Hand()> hand; // Only tests supply cursor and queue observations.
};
// Shows the panel on a thread of its own. It never takes the keyboard or the mouse from anybody.
std::unique_ptr<PanelPort> windows_panel(PanelWorld world);
// The one that the product shows, on the open desktop of this session. It cannot be made without saying who answers for control.
std::unique_ptr<PanelPort> session_panel(std::uint32_t session, std::function<std::uint64_t()> clock, std::function<bool()> control, std::function<void()> news, std::uint32_t position = 0);

inline constexpr auto console_panel_class = L"Frontera.ConsolePanel";

} // namespace frontera::secure_console
