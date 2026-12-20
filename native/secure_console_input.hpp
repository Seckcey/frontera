#pragma once

// The technician's keyboard and mouse inside the helper. The Agent allows it, the technician's browser has signed every single
// event, and this decides at the very last moment whether it still belongs to the screen that the technician has seen. The
// media peer only carries events here and can make none. Nothing typed is ever kept, written down or said to anybody.
//
// ConsoleInput is the part that types. Calls take short state locks. Windows is asked on a thread of its own. InputLane puts
// it behind the link to the media peer and keeps the order in which a screen is closed and settled.

#include "secure_console_capture.hpp"
#include "secure_console_link.hpp"
#include "staff_console_action.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace frontera::secure_console {

// What holds right now, from the Agent's own word and from what this helper has seen for it.
struct InputPermit {
    staff_console::Stamp stamp;
    staff_console::ScreenKind kind = staff_console::ScreenKind::unknown;
    bool prelogon = false, control = false;
    std::uint32_t session = 0, helper = 0, context = 0, page_revision = 0;
    Desktop desktop = Desktop::other;
    LayoutIdentity layout;
    std::uint64_t until = 0;                   // On the shared clock: the earliest end of all that this rests on.
    staff_console::Key32 manifest{}, viewer{}; // Who the technician is.
    std::function<bool()> cancelled;           // The Agent wants nothing typed right now, whatever is still on its way from it. From any thread.
    // The panel with the local Stop is proven to be visible at this moment. From any thread. Without it nothing is ever typed on an
    // ordinary desktop. The lock and sign-in screens have no panel, and nobody asks this there. It gives the number of interruptions
    // that this proof holds for, and the second one gives the number of right now. That never waits, see PanelPort.
    std::function<std::optional<std::uint64_t>()> panel_proof;
    std::function<std::uint64_t()> interruptions;
    std::function<void(bool, std::function<bool()>)> move_tab; // The panel asks again just before moving.
};

// A picture that this helper has really given out, and all that it was of.
struct InputPicture {
    CaptureRef ref;
    LinkId nonce{};                  // The viewer's answer has to name it. Nobody else could know it before.
    std::uint64_t began_at = 0;      // On the shared clock.
    std::uint32_t page_revision = 0; // Only of a sign-in page.
    std::optional<FocusShape> focus; // Only of a sign-in page: what had the keyboard.
    std::function<bool()> unbroken;  // Its desktop has had the input ever since. From any thread.
};

struct SignedAck { std::span<const std::uint8_t> proof; };
struct InputDispatch { std::uint32_t dispatch = 0; std::span<const std::uint8_t> proof; std::uint64_t arrived = 0; std::uint64_t cutoff = UINT64_MAX; }; // On the shared clock, from before anything was done with it.
struct InputFence { staff_console::Stamp stamp; std::uint32_t last_dispatch = 0; };
struct InputResult { staff_console::Stamp stamp; std::uint32_t dispatch = 0; InputOutcome outcome = InputOutcome::refused; InputPlacement placement = InputPlacement::same; };

// Over this helper's whole life. Only numbers, never which keys.
struct InputAccount {
    bool work_settled = true, inputs_released = true;
    bool delivery_doubted = false; // Something went down, or may have, and nobody can account for it. A whole tap never does that, wherever its character went.
    std::uint32_t last_dispatch = 0, started = 0, finished = 0; // The last one that it heard of, how many Windows was asked for, and how many of these have an end.
    std::uint16_t held = 0;
    bool stuck = false; // A question about the keyboard was given up, and Windows is still at it. This helper cannot ask another one, and nobody waits for it.
};

class ConsoleInput {
public:
    virtual ~ConsoleInput() = default;
    virtual void permit(const InputPermit& permit) = 0; // Again and again. Each one replaces the one before.
    virtual void published(const InputPicture& picture) = 0;
    virtual bool move_tab(const SignedAck&) { return false; }
    virtual bool painted(const SignedAck& ack) = 0;        // True when this very picture is now the one that events may belong to.
    virtual bool dispatch(const InputDispatch& event) = 0; // False when it was refused at once. It has a result in either case.
    virtual void withdraw() = 0;                           // Nothing more is typed from here on, and everything that is held is let go.
    virtual void suspend() = 0;                            // Everything that is held is let go, and only a picture that begins after this counts for an event again. The screen stays.
    virtual void resume() = 0;                             // The peer has been told that this is done. Until then no event counts, whatever was painted meanwhile.
    virtual void fence(const InputFence& fence) = 0;       // The last event that the peer has sent for this screen.
    virtual std::optional<InputResult> completed() = 0;    // Once for each event, in their order.
    virtual InputAccount account() const = 0;
    virtual void stop() = 0;                               // Like withdraw, and for good.
    virtual bool ended() const { return false; }           // It has closed this screen by itself. The technician has to look at it again first.
};

// Refuses everything. A helper that was given nothing better can never type.
std::unique_ptr<ConsoleInput> refusing_input();

// ---- the part that asks Windows

// One thing that Windows is asked to do. Wiped like everything else that says what was typed.
struct Stroke {
    enum class Kind : std::uint8_t { scan, unicode, move, wheel, button } kind = Kind::scan;
    std::uint16_t code = 0; // scan: the place of the key. unicode: one unit. button: 0 to 2
    bool extended = false, up = false;
    std::int32_t x = 0, y = 0; // move: physical pixels. wheel: how far, in x
    bool operator==(const Stroke&) const = default;
};
using Strokes = std::vector<Stroke, records::Wiping<Stroke>>;

// One keyboard layout, as Windows describes it, and the state of Caps Lock.
class Keyboard {
public:
    struct Place { std::uint16_t key = 0; bool shift = false, others = false; }; // Others: it also needs Ctrl or Alt.
    virtual ~Keyboard() = default;
    virtual std::optional<Place> find(wchar_t character) const = 0;
    virtual std::uint16_t scan(std::uint16_t key) const = 0; // With 0xE0 in the upper half for an extended key. Zero when there is none.
    virtual std::optional<wchar_t> gives(std::uint16_t key, std::uint16_t scan, bool shift) const = 0; // With Caps Lock as it is. Exactly one character, never a dead key.
};
// The whole of pressing and letting go of the keys that make exactly this character. Nothing when there is any doubt.
std::optional<Strokes> strokes_for(const Keyboard& keyboard, char32_t character);

struct Pixel { std::int32_t x = 0, y = 0; bool operator==(const Pixel&) const = default; };

// Where a test may hold an event up, and change the screen meanwhile. After delivery the books are written already.
enum class InputStage { queued, before_validation, after_validation, before_delivery, after_delivery };

// Windows, as far as input needs it. Made, used and destroyed on the input's own thread.
class InputDesk {
public:
    virtual ~InputDesk() = default;
    virtual bool enter(Desktop desktop) = 0; // This thread belongs to the desktop that has the input, and it is this one.
    virtual bool settled(const InputPermit& permit) = 0; // That, and the console, the session, its lock and the display are still as the permit has them.
    virtual std::unique_ptr<Keyboard> keyboard() = 0;    // Of the window that has the keyboard. Null when nobody can say.
    virtual bool reachable(bool pointer) = 0;            // The window in front, or the one under the pointer, takes input from a program like this one.
    virtual bool modifiers_down(bool shift_too) = 0;     // Ctrl, Alt, the Windows key or Shift are down, whoever holds them.
    virtual bool is_down(const Stroke& stroke) = 0;      // This key or button is down already.
    virtual std::optional<Pixel> cursor() = 0;
    virtual std::size_t send(std::span<const Stroke> strokes) = 0; // How many Windows took.
    virtual void reached(InputStage) {}
};

// What has the keyboard on a sign-in page. Nobody can say how long Windows and the page take for that, and some answers never come. So
// this is made, used and destroyed on a thread of its own, and whoever asks waits only for as long as he likes.
class FocusSource {
public:
    virtual ~FocusSource() = default;
    virtual std::optional<FocusShape> read(Desktop desktop, const LayoutIdentity& layout) = 0;
    virtual FocusReading after(Desktop desktop, const LayoutIdentity& layout) = 0; // The same once more, when a character went into the box that was read last.
};

// On what one look at the keyboard rests. Windows says the same about a key that is up and about one that it will not speak of, and gives
// no sign of that. So each of these is found out by itself, before and after.
struct KeyAccess {
    bool here = false;      // This thread is on the desktop that has the input, and that is the one that was meant.
    bool granted = false;   // With the right to watch the keys there.
    bool beneath = false;   // The program in front stands no higher than this one.
    std::uint32_t process = 0, thread = 0; // That program.
    std::optional<std::uint32_t> interruptions; // How often the input or the window in front has changed. So nothing that was right again by the end goes unseen.
    bool complete() const { return here && granted && beneath && process && thread && interruptions; }
    bool operator==(const KeyAccess&) const = default;
};

// Whether any key or mouse button of this session is down, whoever holds it. One of three words leaves this, and never which key it was.
// It belongs to one thread, and moves that thread to the desktop that has the input.
class KeyWatch {
public:
    virtual ~KeyWatch() = default;
    virtual agent_link::Keys read(Desktop desktop) = 0; // Nobody can say it when the input is on another desktop than this one.
};
std::unique_ptr<KeyWatch> windows_keys();
// The same, but never sooner than this after the last time was over. Looks in between say that nobody has asked. The time of a look says
// when its desktop was looked at first, and the keyboard can come a good while after that.
inline constexpr std::uint64_t key_pace_us = 100'000;
std::unique_ptr<KeyWatch> paced_keys(std::unique_ptr<KeyWatch> watch, std::function<std::uint64_t()> clock);
// All of them, when the same complete access was there from before the first one until after the last one.
agent_link::Keys keys_held(const std::function<KeyAccess()>& access, const std::function<bool(int key)>& down);

using Verify = std::function<bool(const staff_console::Key32& signer, staff_console::Bytes text, const std::array<std::uint8_t, staff_console::signature_bytes>& signature)>;
// The real check, with libsodium. It is the only thing in the helper that needs the library.
bool signed_by(const staff_console::Key32& signer, staff_console::Bytes text, const std::array<std::uint8_t, staff_console::signature_bytes>& signature);

using MakeDesk = std::function<std::unique_ptr<InputDesk>()>;
using MakeFocus = std::function<std::unique_ptr<FocusSource>()>;
std::unique_ptr<ConsoleInput> console_input(MakeDesk make, MakeFocus focus, std::function<std::uint64_t()> clock, Verify verify);
std::unique_ptr<InputDesk> windows_input_desk();
std::unique_ptr<FocusSource> windows_focus();

// ---- behind the link to the media peer

class InputLane {
public:
    static constexpr std::uint64_t settle_us = 2'400'000;
    using Say = std::function<bool(const peer_link::Message&)>;

    InputLane(std::unique_ptr<ConsoleInput> input, Say say);

    void permit(const InputPermit& permit);
    void published(const InputPicture& picture) { input_->published(picture); }
    bool heard(const peer_link::Message& message, std::uint64_t now); // False when it is not about input.
    void withdraw(std::uint64_t now);
    void step(std::uint64_t now);           // Says what there is to say.
    bool settled() const { return !open_; } // Every screen that had input was closed and settled, also with the peer.
    bool busy() const { return open_ && (closing_ || suspended_ || !input_->account().work_settled); }
    InputAccount account() const { return input_->account(); }
    void stop(std::uint64_t now);

private:
    void begin(staff_console::Stamp stamp);
    static bool settles(const InputAccount& account, std::uint64_t waited);

    std::unique_ptr<ConsoleInput> input_;
    Say say_;
    std::optional<staff_console::Stamp> open_; // The screen that has input, or that still has to be settled.
    std::uint32_t last_mapping_ = 0;           // Up to this one no screen ever gets input again.
    bool closing_ = false, closed_told_ = false, fenced_ = false, stopped_ = false;
    std::uint32_t last_ = 0;
    std::uint64_t closing_at_ = 0;
    std::optional<std::uint32_t> suspended_; // The peer waits to hear that everything is let go. The last event that it had sent by then.
    std::uint64_t suspended_at_ = 0;
};

} // namespace frontera::secure_console
