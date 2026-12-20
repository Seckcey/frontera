#pragma once

// The helper's two private links. The Agent made both and gave each end to a process that it had verified.
//
//   FHC1  Agent and helper: what may be looked at and until when, what the helper sees, and its own account after every
//         withdrawal. This is the helper's only permission.
//   FHP1  media peer and helper: asking for one picture, saying that it lies in the shared memory, and giving the memory back. And
//         what the technician's browser has signed: that a picture was painted, and every key and click. The peer can ask and
//         carry. It can permit nothing.
//
// Every record names its link and counts without gaps in its own direction. No picture and no name of an account is ever in a
// record, and what is typed only ever in FHP1, so the Agent never hears it. Times are points on QueryPerformanceCounter in whole
// microseconds, as in staff_peer_control.hpp. The Agent has the first one in FronteraHelperControl.cs, and both run the same cases.

#include "record_fields.hpp"
#include "secure_console_observation.hpp"
#include "secure_console_page.hpp"
#include "staff_console_proof.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace frontera::secure_console {

using LinkId = std::array<std::uint8_t, 16>; // Random. One for each launch of a helper, and another one for its link to the peer.

inline constexpr std::size_t link_header_bytes = 28, link_max_bytes = 1'024, max_monitor = 256;

// What one picture has to be of. All of it has to fit, or there is no picture.
struct CaptureAsk {
    staff_console::Stamp stamp;
    std::uint32_t number = 0, context = 0, layout = 0, width = 0, height = 0;
    Desktop desktop{};
    bool page = false; // The sign-in page. The helper also compares it and tells the Agent, not the peer.
    bool operator==(const CaptureAsk&) const = default;
};

namespace agent_link { // FHC1

enum class Op : std::uint8_t {
    // From the Agent.
    open = 1, // This attempt and the other end. The two handles are already the helper's own.
    permit,   // Until then this screen may be looked at. Without a mapping it may only be compared, and nobody gets to see it.
    revoke,   // Nothing may be looked at any more.
    finish,   // The last one.
    wake,     // Once at most: the display is off, and may be turned on for this screen until then.
    keep,     // The display stays on from now, or no longer.
    // From the helper.
    ready = 65,
    look,     // What has the input, and on which display.
    page,     // How the sign-in page compares with its first picture.
    account,  // After a withdrawal: what was going on has ended, and what came back.
    finished, // The last one.
    display,  // What became of a wake, and whether the display is being kept on.
    panel_end, // The panel with the local Stop is gone, or somebody pressed it. Once.
};

// What a helper may be used for. The Agent starts it for one of them, and it checks that itself.
enum class Role : std::uint8_t { none, secure, ordinary };

// The panel with the local Stop, as its own thread has proven it. A helper for the lock and sign-in screens has none.
enum class Panel : std::uint8_t { none, starting, visible, lost };
enum class PanelEnd : std::uint8_t { none, stop, closed, covered, broken, hung, destroyed };

// Whether any key or mouse button is down in this session, whoever holds it. Never which one. Windows gives the same answer for a key
// that is up and for a question that it refuses, so "clear" is said only when it can not have refused. Not read means that nobody has
// asked for this look, because the last time was only just before. So two looks that say something are always of two different moments.
enum class Keys : std::uint8_t { unknown, down, clear, not_read };

// What became of the one event that wakes a display.
enum class Wake : std::uint8_t { none, sent, late, other_screen, screen_saver, unknown, refused, display_on, unlocked };

struct Message {
    Op op{};
    std::uint32_t helper = 0, section_bytes = 0;      // open
    LinkId peer_link{};                               // open
    std::uint64_t section = 0, channel = 0;           // open
    std::uint64_t cancel = 0;                         // open: an event. Once it is signaled, no display is woken any more, whatever is still on its way
    Role role{};                                      // open
    std::uint64_t input_cancel = 0;                   // open: another event. While it is signaled, nothing is typed or clicked
    std::uint64_t revision = 0;                       // permit, revoke, wake, keep; account and display name the one that they answer
    std::uint64_t look = 0;                           // permit, wake: the look that it rests on; look: its own number; page: the display it was of
    std::uint64_t at = 0;                             // permit, wake, keep: its end; look, page: when Windows was asked
    staff_console::Stamp stamp;                       // permit; account has the last one
    std::uint32_t context = 0, layout = 0;            // permit: the Agent's own numbers
    std::uint32_t session = 0;                        // open, look; wake: the one that it is for
    bool prelogon = false;                            // permit, wake: nobody has signed in there. Otherwise somebody has, and it is locked
    staff_console::ScreenKind kind{};                 // permit
    bool control = false;                             // permit: this technician may type and click on it
    staff_console::Key32 manifest{}, viewer{};        // permit: who this technician is, as the Agent itself has verified it. Both, or zero
    Desktop desktop{};                                // look
    bool ui_access = false;                           // look
    std::optional<LayoutIdentity> display;            // look
    std::uint64_t sequence = 0;                       // page
    std::uint32_t page_revision = 0;                  // page; permit: the page that it names, or zero when it names none
    PageComparison comparison{};                      // page
    std::uint32_t capture = 0, publication = 0;       // account: the last ones there were, or zero
    bool work_settled = false, inputs_released = false, private_wiped = false, shared_returned = false; // account
    std::uint32_t last_dispatch = 0, started = 0, ended = 0; // account: how many events there were. Never which ones
    std::uint16_t held = 0;                           // account: keys and buttons that are still down
    bool delivery_doubted = false;                    // account: something went down, or may have, that nobody can account for. Never because of a whole tap
    Panel panel{};                                    // look
    std::uint64_t panel_sequence = 0, panel_at = 0;   // look: the panel's own last proof, and when that was
    std::uint32_t panel_position = 0;                 // open, visible look: optional vertical position on the ordinary desktop
    Keys keys{};                                      // look: of the same moment and the same desktop, or not read for this one
    PanelEnd panel_end{};                             // panel_end, with the helper, its last look or zero, and the time
    bool on = false;                                  // keep; display: it is being kept on
    Wake woken{};                                     // display
    bool operator==(const Message&) const = default;
};

std::optional<records::Buffer> encode(const Message& message, const LinkId& link, std::uint32_t sequence);
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence);

class Order {
public:
    bool next(Op op);

private:
    bool opened_ = false, ready_ = false, finishing_ = false, finished_ = false, woken_ = false, panel_ended_ = false;
};

} // namespace agent_link

// What became of one key or click. Refused means that Windows has certainly taken none of it. Delivered means that Windows has taken it
// and that nothing is down because of it, except a key or button that is meant to be held. Unknown means that something may still be down.
enum class InputOutcome : std::uint8_t { none, delivered, refused, unknown };

// Where it ended up, which is another question. It is only asked about what was delivered. Anything but the first one ends the screen,
// and says nothing about any key.
enum class InputPlacement : std::uint8_t {
    same,       // The same page has the same box as before, or there was nothing to ask.
    closed,     // The page or the whole desktop is gone, as after the last digit of a PIN.
    changed,    // Another box or control has the keyboard now.
    unanswered, // Nobody has said it in time, or Windows took only a part.
    withdrawn,  // It was taken back while somebody still asked.
};

namespace peer_link { // FHP1

enum class Op : std::uint8_t {
    ask = 1,     // From the peer: one picture of exactly this.
    give_back,   // From the peer: it has its own copy of this publication, or does not want it.
    done,        // From the peer, after closing: it waits for nothing any more. The last one.
    paint,       // From the peer: the viewer has signed that this very picture was painted.
    dispatch,    // From the peer: one event that the viewer has signed.
    fence,       // From the peer: it has left this screen, and that was the last event it sent.
    suspend,     // From the peer: the line is silent. Everything that is held is let go, and no picture from before counts for an event any more. The screen stays.
    move_tab,    // From the peer: a signed vertical step, distinct from paint and dispatch.
    answer = 65, // From the helper: the picture lies in the shared memory under this number, or there is none.
    wiped,       // From the helper: the memory is empty again.
    closing,     // From the helper: it takes no more requests. One that crossed this gets no answer, and there is no picture of it.
    result,      // From the helper: what became of one event. Every one has a result, in their order.
    input_closed, // From the helper: this screen gets no more events. One that crossed this is refused.
    released,    // From the helper, after its input_closed and the peer's fence: whether everything that was held is let go.
    suspended,   // From the helper, once for each suspend: whether that is done. Every event up to the one that it names has had its result.
};

struct Message {
    Op op{};
    CaptureAsk ask;                // ask; answer has the same one
    std::uint32_t publication = 0; // give_back, wiped; answer: zero without a picture
    std::uint64_t until = 0;       // answer: when this picture ends, from the leave that it was begun with. Zero without one. dispatch: the end of the leave under which the peer has sent it. It limits nothing in the helper, which has its own from the Agent.
    LinkId nonce{};                // answer: random, made by the helper for this one picture. Zero without one.
    records::Buffer proof;         // paint, move_tab, dispatch: exactly what the viewer has signed, see staff_console_proof.hpp
    staff_console::Stamp stamp;    // paint and dispatch: the one in the proof. fence, suspend, result, input_closed, released, suspended
    std::uint32_t dispatch = 0;    // dispatch, result; fence, suspend and released: the last one that was sent on this link, or zero; suspended: the one in its suspend
    InputOutcome outcome{};        // result
    InputPlacement placement{};    // result
    bool work_settled = false, inputs_released = false, delivery_doubted = false; // released; suspended has the last two
    bool operator==(const Message&) const = default;
};

std::optional<records::Buffer> encode(const Message& message, const LinkId& link, std::uint32_t sequence);
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence);

// One picture after another: ask, answer, and if there was one, give back and wiped. Both ends ask for both directions.
//
// Input has an order of its own next to that. A screen gets input from the first paint that names it. Either side can leave it, the
// helper with input_closed and the peer with its fence. Both are always said, and the helper's released is the end of it. Only then
// can another screen get input. In between the peer can suspend it, one time after another. Leaving it waits for no answer to that.
class Order {
public:
    bool next(const Message& message);
    bool idle() const { return phase_ == Phase::idle; }
    bool closed() const { return closing_; }

private:
    bool enters(staff_console::Stamp stamp);

    enum class Phase { idle, asked, published, returned } phase_ = Phase::idle;
    CaptureAsk ask_;
    std::uint32_t last_number_ = 0, publication_ = 0;
    bool closing_ = false, crossed_ = false, done_ = false;

    staff_console::Stamp screen_; // The last one with input.
    bool painted_ = false, closed_ = false, fenced_ = false, settled_ = true, suspending_ = false;
    std::uint32_t suspended_at_ = 0; // The last event before it.
    std::uint32_t sent_ = 0, answered_ = 0; // Events. Their numbers go on from one helper to the next, so the first one here can be any.
};

} // namespace peer_link

// The shared memory between one helper and one peer. Only the helper can write to it. It holds one picture at a time, in
// whichever order the links say, and it is empty in between.
inline constexpr std::size_t slot_header_bytes = 4'096;
inline constexpr std::size_t slot_bytes = slot_header_bytes + std::size_t{staff_console::max_pixels} * 4;

struct SlotHeader {
    std::uint32_t magic = 0, publication = 0, number = 0, width = 0, height = 0;
    bool operator==(const SlotHeader&) const = default;
};
inline constexpr std::uint32_t slot_magic = 0x31534846; // FHS1

} // namespace frontera::secure_console
