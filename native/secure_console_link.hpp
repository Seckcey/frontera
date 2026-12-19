#pragma once

// The helper's two private links. The Agent made both and gave each end to a process that it had verified.
//
//   FHC1  Agent and helper: what may be looked at and until when, what the helper sees, and its own account after every
//         withdrawal. This is the helper's only permission.
//   FHP1  media peer and helper: asking for one picture, saying that it lies in the shared memory, and giving the memory back.
//         The peer can ask. It can permit nothing.
//
// Every record names its link and counts without gaps in its own direction. No picture, no name of an account and nothing typed
// is ever in a record. Times are points on QueryPerformanceCounter in whole microseconds, as in staff_peer_control.hpp. The
// Agent has the first one in FronteraHelperControl.cs, and both run the same cases.

#include "secure_console_observation.hpp"
#include "secure_console_page.hpp"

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
};

// What became of the one event that wakes a display.
enum class Wake : std::uint8_t { none, sent, late, other_screen, screen_saver, unknown, refused, display_on, unlocked };

struct Message {
    Op op{};
    std::uint32_t helper = 0, section_bytes = 0;      // open
    LinkId peer_link{};                               // open
    std::uint64_t section = 0, channel = 0;           // open
    std::uint64_t cancel = 0;                         // open: an event. Once it is signaled, no display is woken any more, whatever is still on its way
    std::uint64_t revision = 0;                       // permit, revoke, wake, keep; account and display name the one that they answer
    std::uint64_t look = 0;                           // permit, wake: the look that it rests on; look: its own number; page: the display it was of
    std::uint64_t at = 0;                             // permit, wake, keep: its end; look, page: when Windows was asked
    staff_console::Stamp stamp;                       // permit; account has the last one
    std::uint32_t context = 0, layout = 0;            // permit: the Agent's own numbers
    std::uint32_t session = 0;                        // look; wake: the one that it is for
    bool prelogon = false;                            // wake: nobody has signed in there. Otherwise somebody has, and it is locked
    Desktop desktop{};                                // look
    bool ui_access = false;                           // look
    std::optional<LayoutIdentity> display;            // look
    std::uint64_t sequence = 0;                       // page
    std::uint32_t page_revision = 0;                  // page; permit: the page that it names, or zero when it names none
    PageComparison comparison{};                      // page
    std::uint32_t capture = 0, publication = 0;       // account: the last ones there were, or zero
    bool work_settled = false, inputs_released = false, private_wiped = false, shared_returned = false; // account
    bool on = false;                                  // keep; display: it is being kept on
    Wake woken{};                                     // display
    bool operator==(const Message&) const = default;
};

std::optional<std::vector<std::uint8_t>> encode(const Message& message, const LinkId& link, std::uint32_t sequence);
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence);

class Order {
public:
    bool next(Op op);

private:
    bool opened_ = false, ready_ = false, finishing_ = false, finished_ = false, woken_ = false;
};

} // namespace agent_link

namespace peer_link { // FHP1

enum class Op : std::uint8_t {
    ask = 1,     // From the peer: one picture of exactly this.
    give_back,   // From the peer: it has its own copy of this publication, or does not want it.
    done,        // From the peer, after closing: it waits for nothing any more. The last one.
    answer = 65, // From the helper: the picture lies in the shared memory under this number, or there is none.
    wiped,       // From the helper: the memory is empty again.
    closing,     // From the helper: it takes no more requests. One that crossed this gets no answer, and there is no picture of it.
};

struct Message {
    Op op{};
    CaptureAsk ask;                // ask; answer has the same one
    std::uint32_t publication = 0; // give_back, wiped; answer: zero without a picture
    std::uint64_t until = 0;       // answer: when this picture ends, from the leave that it was begun with. Zero without one.
    bool operator==(const Message&) const = default;
};

std::optional<std::vector<std::uint8_t>> encode(const Message& message, const LinkId& link, std::uint32_t sequence);
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence);

// One picture after another: ask, answer, and if there was one, give back and wiped. Both ends ask for both directions.
class Order {
public:
    bool next(const Message& message);
    bool idle() const { return phase_ == Phase::idle; }
    bool closed() const { return closing_; }

private:
    enum class Phase { idle, asked, published, returned } phase_ = Phase::idle;
    CaptureAsk ask_;
    std::uint32_t last_number_ = 0, publication_ = 0;
    bool closing_ = false, crossed_ = false, done_ = false;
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
