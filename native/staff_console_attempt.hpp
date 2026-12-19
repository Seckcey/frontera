#pragma once

// One technician's attempt inside the restricted media peer. This is the only place where pictures, acknowledgments and input
// are put in order. The Agent says what Windows shows and what is allowed, and for how long. The helper takes the pictures and
// has its permission from the Agent as well, so this process alone can neither look nor type. Everything here runs on one
// thread and never waits.

#include "secure_console_link.hpp"
#include "staff_console_action.hpp"
#include "staff_console_encoder.hpp"
#include "staff_peer_control.hpp"
#include "staff_peer_transport.hpp"

#include <algorithm>
#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <set>

namespace frontera::staff_peer {

using secure_console::CaptureAsk; // The helper compares all of it with what the Agent allows it right now.

struct CaptureAnswer {
    CaptureAsk ask;
    Picture picture; // Our own copy. The shared memory has been wiped and given back. Empty when there is no picture.
    double until = 0; // On the monotonic clock: when it ends, from the leave that the helper had when it began.
    secure_console::LinkId nonce{}; // The helper's own number for it. Zero without a picture.
};

struct InputAnswer { // What became of one event.
    staff_console::Stamp stamp;
    std::uint32_t dispatch = 0;
    staff_console::Delivery delivery = staff_console::Delivery::unknown;
};

// One verified helper. Calls return at once.
class HelperPort {
public:
    virtual ~HelperPort() = default;
    virtual bool begin(const CaptureAsk& ask) = 0; // One at a time.
    virtual std::optional<CaptureAnswer> finished() = 0; // Once for each.
    virtual void stop() = 0;
    virtual bool given_back() = 0; // Nothing of any picture is in the shared memory, on its way there, or still held at this end.

    // Input. One screen after another: it gets input from the first paint that names it until either side leaves it, and the next
    // one has to wait until the helper has said that everything of this one came back. `proof` is what the viewer has signed.
    virtual bool painted(staff_console::Stamp /*stamp*/, View /*proof*/) { return false; }
    virtual bool dispatch(staff_console::Stamp /*stamp*/, std::uint32_t /*number*/, std::uint64_t /*until_us*/, View /*proof*/) { return false; } // False when it certainly never left.
    virtual std::optional<InputAnswer> answered() { return std::nullopt; } // Once for each event, in their order.
    virtual void leave_input() {}                  // The screen is gone here. No more events follow for it.
    virtual bool input_closed() { return false; }  // The helper has closed the screen that has input now, whoever wanted that.
    virtual bool input_settled() { return true; }  // Nothing of any screen is open.
    virtual bool input_lost() { return false; }    // Something that was typed or held will never be accounted for.
};

class ConsoleAttempt final : private TransportObserver {
public:
    static constexpr double fresh_ms = 250;  // Older facts about Windows allow nothing.
    static constexpr double pace_ms = 100;   // Between two pictures.
    static constexpr double poll_ms = 5;     // While a helper or the encoder is busy.
    static constexpr double transport_ms = 250; // For a picture on its way to the viewer, and for what is typed on it on its way back.
    static constexpr std::size_t max_typed = 32, max_under_way = 16; // Events that wait here, and those that the helper has.

    using OpenHelper = std::function<std::unique_ptr<HelperPort>(const control::Message&)>;

    ConsoleAttempt(control::Port& agent, TransportPort& sockets, OpenHelper open_helper);
    ~ConsoleAttempt() override;

    void step();        // Does whatever can be done now.
    double next_wake(); // On the monotonic clock. Earlier when a message, a packet or a stop comes.
    bool listening() const { return !agent_.failed(); }
    bool encoding() const { return encoding_; }
    bool accounted() const { return accounted_; } // After a Stop: the Agent was told what came back here.
    bool over() const { return over_; } // The last word is said, or nobody is left to say it to. Nothing is held any more.
    PeerTransport* transport() { return transport_.get(); } // For the sockets. Null before Open.

private:
    using Time = staff_console::Time;

    Time now();
    void take(const control::Message& message);
    void open(const control::Message& message);
    void begin(const control::Message& message);
    bool allowed(double at) const;
    void apply();
    void follow();
    void settle();
    void produce();
    void publish(EncodedPicture& made);
    void clean();
    void type();
    void hear_input();
    void leave_screen();
    void pause_input(bool leaves_down = false);
    void answer(bool helpers_clean);
    void stop(staff_console::End why, const char* reason);
    void tell(const control::Message& message);

    bool evidence(Evidence kind, std::string_view envelope) override;
    bool granted(const TransportGrant& grant) override;
    bool painted(std::int64_t) override { return false; }
    bool input(View) override { return false; }
    bool console(const staff_console::Message& message, View proof) override;
    void clean_up() override;
    void ended(const TransportEnd& end) override;

    control::Port& agent_;
    TransportPort& sockets_;
    OpenHelper open_helper_;
    std::unique_ptr<PeerTransport> transport_;
    std::optional<staff_console::ConsoleState> state_;
    staff_console::Scope scope_;

    std::optional<control::Permit> permit_;
    std::optional<staff_console::Observation> seen_; // The last one that the state was given.
    double seen_at_ = 0, until_ = 0;
    double cutoff() const { return std::min(seen_at_ + fresh_ms, until_); } // Of the permit that holds now.
    std::uint64_t revoked_ = 0, applied_ = 0; // Nothing is applied while it is zero.

    std::unique_ptr<HelperPort> helper_;
    std::uint32_t helper_id_ = 0;
    std::atomic<std::uint32_t> generation_{1}; // What the encoder may still work for. Zero once everything is over.
    PictureEncoder encoder_;

    std::uint32_t told_ = 0; // The generation that the viewer and the Agent know.
    std::optional<CaptureAsk> capturing_;
    bool encoding_ = false;
    std::uint32_t capture_ = 0; // The state's number for what is being taken or encoded.
    double begun_ = -1e9;
    double picture_until_ = 0; // Of the picture that is being made, from the permit that it began with. A later permit never extends it.
    secure_console::LinkId picture_nonce_{};

    struct Typed { // One event that still waits for its turn, or the word that a picture was painted. It is wiped when it goes.
        staff_console::FrameRef frame;
        bool painted = false;
        double until = 0; // On the monotonic clock, from when it came. No later permit or picture ever extends it.
        std::uint32_t sequence = 0, elapsed = 0, slot = 0;
        staff_console::Effect effect{};
        staff_console::InputAction action;
        records::Buffer proof;
    };
    std::deque<Typed> typed_;
    struct Sent { // One that the helper has.
        std::uint32_t number = 0;
        bool matters = true; // When it is refused.
        staff_console::Effect effect{};
        std::uint32_t slot = 0;
    };
    bool leaves_down(const Sent& word) const;
    std::deque<Sent> under_way_;
    std::set<std::uint32_t> held_; // Keys and buttons that are down on this screen.
    double published_at_ = 0, acknowledged_at_ = 0; // When the last picture and the last one that was painted were taken, by this clock.
    staff_console::InputRate rate_{24};
    bool input_lost_ = false;
    std::uint64_t last_picture_ = 0, sent_picture_ = 0; // Fingerprints. They never leave this process.
    std::string reason_;
    bool begun_told_ = false, ended_told_ = false;
    bool stopping_ = false, cleaning_ = false, accounted_ = false, clean_ = false, answered_ = false, finishing_ = false, over_ = false;
};

// Runs one attempt on this thread until it is over. `message` is signaled while the Agent has said something.
class PeerSockets;
void run_console_attempt(ConsoleAttempt& attempt, PeerSockets& sockets, HANDLE message);

} // namespace frontera::staff_peer
