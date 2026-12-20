#pragma once

// One technician's attempt inside the restricted media peer. This is the only place where pictures, acknowledgments and input
// are put in order. The Agent says what Windows shows and what is allowed, and for how long. The helper takes the pictures and
// has its permission from the Agent as well, so this process alone can neither look nor type. Everything here runs on one
// thread and never waits.

#include "secure_console_link.hpp"
#include "staff_console_action.hpp"
#include "staff_console_encoder.hpp"
#include "staff_console_end.hpp"
#include "staff_peer_control.hpp"
#include "staff_peer_transport.hpp"

#include <algorithm>
#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>

namespace frontera::staff_peer {

using secure_console::CaptureAsk; // The helper compares all of it with what the Agent allows it right now.

struct CaptureAnswer {
    CaptureAsk ask;
    Picture picture; // Our own copy. The shared memory has been wiped and given back. Empty when there is no picture.
    double until = 0; // On the monotonic clock: when it ends, counted from when the helper began it.
    secure_console::LinkId nonce{}; // The helper's own number for it. Zero without a picture.
};

struct InputAnswer { // What became of one event.
    staff_console::Stamp stamp;
    std::uint32_t dispatch = 0;
    staff_console::Delivery delivery = staff_console::Delivery::unknown;
    secure_console::InputPlacement placement{}; // Where it ended up. Anything but the first one means that nothing is down because of it.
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
    virtual void move_tab(staff_console::Stamp, View) {}
    virtual bool painted(staff_console::Stamp /*stamp*/, View /*proof*/) { return false; }
    virtual bool dispatch(staff_console::Stamp /*stamp*/, std::uint32_t /*number*/, std::uint64_t /*until_us*/, View /*proof*/) { return false; } // False when it certainly never left.
    // Once for each event, in their order. Everything else that the helper says about input is heard only after the answers that came before
    // it were taken. So nothing below is ever true too early.
    virtual std::optional<InputAnswer> answered() { return std::nullopt; }
    // The line to the technician is silent: let go of everything, and count no picture from before for an event any more. The screen
    // stays. False when there was nothing to ask for. One at a time, and `let_go` says once that it is done.
    virtual bool suspend() { return false; }
    virtual bool let_go() { return false; }
    virtual void leave_input() {}                  // The screen is gone here. No more events follow for it.
    virtual std::optional<staff_console::Stamp> closed_screen() { return std::nullopt; } // Once: the helper has closed this screen, whoever wanted that. Everything of it can be settled by then.
    virtual bool input_settled() { return true; }  // Nothing of any screen is open.
    virtual bool input_lost() { return false; }    // Something that was typed or held will never be accounted for.
    virtual std::optional<bool> input_released() { return std::nullopt; } // What its last account said: everything that was held is let go of. Nothing once another event was sent after that.
    virtual bool spent() { return true; }          // Its process has ended, and everything that it had ever said was heard.
};

class ConsoleAttempt final : private TransportObserver {
public:
    static constexpr double fresh_ms = 250;  // Older facts about Windows allow nothing.
    static constexpr double picture_ms = 500; // How old a picture may get. It also needs leave all the while: a gap ends its screen.
    static constexpr double pace_ms = 100;   // Between two pictures.
    static constexpr double better_ms = 200; // Between two whole pictures of the same screen, when the second one can only be sharper.
    static constexpr double poll_ms = 5;     // While a helper or the encoder is busy.
    // Events that wait here, and those that the helper has. After a short silence all come at once that were made in it, and the viewer
    // goes on sending for `slow_ms`. They then leave at the rate that the helper takes.
    static constexpr std::size_t max_typed = 256, max_under_way = 16;
    static constexpr std::size_t recovery_room = 16 * 1'024, small_recovery_room = 8 * 1'024; // For a picture that only has to bring typing back.
    static constexpr double last_words_ms = 250; // So long what a helper had said before its process ended may take to get here.
    static constexpr int codec_tries = 3; // So many in a row, and the encoder is broken. One alone can happen when memory is short.

    using OpenHelper = std::function<std::unique_ptr<HelperPort>(const control::Message&)>;

    ConsoleAttempt(control::Port& agent, TransportPort& sockets, OpenHelper open_helper, Encode encode = windows_encoder(), Payload payload = Payload::console, RtcOptions rtc = {});
    ~ConsoleAttempt() override;

    void step();        // Does whatever can be done now.
    double next_wake(); // On the monotonic clock. Earlier when a message, a packet or a stop comes.
    bool listening() const { return !agent_.failed(); }
    bool encoding() const { return encoding_; }
    bool accounted() const { return accounted_; } // After a Stop: the Agent was told what came back here.
    bool over() const { return over_; } // The last word is said, or nobody is left to say it to. Nothing is held any more.
    PeerTransport* transport() { return transport_.get(); } // For the sockets. Null before Open.
    bool suspended() const { return transport_ && transport_->v3() ? transport_->paused() || transport_->frozen() : line_.suspended(); } // Nothing is typed, because the line is silent.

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
    void encode(CaptureAnswer& answer, double judged);
    void publish(EncodedPicture& made);
    void mind_line();
    void hold_input();
    void clean();
    void type();
    void hear_input();
    void leave_screen();
    void begin_anew();
    void finish_helper(bool at_once = false);
    void take_helper(const control::Message& message);
    void tell_pause();
    void pause_input(bool leaves_down = false);
    void answer(bool helpers_clean);
    void stop(staff_console::End why, std::string_view reason, std::string_view origin = "peer");
    std::string numbers(std::string_view origin);
    void tell(const control::Message& message);

    bool evidence(Evidence kind, std::string_view envelope) override;
    bool granted(const TransportGrant& grant) override;
    bool painted(std::int64_t) override { return false; }
    bool input(View) override { return false; }
    bool console(const staff_console::Message& message, View proof) override;
    void freeze(bool switching) override;
    void visibility(bool hidden) override;
    bool released() override;
    bool cleared(std::uint32_t generation) override;
    bool resumable() override;
    void reopened() override;
    void clean_up() override;
    void ended(const TransportEnd& end) override;

    Payload payload_;
    RtcOptions rtc_;
    std::uint64_t tenure_ = 0;
    bool ordinary_ = false;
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
    std::uint32_t capture_at_receipt_ = 0;
    double begun_ = -1e9;
    double captured_at_ = 0, painted_at_ = 0, published_at_ = -1e9; // The last genuine capture, from when it was asked for. The last acknowledgment. The last picture that left.
    double picture_until_ = 0; // Of the picture that is being made. Nothing extends it, and leave can end sooner.
    secure_console::LinkId picture_nonce_{};

    // What the viewer shows. Only its own signed word that it has painted a picture makes that picture the one that tiles go over.
    struct Reference { staff_console::FrameId id{}; std::shared_ptr<const Shown> shown; };
    struct Pending { staff_console::FrameRef frame; std::shared_ptr<const Shown> after; };
    Reference shown_;                // Nothing on a new screen, so it begins with a whole picture.
    std::optional<Pending> pending_; // On its way. Nothing else is made or sent meanwhile.
    staff_console::FrameId encoding_over_{}; // The picture that the encoder compares with.
    std::size_t encoding_room_ = 0, whole_room_ = 0; // What it may use now, and what the last whole picture could use.
    staff_console::Quality quality_ = staff_console::Quality::automatic;
    staff_console::Quality encoding_quality_ = staff_console::Quality::automatic, published_quality_ = staff_console::Quality::automatic;
    bool encoding_changes_ = false; // It was told that everything is sharp, so that it sends only what has changed.

    staff_console::LineWatch line_;
    bool helper_knows_ = false; // It has heard of this screen, with the first picture that was painted on it.
    bool let_go_ = true; // After the line has fallen silent: the helper has nothing more to let go of.
    double let_go_by_ = 0;
    bool announced_control_ = false, told_paused_ = false; // What the viewer was told with this screen, and since.
    staff_console::ScreenKind kind_ = staff_console::ScreenKind::unknown; // Of it.
    bool interactive_ = false; // The technician may have typed on it.
    struct Gone { std::uint32_t helper = 0; double by = 0; };
    std::optional<Gone> gone_; // Its process has ended. `helper_` is there only for its last words.
    std::optional<control::Message> next_helper_; // It came meanwhile.
    std::optional<double> left_by_;  // Until when the helper has to say that everything of the last screen came back.

    struct Typed { // One event that still waits for its turn, or the word that a picture was painted. It is wiped when it goes.
        staff_console::FrameRef frame;
        bool painted = false;
        std::uint32_t sequence = 0, elapsed = 0, slot = 0;
        staff_console::Effect effect{};
        staff_console::InputAction action;
        records::Buffer proof;
        double at = 0, limit = 0; // Arrival and the immutable permission cutoff.
    };
    void painted(const Typed& word);
    std::deque<Typed> typed_;
    struct Sent { // One that the helper has.
        std::uint32_t number = 0;
        std::uint32_t sequence = 0;
        bool matters = true; // When it is refused.
        staff_console::Effect effect{};
        std::uint32_t slot = 0;
        std::string_view kind = "none";
    };
    bool leaves_down(const Sent& word) const;

    // About the screen that the helper had last: what is known here when something of it is never accounted for. Kinds and counts only.
    struct InputFacts {
        std::string_view first = "none"; // Which step it was.
        std::uint32_t helper = 0, dispatch = 0;
        staff_console::Stamp stamp;
        std::string_view kind = "none";  // Of that event: the one in doubt, or else the last one that was more than a move.
        std::size_t held = 0, started = 0, finished = 0; // Keys and buttons that are down as far as anybody here knows. Events that went to the helper, and those that it has answered.
        std::optional<bool> released;                    // What the helper has said about exactly these events. Whether the desktop was the same all along is only known there.
    };
    void input_fails(std::string_view step, const Sent* word = nullptr);
    InputFacts input_;
    std::optional<InputFacts> first_failure_; // As it was then. What is cleaned up afterwards changes nothing about it.
    std::deque<Sent> under_way_;
    std::set<std::uint32_t> held_; // Keys and buttons that are down on this screen.
    staff_console::InputRate rate_{24};
    bool input_lost_ = false;
    struct Counts { // For the Agent's log. Numbers only.
        std::uint32_t whole = 0, tiles = 0, unchanged = 0, oversize = 0, fallback = 0, expired = 0, cancelled = 0, codec_error = 0, invalid = 0, unsent = 0, resync = 0, silence = 0;
        std::size_t last_bytes = 0;
    } counts_;
    int codec_errors_ = 0; // In a row.
    std::string reason_;
    bool begun_told_ = false, ended_told_ = false;
    bool stopping_ = false, cleaning_ = false, accounted_ = false, clean_ = false, answered_ = false, finishing_ = false, over_ = false;
};

// Runs one attempt on this thread until it is over. `message` is signaled while the Agent has said something.
class PeerSockets;
void run_console_attempt(ConsoleAttempt& attempt, PeerSockets& sockets, HANDLE message);

} // namespace frontera::staff_peer
