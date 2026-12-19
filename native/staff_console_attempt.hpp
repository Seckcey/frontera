#pragma once

// One technician's attempt inside the restricted media peer. This is the only place where pictures, acknowledgments and input
// are put in order. The Agent says what Windows shows and what is allowed, and for how long. The helper takes the pictures and
// has its permission from the Agent as well, so this process alone can neither look nor type. Everything here runs on one
// thread and never waits.

#include "staff_console_encoder.hpp"
#include "staff_peer_control.hpp"
#include "staff_peer_transport.hpp"

#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <optional>

namespace frontera::staff_peer {

// One picture that is wanted. The helper compares all of it with what the Agent allows it right now.
struct CaptureAsk {
    staff_console::Stamp stamp;
    std::uint32_t number = 0, context = 0, layout = 0, width = 0, height = 0;
    staff_console::Desktop desktop{};
    bool page = false; // The sign-in page. The helper also compares it and tells the Agent, not us.
    bool operator==(const CaptureAsk&) const = default;
};

struct CaptureAnswer {
    CaptureAsk ask;
    Picture picture; // Our own copy. The shared memory has been wiped and given back. Empty when there is no picture.
};

// One verified helper. Calls return at once.
class HelperPort {
public:
    virtual ~HelperPort() = default;
    virtual bool begin(const CaptureAsk& ask) = 0; // One at a time.
    virtual std::optional<CaptureAnswer> finished() = 0; // Once for each.
    virtual void stop() = 0;
    virtual bool given_back() = 0; // Nothing of any picture is in the shared memory, or on its way there.
};

class ConsoleAttempt final : private TransportObserver {
public:
    static constexpr double fresh_ms = 250;  // Older facts about Windows allow nothing.
    static constexpr double pace_ms = 100;   // Between two pictures.
    static constexpr double poll_ms = 5;     // While a helper or the encoder is busy.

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
    void answer(bool helpers_clean);
    void stop(staff_console::End why, const char* reason);
    void tell(const control::Message& message);

    bool evidence(Evidence kind, std::string_view envelope) override;
    bool granted(const TransportGrant& grant) override;
    bool painted(std::int64_t) override { return false; }
    bool input(View) override { return false; }
    bool console(const staff_console::Message& message) override;
    void clean_up() override;
    void ended(const TransportEnd& end) override;

    control::Port& agent_;
    TransportPort& sockets_;
    OpenHelper open_helper_;
    std::unique_ptr<PeerTransport> transport_;
    std::optional<staff_console::ConsoleState> state_;
    staff_console::Scope scope_;

    std::optional<control::Permit> permit_;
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
    std::uint64_t last_picture_ = 0, sent_picture_ = 0; // Fingerprints. They never leave this process.
    std::string reason_;
    bool begun_told_ = false, ended_told_ = false;
    bool stopping_ = false, cleaning_ = false, accounted_ = false, clean_ = false, answered_ = false, finishing_ = false, over_ = false;
};

// Runs one attempt on this thread until it is over. `message` is signaled while the Agent has said something.
class PeerSockets;
void run_console_attempt(ConsoleAttempt& attempt, PeerSockets& sockets, HANDLE message);

} // namespace frontera::staff_peer
