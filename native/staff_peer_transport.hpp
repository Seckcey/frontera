#pragma once

// The host's end of one Frontera v2 connection, for the media peer. It follows the host paths of web/src/tunnel-client.ts, so the
// browser viewer and the relay cannot tell the two apart. One owner calls it from one thread and tells it what the sockets did.
// It keeps every deadline on both clocks. Nothing reconnects, and nothing here shows or controls a screen.

#include "staff_console_proof.hpp"
#include "staff_console_state.hpp"
#include "staff_peer_records.hpp"

#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>

namespace frontera::staff_peer {

enum class TransportPhase { prepared, joining, active, stopping, ended };
enum class Lane { control, media };
enum class Evidence { manifest, stop, ended };

// What the encrypted picture, answer and input records carry. Both sides choose it before they connect. Nothing is guessed.
//   pictures  plain pictures of one desktop, as the browser viewer has always used
//   console   frontera_console_v2 messages: screens that change, with one picture at a time. Everything that the viewer says is
//             signed by it as well, so that the helper can check it again without having to believe this process
enum class Payload { pictures, console };

struct Clock { double monotonic = 0; std::int64_t wall = 0; }; // Milliseconds. The first never goes back.

inline constexpr double join_ms = 12'000, first_frame_ms = 8'000, outstanding_frame_ms = 3'500, visible_frame_ms = 4'000, stop_confirm_ms = 3'000, stop_observe_ms = 8'000, challenge_pace_ms = 260;
// A console picture needs this much of its time when it is offered. Once it counts it has to leave in time, or the attempt ends, and
// between those two a busy PC can let this process wait for a moment.
inline constexpr double hand_over_ms = 30;
inline constexpr std::int64_t pilot_lifetime_ms = 30 * 60 * 1'000;
inline constexpr std::size_t max_control_buffered = 65'536, max_media_buffered = 1'048'576;
inline constexpr std::size_t early_packets = 4, early_packet_bytes = 2'048, early_total_bytes = 4'096;
inline constexpr char fixed_host_origin[] = "https://frontera-host.invalid";

// Keys for one attempt. The Agent registers the open halves before it receives the bootstrap.
struct HostKeys {
    crypto::KeyPair exchange;
    crypto::SigningPair signing;
    static std::optional<HostKeys> make();
};

// What the relay handed out for this attempt. Used once.
struct TransportBootstrap {
    TransportScope scope;
    std::string control_ticket, media_ticket;
    static std::optional<TransportBootstrap> parse(std::string_view json);
};

struct SocketAddress { std::string host; std::uint16_t port = 443; };
std::optional<SocketAddress> socket_address(std::string_view target); // wss://host or wss://host:port

// Leave to send and to accept, until both cutoffs. Each one replaces the one before.
struct TransportGrant {
    std::int64_t sequence = 0, local_lease = 0, peer_lease = 0;
    double monotonic_cutoff = 0;
    std::int64_t wall_cutoff = 0;
    std::string_view local_wire, peer_wire; // The two signed leases that it comes from. Only for the length of the call.
};

struct TransportEnd {
    std::string reason;
    bool expired = false;    // A limit passed, as opposed to a Stop.
    bool signed_end = false; // The authority signed how it ended.
    bool confirmed = false;  // It signed a clean Stop, after our own signed one.
    std::string digest;
    std::int64_t ended_at = 0;
};

// The sockets and the clocks. Calls return at once. Answers come back through PeerTransport.
class TransportPort {
public:
    virtual ~TransportPort() = default;
    virtual Clock now() = 0;
    virtual bool connect(Lane lane, const SocketAddress& address, std::string_view path, std::string_view origin) = 0;
    // `until` is on the monotonic clock. What could not be given to the network by then never is, and the lane ends instead,
    // because the records on it are counted.
    virtual bool send(Lane lane, bool text, Bytes data, double until = std::numeric_limits<double>::infinity()) = 0;
    virtual std::size_t buffered(Lane lane) = 0; // Accepted here and not yet given to the network.
    virtual void close(Lane lane) = 0;           // Nothing about this lane is reported afterwards.
};

// Every answer of false ends the attempt.
class TransportObserver {
public:
    virtual ~TransportObserver() = default;
    virtual bool evidence(Evidence kind, std::string_view envelope) = 0; // The exact signed bytes.
    virtual bool granted(const TransportGrant& grant) = 0;
    virtual bool painted(std::int64_t picture) = 0; // Pictures only.
    virtual bool input(View payload) = 0;           // Pictures only.
    // Console only: an acknowledgment, a cleared receipt or an input event, already checked against what was sent. Whether it
    // still counts is for the state machine to say. `proof` is exactly what the viewer has signed, and its signature is right.
    virtual bool console(const staff_console::Message&, View /*proof*/) { return false; }
    virtual void clean_up() = 0; // Once, when media has stopped for good. Answer with cleaned_up, also much later.
    virtual void ended(const TransportEnd& end) = 0;
};

// How large a picture may be, from how long the last ones took to be painted. Same numbers as web/src/staff-frame-budget.ts.
class FrameBudget {
public:
    std::size_t limit(double now) const;
    void painted(double now, double elapsed, std::size_t bytes);

private:
    std::size_t bytes_ = 40 * 1024;
    std::optional<double> last_;
};

class PeerTransport {
public:
    PeerTransport(HostKeys keys, TransportPort& port, TransportObserver& observer, Payload payload = Payload::pictures);
    ~PeerTransport();
    PeerTransport(const PeerTransport&) = delete;
    PeerTransport& operator=(const PeerTransport&) = delete;

    const std::string& exchange_key() const { return exchange_key_; }
    const std::string& signing_key() const { return signing_key_; }

    // Once. The bootstrap must match what the Agent verified on its own.
    bool start(const TransportScope& expected, TransportBootstrap bootstrap);

    void opened(Lane lane);
    void text(Lane lane, std::string_view message);
    void binary(Lane lane, View packet);
    void closed(Lane lane);
    void tick();
    std::optional<double> next_wake(); // On the monotonic clock. Call tick then.

    void stop(std::string reason = "local_stop");
    void cleaned_up(bool complete);

    std::size_t picture_room(); // The largest picture that may be sent now, or zero.
    std::optional<std::int64_t> send_picture(View picture);

    // Console: a switch ends the screen before and its pictures. A screen announces the next one. Then one picture at a time.
    bool send_switch(std::uint32_t generation);
    bool send_screen(const staff_console::Message& screen);
    // The picture gets its identifier here, with the random part that the helper has made for it. Then `accept` decides whether it counts: the exact capture, its age and what is
    // allowed now. Only then is it sent, in the same step. Refused or too old, nothing is sent and the attempt goes on. If it
    // cannot be sent after it was accepted, the attempt ends, so that nobody waits for a picture that never left.
    std::optional<staff_console::FrameRef> send_console_picture(staff_console::Stamp stamp, View jpeg, const std::array<std::uint8_t, 16>& nonce, double fresh_until, const std::function<bool(const staff_console::FrameRef&)>& accept);

    TransportPhase phase() const { return phase_; }
    const std::optional<TransportEnd>& end() const { return end_; }

private:
    struct Limit { double monotonic = 0; std::int64_t wall = 0; };
    struct Challenge { std::int64_t sequence = 0; std::string nonce; double sent = 0; };
    struct Sent { PictureId id{}; double at = 0; std::size_t bytes = 0; staff_console::Stamp stamp{}; };
    struct StopChallenge { std::string challenge; Limit until; };

    bool running() const { return phase_ == TransportPhase::joining || phase_ == TransportPhase::active; }
    bool both_open() const { return open_[0] && open_[1]; }
    static bool within(const Limit& limit, const Clock& now) { return now.monotonic < limit.monotonic && now.wall < limit.wall; }
    bool local_live(const Clock& now) const { return local_ && within(hard_, now) && within(*local_, now); }
    bool peer_live(const Clock& now) const { return peer_ && within(hard_, now) && within(*peer_, now); }
    std::optional<double> progress_deadline() const;
    const char* overdue(const Clock& now) const; // The limit that has passed, or null.

    void check();
    bool forwarding();
    bool send_text(std::string_view text);
    bool send_packet(Bytes packet);
    bool send_record(RecordKind kind, View plain, double cutoff = std::numeric_limits<double>::infinity());
    void answer_challenge(const std::string& nonce);
    void serve_challenge();
    void challenged(const std::string& nonce);
    void shake_hands();
    void activate();
    void grant();
    void received(View packet);
    bool accept_peer_lease(const Bytes& payload, std::int64_t sequence, bool first);
    void signed_message(std::string_view raw);
    void on_manifest(const Envelope& envelope, std::string_view raw);
    void on_lease(const Envelope& envelope, std::string_view raw, const Clock& arrived);
    void drain_lease(const Envelope& envelope, bool required);
    void on_stop(const Envelope& envelope, std::string_view raw);
    void on_ended(const Envelope& envelope, std::string_view raw);
    void confirm_stop();
    bool tell(Evidence kind, std::string_view raw);
    void refused();
    void fail(const char* reason);       // Stops, or ends when already stopping.
    void leave(std::string reason, bool tell_relay);
    void finish(std::string reason);     // Ends without a signed end.
    void crypto_failed(const char* reason);
    void conclude(TransportEnd end, std::string_view raw);
    void drop_media();
    void drop_secrets();
    bool upload_busy();
    bool send_message(const staff_console::Message& message);
    void answered(const PictureId& id, staff_console::Stamp stamp, const staff_console::Message* message, View proof);
    void console_record(const MediaRecord& record);

    TransportPort& port_;
    TransportObserver& observer_;
    HostKeys keys_;
    std::string exchange_key_, signing_key_;
    TransportPhase phase_ = TransportPhase::prepared;
    TransportBootstrap boot_;
    crypto::Key authority_{};
    std::optional<TransportEnd> end_;
    std::string reason_;
    Limit hard_;
    double join_by_ = 0, first_frame_by_ = 0, stop_by_ = 0, observe_by_ = 0; // Confirm until the first, and keep listening for the signed end until the second.
    bool open_[2] = {}, media_admitted_ = false, server_ready_ = false, stop_seen_ = false;

    std::optional<Manifest> manifest_;
    crypto::Secret<32> receive_key_, send_key_;
    std::optional<std::string> scheduled_;
    std::optional<Challenge> inflight_, draining_;
    std::set<std::string> challenge_nonces_, peer_nonces_;
    bool challenge_sent_ = false;
    double last_challenge_ = 0;
    std::int64_t challenge_sequence_ = 0, local_sequence_ = 0, drained_sequence_ = 0, peer_sequence_ = 0;
    std::optional<Limit> local_, peer_, granted_; // The last grant ends by itself, even while newer leases are live.
    std::string lease_wire_, peer_wire_;
    std::int64_t grant_sequence_ = 0, granted_local_ = 0, granted_peer_ = 0;

    std::unique_ptr<RecordSender> sender_;
    std::unique_ptr<RecordReceiver> receiver_;
    bool local_ready_ = false, peer_ready_ = false;
    std::vector<Bytes> early_;
    std::size_t early_bytes_ = 0;

    std::map<std::int64_t, Sent> pictures_; // Sent and not yet painted.
    std::int64_t last_sent_ = 0, last_painted_ = 0;
    std::optional<double> first_painted_, painted_at_;
    FrameBudget budget_;

    Payload payload_;
    staff_console::Stamp stamp_; // The screen that was announced last. No mapping while switching.
    std::uint32_t last_mapping_ = 0;
    std::optional<double> screen_at_;
    std::optional<staff_console::FrameRef> last_picture_; // Of this screen, answered or not.
    std::deque<staff_console::FrameRef> retired_;         // The last picture of each screen before, until the viewer cleared it.

    bool cleanup_asked_ = false, cleanup_done_ = false, cleanup_broken_ = false, stopped_sent_ = false;
    std::optional<StopChallenge> stop_challenge_;
};

} // namespace frontera::staff_peer
