#pragma once

// The host's end of one Frontera v2 connection, for the media peer. It follows the host paths of web/src/tunnel-client.ts, so the
// browser viewer and the relay cannot tell the two apart. One owner calls it from one thread and tells it what the sockets did.
// It keeps every deadline on both clocks. Nothing reconnects, and nothing here shows or controls a screen.

#include "staff_console_proof.hpp"
#include "staff_console_state.hpp"
#include "staff_peer_records.hpp"
#include "staff_direct_session.hpp"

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
enum class Payload { pictures, console, console_v3 };

struct Clock { double monotonic = 0; std::int64_t wall = 0; }; // Milliseconds. The first never goes back.

// Of plain pictures. A session that follows the Windows screen has to outlast a silent line, so it has its own in staff_console::timing.
inline constexpr double join_ms = 12'000, first_frame_ms = 8'000, outstanding_frame_ms = 3'500, visible_frame_ms = 4'000, stop_confirm_ms = 3'000, stop_observe_ms = 8'000, challenge_pace_ms = 260;
// A console picture needs this much of its time when it is offered. Between that and the last look at the clock, right before it is
// encrypted, a busy PC can let this process wait for a moment. From then on it is part of the stream: it has its place in the queue,
// nobody can take it out any more, and the line has `picture_leaves_ms` to take it.
inline constexpr double hand_over_ms = 30, picture_leaves_ms = staff_console::timing::outstanding_ms;
inline constexpr std::int64_t pilot_lifetime_ms = 30 * 60 * 1'000;
// Bound storage for both lanes, including the work items for empty messages.
inline constexpr std::size_t socket_queue_bytes = 2 * 1'048'576;
inline constexpr bool socket_queue_full(std::size_t bytes, std::size_t events, std::size_t event_size) {
    return bytes > socket_queue_bytes || (event_size && events > (socket_queue_bytes - bytes) / event_size);
}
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
    // FC03 callbacks. The owner revokes local work before a route change and
    // reports release independently from the viewer's signed Clear.
    virtual void freeze(bool /*switching*/) {}
    virtual void visibility(bool /*hidden*/) {}
    virtual bool released() { return false; }
    virtual void reopened() {}
    virtual bool cleared(std::uint32_t) { return false; }
    virtual bool resumable() { return false; }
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

// The same for pictures of the Windows screen, whole ones and tiles alike. It counts whole encrypted records, and the time from when one
// was published until the viewer had painted it. Waiting for the line is part of that.
class ConsoleBudget {
public:
    static constexpr std::size_t least = 32 * 1'024, first = 40 * 1'024, most = staff_console::max_picture_record_bytes;
    static constexpr double idle_ms = 3'000; // Without an answer for so long, nobody knows what the line is like now.

    std::size_t limit(double now) const { return !last_ || now - *last_ >= idle_ms ? std::min(bytes_, first) : bytes_; }
    void painted(double published, double now, std::size_t bytes);

private:
    std::size_t bytes_ = first;
    std::optional<double> last_;
};

class PeerTransport {
public:
    PeerTransport(HostKeys keys, TransportPort& port, TransportObserver& observer, Payload payload = Payload::pictures, RtcOptions rtc = {});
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
    std::size_t record_room();  // Console: the same for the whole encrypted record.
    std::optional<std::int64_t> send_picture(View picture);

    // Console: a switch ends the screen before and its pictures. A screen announces the next one. Then one picture at a time.
    bool send_switch(std::uint32_t generation);
    bool send_screen(const staff_console::Message& screen);
    bool send_paused(bool paused); // About the desktop that was announced last, and only about one.
    // The picture gets its identifier here, with the random part that the helper has made for it. Then `accept` decides whether it counts: the exact capture, its age and what is
    // allowed now. Only then is it sent, in the same step, and only when nothing else waits for the line. Refused or too old, nothing is
    // sent and the attempt goes on. If it cannot be sent after it was accepted, the attempt ends, so that nobody waits for a picture that
    // never left. How large it may be was decided when it was made, see record_room. It is never turned away for that afterwards.
    using Accept = std::function<bool(const staff_console::FrameRef&)>;
    std::optional<staff_console::FrameRef> send_console_picture(staff_console::Stamp stamp, View jpeg, const std::array<std::uint8_t, 16>& nonce, double fresh_until, const Accept& accept);
    // Parts of the ordinary desktop, over the picture `base`. That has to be the one that the viewer has acknowledged last.
    std::optional<staff_console::FrameRef> send_console_tiles(staff_console::Stamp stamp, std::vector<staff_console::Tile> tiles, const staff_console::FrameId& base, const std::array<std::uint8_t, 16>& nonce, double fresh_until, const Accept& accept);

    bool v3() const { return !!v_; }
    bool frozen() const { return v_ && (v_->barrier || !v_->epoch); }
    bool needs_whole() const { return v_ && v_->need_whole; }
    bool direct_route() const { return v_ && v_->active; }
    bool paused() const { return v_ && (v_->pause || v_->hidden || v_->restarting); }
    bool settling(double at) const { return v_ && v_->closing && at < v_->stop_at + 2500 && phase_ == TransportPhase::stopping; }
    bool unsettled() const { return v_ && (v_->barrier || v_->unclean || v_->closing); }
    bool awaiting_originals() const { return v_ && !v_->copies.empty(); }
    double input_cutoff() const { return v_ ? v_->input_by : 0; }
    void tenure(std::uint64_t id) { if (v_) v_->tenure = id; }
    bool reserve_capture();
    void source_acquired();
    void abort_capture();
    void input_refused(std::uint32_t sequence);
    void pause_direct(std::uint32_t request = 0);
    TransportPhase phase() const { return phase_; }
    const std::string& reason() const { return reason_; } // Why it ends, as soon as it does. The first reason stays.
    bool ended_by_relay() const { return by_relay_; }     // The relay has said so, before anything here wanted it.
    double peer_renewed_at() const { return peer_renewed_at_; } // When the viewer's last lease arrived here. Zero before the first one.
    double leased_until() const { return local_ && peer_ ? std::min(local_->monotonic, peer_->monotonic) : 0; }
    std::size_t budget() { return console_budget_.limit(port_.now().monotonic); }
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
    struct Deadline { double at = 0; const char* reason = ""; };
    std::optional<Deadline> progress_deadline() const;
    std::int64_t longest_lease() const { return payload_ != Payload::pictures ? staff_console::timing::lease_ms : max_lease_ms; }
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
    void received(View packet, bool copy = false);
    direct::Record make_record(direct::Op op, std::uint32_t epoch = 0) const;
    bool direct_send(direct::Record record, double until = std::numeric_limits<double>::infinity());
    void direct_record(const MediaRecord& record);
    void direct_tick();
    void direct_control(View packet);
    void direct_confirm();
    void direct_leave();
    void direct_open(std::uint32_t epoch, bool rtc);
    void direct_switch(bool screen, bool rtc);
    void direct_settle();
    void direct_setup();
    void direct_event(RtcEvent event);
    void direct_signal(const direct::Record& record);
    void direct_abandon(std::uint8_t reason, bool notify = true);
    void direct_close();
    void direct_probe(View packet);
    void direct_ack(const direct::Record& record);
    void direct_action(const MediaRecord& record);
    void direct_flush();
    std::optional<staff_console::FrameRef> direct_picture(staff_console::Message& message, const std::array<std::uint8_t, 16>& nonce, double until, const Accept& accept);
    bool direct_verify(direct::Role sender, View message, View signature) const;
    std::optional<Bytes> direct_sign(direct::Record record) const;
    std::unique_ptr<DirectSession> v_;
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
    std::optional<staff_console::FrameRef> offer(staff_console::Message& message, const std::array<std::uint8_t, 16>& nonce, double fresh_until, const Accept& accept);
    std::optional<double> commit_picture(View plain, double fresh_until);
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
    bool open_[2] = {}, media_admitted_ = false, server_ready_ = false, stop_seen_ = false, by_relay_ = false;

    std::optional<Manifest> manifest_;
    crypto::Secret<32> receive_key_, send_key_;
    std::optional<std::string> scheduled_;
    std::optional<Challenge> inflight_, draining_;
    std::set<std::string> challenge_nonces_, peer_nonces_;
    bool challenge_sent_ = false;
    double last_challenge_ = 0;
    std::int64_t challenge_sequence_ = 0, local_sequence_ = 0, drained_sequence_ = 0, peer_sequence_ = 0;
    std::optional<Limit> local_, peer_, granted_; // The last grant ends by itself, even while newer leases are live.
    double peer_renewed_at_ = 0;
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
    ConsoleBudget console_budget_;

    Payload payload_;
    staff_console::Stamp stamp_; // The screen that was announced last. No mapping while switching.
    staff_console::Message screen_;          // What was announced.
    bool tab_requested_ = false;
    staff_console::FrameId acknowledged_{};  // The last picture that the viewer has painted on it. Zeros before the first one.
    std::uint32_t last_mapping_ = 0;
    std::optional<double> screen_at_;
    std::optional<staff_console::FrameRef> last_picture_, picture_before_; // Of this screen, answered or not.
    std::deque<staff_console::FrameRef> retired_;         // The last picture of each screen before, until the viewer cleared it.

    bool cleanup_asked_ = false, cleanup_done_ = false, cleanup_broken_ = false, stopped_sent_ = false;
    std::optional<StopChallenge> stop_challenge_;
};

} // namespace frontera::staff_peer
