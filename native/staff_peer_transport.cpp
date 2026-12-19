#include "staff_peer_transport.hpp"

#include "staff_console_protocol.hpp"
#include "tunnel_session_protocol.hpp"

#include <algorithm>
#include <cmath>
#include <iterator>
#include <utility>

namespace frontera::staff_peer {
namespace {

constexpr std::string_view stop_request = "{\"type\":\"stop\"}";

View view_of(std::string_view text) { return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}; }
std::string_view text_of(View bytes) { return {reinterpret_cast<const char*>(bytes.data()), bytes.size()}; }
std::size_t index_of(Lane lane) { return static_cast<std::size_t>(lane); }

bool is_expiry(std::string_view reason) {
    constexpr std::string_view reasons[] = {"join_timeout", "first_frame_timeout", "progress_timeout", "lease_expired", "hard_expiry", "lane_dropped"};
    return std::find(std::begin(reasons), std::end(reasons), reason) != std::end(reasons);
}

bool valid_scope(const TransportScope& scope) {
    const auto viewer = tunnel_foreground::parse_endpoint(scope.viewer_origin, "https://");
    const auto own = tunnel_foreground::parse_endpoint(scope.host_origin, "https://");
    const auto nonzero = [](const std::optional<Bytes>& bytes) { return bytes && std::any_of(bytes->begin(), bytes->end(), [](auto byte) { return byte != 0; }); };
    // The host's own name is fixed. Only a test on this PC may use a loopback one.
    return nonzero(from_base64url(scope.session, 16)) && nonzero(from_base64url(scope.binding, 32)) && viewer &&
           (scope.host_origin == fixed_host_origin || (own && own->host == "127.0.0.1")) && scope.viewer_origin != scope.host_origin && socket_address(scope.socket_target) &&
           key_from(scope.authority_key) && scope.hard_expiry > 0 && scope.hard_expiry <= max_safe_integer;
}

} // namespace

std::optional<HostKeys> HostKeys::make() {
    HostKeys keys;
    if (!crypto::make(keys.exchange) || !crypto::make(keys.signing) || keys.exchange.open == keys.signing.open) return std::nullopt;
    return keys;
}

std::optional<TransportBootstrap> TransportBootstrap::parse(std::string_view json) {
    const auto outer = JsonObject::parse(json, max_wire_bytes);
    if (!outer || !outer->exactly({"role", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin", "sourceOrigin", "socketTarget", "authorityPublicKey", "hardExpiryMs", "tickets"}))
        return std::nullopt;
    const auto text = [&](std::string_view name) { const auto* value = outer->text(name); return value ? *value : std::string{}; };
    const auto expiry = outer->positive("hardExpiryMs");
    if (text("role") != "host" || text("purpose") != "staff" || text("sourceOrigin") != text("hostOrigin") || !expiry) return std::nullopt;
    // The tickets are the only nested object, so they are cut out and read on their own.
    constexpr std::string_view mark = "\"tickets\"";
    const auto at = json.find(mark);
    if (at == json.npos || json.find(mark, at + 1) != json.npos) return std::nullopt;
    const auto open = json.find('{', at), close = json.find('}', at);
    if (open == json.npos || close == json.npos || close < open || json.substr(at + mark.size(), open - at - mark.size()).find_first_not_of(" \t\r\n:") != json.npos) return std::nullopt;
    const auto tickets = JsonObject::parse(json.substr(open, close - open + 1), max_wire_bytes);
    if (!tickets || !tickets->exactly({"control", "media"}) || !tickets->text("control") || !tickets->text("media")) return std::nullopt;
    TransportBootstrap boot{{text("sid"), text("binding"), text("viewerOrigin"), text("hostOrigin"), text("socketTarget"), text("authorityPublicKey"), *expiry},
                            *tickets->text("control"), *tickets->text("media")};
    if (!valid_scope(boot.scope) || !from_base64url(boot.control_ticket, 32) || !from_base64url(boot.media_ticket, 32) || boot.control_ticket == boot.media_ticket) return std::nullopt;
    return boot;
}

std::optional<SocketAddress> socket_address(std::string_view target) {
    const auto endpoint = tunnel_foreground::parse_endpoint(target, "wss://");
    if (!endpoint) return std::nullopt;
    return SocketAddress{std::string(endpoint->host), static_cast<std::uint16_t>(endpoint->port)};
}

std::size_t FrameBudget::limit(double now) const {
    return !last_ || now - *last_ >= 1'000 ? std::min<std::size_t>(bytes_, 40 * 1024) : bytes_;
}

void FrameBudget::painted(double now, double elapsed, std::size_t bytes) {
    if (!(elapsed > 0)) return;
    const auto previous = limit(now - elapsed);
    const auto target = static_cast<std::size_t>(std::min(std::floor(static_cast<double>(bytes) * 400 / elapsed), 1e9));
    const bool low_rate = bytes * 2 < previous; // A low_rate, cheap picture says little about a much larger one.
    const auto ceiling = low_rate ? previous : std::min<std::size_t>(48 * 1024, previous + 8 * 1024);
    bytes_ = elapsed <= 400 && low_rate ? previous : std::max<std::size_t>(32 * 1024, std::min(ceiling, target));
    last_ = now;
}

PeerTransport::PeerTransport(HostKeys keys, TransportPort& port, TransportObserver& observer, Payload payload)
    : port_(port), observer_(observer), keys_(std::move(keys)), exchange_key_(to_base64url(keys_.exchange.open)), signing_key_(to_base64url(keys_.signing.open)), payload_(payload) {}

PeerTransport::~PeerTransport() {
    drop_secrets();
    if (phase_ == TransportPhase::prepared || phase_ == TransportPhase::ended) return;
    port_.close(Lane::media);
    port_.close(Lane::control);
}

bool PeerTransport::start(const TransportScope& expected, TransportBootstrap bootstrap) {
    if (phase_ != TransportPhase::prepared) return false;
    boot_ = std::move(bootstrap);
    const auto now = port_.now();
    const auto authority = key_from(boot_.scope.authority_key);
    if (boot_.scope != expected || !valid_scope(expected) || !authority || *authority == keys_.exchange.open || *authority == keys_.signing.open ||
        expected.hard_expiry <= now.wall || expected.hard_expiry - now.wall > pilot_lifetime_ms) {
        phase_ = TransportPhase::ended; // A refused bootstrap uses up the keys too.
        drop_secrets();
        keys_.signing.secret.clear();
        return false;
    }
    phase_ = TransportPhase::joining;
    authority_ = *authority;
    hard_ = {now.monotonic + static_cast<double>(expected.hard_expiry - now.wall), expected.hard_expiry};
    join_by_ = std::min(now.monotonic + join_ms, hard_.monotonic);
    const auto address = socket_address(boot_.scope.socket_target);
    if (!port_.connect(Lane::control, *address, "/frontera/v2/control", boot_.scope.host_origin) || !port_.connect(Lane::media, *address, "/frontera/v2/media", boot_.scope.host_origin))
        leave("socket_open_failed", false);
    return true;
}

// ---- deadlines

std::optional<double> PeerTransport::progress_deadline() const {
    if (phase_ != TransportPhase::active) return std::nullopt;
    if (payload_ == Payload::console) { // Each screen counts for itself. Between screens there is nothing to see, and the state machine has its own limit.
        if (!screen_at_) return std::nullopt;
        const double by = painted_at_ ? *painted_at_ + visible_frame_ms : *screen_at_ + first_frame_ms;
        return pictures_.empty() ? by : std::min(by, pictures_.begin()->second.at + outstanding_frame_ms);
    }
    if (!painted_at_) return std::nullopt;
    double first = *painted_at_ + visible_frame_ms;
    if (!pictures_.empty()) first = std::min(first, std::max(pictures_.begin()->second.at, *first_painted_) + outstanding_frame_ms);
    return first;
}

void PeerTransport::check() {
    if (phase_ == TransportPhase::prepared || phase_ == TransportPhase::ended) return;
    const auto now = port_.now();
    if (!within(hard_, now)) return fail("hard_expiry");
    if (phase_ == TransportPhase::stopping) {
        if (now.monotonic >= stop_by_ || (stop_challenge_ && !within(stop_challenge_->until, now))) {
            stop_challenge_.reset();
            keys_.signing.secret.clear();
        }
        // The relay decides "unconfirmed" only after three seconds of its own, so its signed word comes later than that.
        if (now.monotonic >= observe_by_) finish(reason_);
        return;
    }
    if (const auto* reason = overdue(now)) leave(reason, true);
}

const char* PeerTransport::overdue(const Clock& now) const {
    if (!within(hard_, now)) return "hard_expiry";
    if (phase_ == TransportPhase::joining && now.monotonic >= join_by_) return "join_timeout";
    if ((local_ && !within(*local_, now)) || (peer_ && !within(*peer_, now)) || (granted_ && !within(*granted_, now))) return "lease_expired";
    if (phase_ != TransportPhase::active) return nullptr;
    if (payload_ == Payload::pictures && !first_painted_ && now.monotonic >= first_frame_by_) return "first_frame_timeout";
    if (const auto progress = progress_deadline(); progress && now.monotonic >= *progress) return painted_at_ ? "progress_timeout" : "first_frame_timeout";
    return nullptr;
}

std::optional<double> PeerTransport::next_wake() {
    if (phase_ == TransportPhase::prepared || phase_ == TransportPhase::ended) return std::nullopt;
    const auto now = port_.now();
    double first = hard_.monotonic;
    const auto consider = [&](double at) { first = std::min(first, at); };
    const auto consider_limit = [&](const Limit& limit) {
        consider(limit.monotonic);
        consider(now.monotonic + static_cast<double>(std::max<std::int64_t>(0, limit.wall - now.wall)));
    };
    consider_limit(hard_);
    if (phase_ == TransportPhase::stopping) {
        if (now.monotonic < stop_by_) consider(stop_by_);
        consider(observe_by_);
        if (stop_challenge_) consider_limit(stop_challenge_->until);
        return first;
    }
    if (phase_ == TransportPhase::joining) consider(join_by_);
    if (local_) consider_limit(*local_);
    if (peer_) consider_limit(*peer_);
    if (granted_) consider_limit(*granted_);
    if (scheduled_ && !inflight_) consider(last_challenge_ + challenge_pace_ms);
    if (phase_ == TransportPhase::active && payload_ == Payload::pictures && !first_painted_) consider(first_frame_by_);
    if (const auto progress = progress_deadline()) consider(*progress);
    return first;
}

void PeerTransport::tick() {
    check();
    serve_challenge();
}

bool PeerTransport::forwarding() {
    check();
    const auto now = port_.now(); // One reading decides everything below.
    if (running()) if (const auto* reason = overdue(now)) leave(reason, true);
    return phase_ == TransportPhase::active && local_ready_ && peer_ready_ && both_open() && local_live(now) && peer_live(now);
}

// ---- sending

bool PeerTransport::send_text(std::string_view text) {
    if (!open_[0] || text.empty() || text.size() > max_wire_bytes || port_.buffered(Lane::control) + text.size() > max_control_buffered) return false;
    return port_.send(Lane::control, true, Bytes(text.begin(), text.end()));
}

bool PeerTransport::send_packet(Bytes packet) {
    if (!both_open() || !media_admitted_ || packet.empty() || packet.size() > max_host_media_bytes || port_.buffered(Lane::media) + packet.size() > max_media_buffered) return false;
    return port_.send(Lane::media, false, std::move(packet));
}

bool PeerTransport::send_record(RecordKind kind, View plain, double cutoff) {
    const auto allowed = [&] {
        check();
        const auto now = port_.now();
        if (running()) if (const auto* reason = overdue(now)) leave(reason, true);
        if (!running() || !sender_ || !both_open() || !media_admitted_ || !local_live(now) || now.monotonic >= cutoff) return false;
        if (kind == RecordKind::ready) return phase_ == TransportPhase::joining && !local_ready_ && server_ready_;
        if (kind == RecordKind::lease) return local_ready_;
        return kind == RecordKind::frame && phase_ == TransportPhase::active && local_ready_ && peer_ready_ && peer_live(now);
    };
    const auto size = RecordSender::packet_bytes(plain.size());
    if (!allowed() || size > max_host_media_bytes || port_.buffered(Lane::media) + size > max_media_buffered) return false;
    auto packet = sender_->seal(kind, local_sequence_, plain);
    if (!packet) {
        crypto_failed("crypto_error");
        return false;
    }
    // Everything that takes time comes first. The last look at the clock decides, right before the packet leaves.
    if (packet->size() > max_host_media_bytes || port_.buffered(Lane::media) + packet->size() > max_media_buffered || !allowed()) return false;
    if (kind == RecordKind::frame) cutoff = std::min({cutoff, local_->monotonic, hard_.monotonic});
    return port_.send(Lane::media, false, std::move(*packet), cutoff);
}

// ---- the authority's questions

void PeerTransport::answer_challenge(const std::string& nonce) {
    check();
    if (!running() || !manifest_ || !keys_.signing.secret || inflight_ || !open_[0]) return;
    if (challenge_sequence_ >= max_safe_integer) return leave("sequence_overflow", true);
    const auto sequence = challenge_sequence_ + 1;
    const auto envelope = sign_envelope("{\"type\":\"frontera-challenge-v2\",\"digest\":\"" + manifest_->digest_text + "\",\"role\":\"host\",\"seq\":" + std::to_string(sequence) +
                                            ",\"nonce\":\"" + nonce + "\"}", keys_.signing.secret);
    if (!envelope) return crypto_failed("crypto_error");
    const auto now = port_.now(); // Signing took time.
    if (const auto* reason = overdue(now)) return leave(reason, true);
    const auto sent = now.monotonic;
    if (!send_text(*envelope)) {
        leave("control_send_failed", false);
        return finish("control_send_failed");
    }
    challenge_sequence_ = sequence;
    challenge_sent_ = true;
    last_challenge_ = sent;
    inflight_ = Challenge{sequence, nonce, sent};
}

void PeerTransport::serve_challenge() {
    if (!scheduled_ || inflight_ || !running() || port_.now().monotonic - last_challenge_ < challenge_pace_ms) return;
    const auto nonce = std::move(*scheduled_);
    scheduled_.reset();
    answer_challenge(nonce);
}

void PeerTransport::challenged(const std::string& nonce) {
    if (!manifest_) return fail("invalid_control_message");
    if (!challenge_nonces_.insert(nonce).second) return fail("duplicate_challenge_nonce");
    if (phase_ == TransportPhase::stopping) return;
    if (scheduled_ || inflight_) return leave("invalid_challenge_state", true);
    if (!challenge_sent_) return answer_challenge(nonce);
    scheduled_ = nonce; // Answered now when it is due, otherwise at the next wake.
    serve_challenge();
}

// ---- joining

void PeerTransport::shake_hands() {
    check();
    if (phase_ != TransportPhase::joining || local_ready_ || !manifest_ || !send_key_ || !server_ready_ || !local_live(port_.now()) || lease_wire_.empty() || !media_admitted_ || !both_open()) return;
    crypto::StreamHeader header{};
    auto sender = std::make_unique<RecordSender>();
    const bool started = sender->start(header, send_key_, manifest_->digest, StreamDirection::host_to_viewer, max_host_media_bytes);
    send_key_.clear();
    if (!started) return crypto_failed("crypto_error");
    sender_ = std::move(sender);
    if (const auto* reason = overdue(port_.now())) return leave(reason, true);
    if (!send_packet(Bytes(header.begin(), header.end())) || !send_record(RecordKind::ready, view_of(lease_wire_))) return leave("media_send_failed", true);
    local_ready_ = true;
    const auto early = std::exchange(early_, {});
    early_bytes_ = 0;
    for (const auto& packet : early) received(packet);
}

void PeerTransport::activate() {
    check();
    const auto now = port_.now();
    if (running()) if (const auto* reason = overdue(now)) return leave(reason, true);
    if (phase_ != TransportPhase::joining || !local_ready_ || !peer_ready_ || !both_open() || !local_live(now) || !peer_live(now)) return;
    phase_ = TransportPhase::active;
    first_frame_by_ = std::min(now.monotonic + first_frame_ms, hard_.monotonic);
    grant();
}

void PeerTransport::grant() {
    // One grant for each pair of renewals. Until both have advanced, the cutoff before stays.
    if (!forwarding() || local_sequence_ <= granted_local_ || peer_sequence_ <= granted_peer_) return;
    granted_local_ = local_sequence_;
    granted_peer_ = peer_sequence_;
    if (grant_sequence_ >= max_safe_integer) return leave("sequence_overflow", true);
    const Limit until{std::min({local_->monotonic, peer_->monotonic, hard_.monotonic}), std::min({local_->wall, peer_->wall, hard_.wall})};
    if (const auto* reason = overdue(port_.now())) return leave(reason, true);
    granted_ = until;
    const TransportGrant grant{++grant_sequence_, granted_local_, granted_peer_, until.monotonic, until.wall, lease_wire_, peer_wire_};
    if (!observer_.granted(grant)) leave("callback_error", true);
}

// ---- media

bool PeerTransport::accept_peer_lease(const Bytes& payload, std::int64_t sequence, bool first) {
    const auto arrived = port_.now();
    if (!running() || payload.empty() || payload.size() > max_wire_bytes || (!first && !peer_live(arrived))) return false;
    const auto envelope = open_envelope(text_of(payload), authority_);
    if (!envelope) return false;
    const auto lease = read_lease(envelope->fields, manifest_->digest_text, "viewer", hard_.wall, first ? 0 : peer_sequence_);
    if (!lease || lease->sequence != sequence || peer_nonces_.contains(lease->nonce)) return false;
    const auto now = port_.now();
    if (const auto* reason = overdue(now)) { leave(reason, true); return false; } // Nothing that has run out is ever replaced.
    if (phase_ != (first ? TransportPhase::joining : TransportPhase::active) || !local_live(now) || (first ? peer_.has_value() : !peer_live(now))) return false;
    const auto wall = std::min(lease->expires, hard_.wall);
    const auto left = std::min(lease->ttl_ms, wall - arrived.wall);
    const Limit until{std::min(arrived.monotonic + static_cast<double>(left), hard_.monotonic), wall};
    if (left < 1 || !within(until, arrived) || !within(until, now)) return false;
    peer_nonces_.insert(lease->nonce);
    peer_ = until;
    peer_sequence_ = lease->sequence;
    peer_wire_ = text_of(payload);
    return true;
}

void PeerTransport::received(View packet) {
    check();
    if (!running() || !manifest_) return;
    if (packet.empty() || packet.size() > max_viewer_media_bytes) return leave("invalid_media_size", true);
    if (!receiver_) {
        crypto::StreamHeader header{};
        if (!receive_key_ || packet.size() != header.size()) return leave("invalid_stream_header", true);
        std::copy(packet.begin(), packet.end(), header.begin());
        auto receiver = std::make_unique<RecordReceiver>();
        const bool started = receiver->start(header, receive_key_, manifest_->digest, StreamDirection::viewer_to_host, max_viewer_media_bytes);
        receive_key_.clear();
        if (!started) return crypto_failed("crypto_error");
        receiver_ = std::move(receiver);
        return;
    }
    const auto record = receiver_->open(packet);
    if (!record) return leave("media_decrypt_failed", true);
    if (record->index == 0) {
        if (record->kind != RecordKind::ready) return leave("expected_encrypted_ready", true);
        if (!accept_peer_lease(record->payload, record->lease, true)) return leave("invalid_peer_ready_lease", true);
        peer_ready_ = true;
        return activate();
    }
    if (!peer_ready_ || record->kind == RecordKind::ready) return leave("unexpected_media_record", true);
    if (record->kind == RecordKind::lease) {
        if (!accept_peer_lease(record->payload, record->lease, false)) return leave("invalid_peer_lease_renewal", true);
        serve_challenge();
        return grant();
    }
    if (!forwarding() || record->lease != peer_sequence_) return leave("unauthenticated_peer_epoch", true);
    if (payload_ == Payload::console) return console_record(*record);
    if (record->kind == RecordKind::frame_ack) {
        const auto sequence = picture_sequence(record->payload);
        if (!sequence || *sequence <= last_painted_ || *sequence > last_sent_) return leave("invalid_frame_ack", true);
        const auto found = pictures_.find(*sequence);
        if (found == pictures_.end() || !crypto::same(found->second.id, record->payload)) return leave("forged_frame_ack", true);
        return answered(found->second.id, {}, nullptr, {});
    }
    if (record->kind != RecordKind::input) return leave("forbidden_viewer_record", true);
    if (!first_painted_) return leave("input_before_first_frame_ack", true);
    if (record->payload.size() > staff_console::max_input_bytes || !staff_console::detail::InputText(record->payload).valid()) return leave("invalid_remote_input", true);
    if (const auto* reason = overdue(port_.now())) return leave(reason, true);
    if (!observer_.input(record->payload)) leave("callback_error", true);
}

void PeerTransport::answered(const PictureId& id, staff_console::Stamp stamp, const staff_console::Message* message, View proof) {
    const auto read = port_.now();
    if (const auto* reason = overdue(read)) return leave(reason, true); // Before the answer can settle anything.
    const auto sequence = *picture_sequence(id);
    const auto found = pictures_.find(sequence);
    if (found == pictures_.end() || found->second.stamp != stamp) return leave("forged_frame_ack", true);
    const auto now = read.monotonic;
    const auto shown = found->second;
    pictures_.erase(pictures_.begin(), std::next(found));
    last_painted_ = sequence;
    painted_at_ = now;
    if (!first_painted_) first_painted_ = now;
    budget_.painted(now, now - shown.at, shown.bytes);
    if (!(message ? observer_.console(*message, proof) : observer_.painted(sequence))) refused();
}

void PeerTransport::console_record(const MediaRecord& record) {
    using staff_console::Op;
    // Opening the record says that it came through this connection. Only the signature says that the technician's browser wrote it.
    const auto read = staff_console::read_proof(record.payload);
    if (read && !crypto::verify(read->signature, staff_console::SignedText(manifest_->digest, record.payload).view(), manifest_->viewer_signing)) return leave("invalid_viewer_signature", true);
    const auto* message = read ? &read->message : nullptr;
    const bool answer = message && (message->op == Op::ack || message->op == Op::cleared);
    if (record.kind == RecordKind::frame_ack && answer) {
        const staff_console::FrameRef frame{{message->generation, message->mapping}, message->frame};
        const auto before = std::find(retired_.begin(), retired_.end(), frame);
        if (message->op == Op::cleared) {
            if (before == retired_.end()) return leave("invalid_cleared_receipt", true);
            retired_.erase(before);
            if (const auto* reason = overdue(port_.now())) return leave(reason, true);
            if (!observer_.console(*message, record.payload)) refused();
            return;
        }
        if (before != retired_.end()) return; // It crossed the switch on its way. It settles and proves nothing.
        const auto found = pictures_.find(picture_sequence(message->frame).value_or(0));
        if (found == pictures_.end() || !crypto::same(found->second.id, message->frame)) return leave("forged_frame_ack", true);
        return answered(found->second.id, frame.stamp, message, record.payload);
    }
    if (record.kind != RecordKind::input) return leave(record.kind == RecordKind::frame_ack ? "invalid_frame_ack" : "forbidden_viewer_record", true);
    if (!message || message->op != Op::input) return leave("invalid_remote_input", true);
    if (message->generation < stamp_.generation) return; // Typed before the viewer heard of the switch. It belongs to a screen that is gone.
    if (!painted_at_) return leave("input_before_first_frame_ack", true); // Of this screen.
    if (staff_console::Stamp{message->generation, message->mapping} != stamp_) return leave("invalid_remote_input", true);
    if (const auto* reason = overdue(port_.now())) return leave(reason, true);
    if (!observer_.console(*message, record.payload)) leave("callback_error", true);
}

bool PeerTransport::send_message(const staff_console::Message& message) {
    const auto bytes = staff_console::encode(message, staff_console::Direction::host_to_viewer);
    if (!bytes || payload_ != Payload::console || !forwarding()) return false;
    if (send_record(RecordKind::frame, *bytes)) return true;
    leave("media_send_failed", true);
    return false;
}

bool PeerTransport::send_switch(std::uint32_t generation) {
    if (generation <= stamp_.generation) return false;
    staff_console::Message message;
    message.op = staff_console::Op::screen_switch;
    message.generation = generation;
    if (!send_message(message)) return false;
    // The viewer answers with the last picture it received of the screen before. That one is gone for good here.
    if (last_picture_) retired_.push_back(*last_picture_);
    if (retired_.size() > 8) retired_.pop_front();
    last_picture_.reset();
    pictures_.clear();
    painted_at_.reset();
    screen_at_.reset();
    stamp_ = {generation, 0};
    return true;
}

bool PeerTransport::send_screen(const staff_console::Message& screen) {
    if (screen.op != staff_console::Op::screen || screen.generation != stamp_.generation || stamp_.mapping || screen.mapping <= last_mapping_ || !send_message(screen)) return false;
    stamp_.mapping = last_mapping_ = screen.mapping;
    screen_at_ = port_.now().monotonic;
    return true;
}

std::optional<staff_console::FrameRef> PeerTransport::send_console_picture(staff_console::Stamp stamp, View jpeg, const std::array<std::uint8_t, 16>& nonce, double fresh_until, const std::function<bool(const staff_console::FrameRef&)>& accept) {
    const auto timely = [&] { return port_.now().monotonic < fresh_until; };
    if (payload_ != Payload::console || !stamp_.mapping || stamp != stamp_ || jpeg.empty() || jpeg.size() > picture_room() || !timely()) return std::nullopt;
    if (port_.buffered(Lane::media)) return std::nullopt; // It would wait behind something else, and it has no time for that.
    staff_console::Message message;
    message.op = staff_console::Op::frame;
    message.generation = stamp.generation;
    message.mapping = stamp.mapping;
    const auto id = picture_id_of(last_sent_ + 1, nonce);
    if (!id) return std::nullopt;
    message.frame = *id;
    message.body.assign(jpeg.begin(), jpeg.end());
    const staff_console::FrameRef frame{stamp, message.frame};
    auto plain = staff_console::encode(message, staff_console::Direction::host_to_viewer);
    crypto::wipe(message.body.data(), message.body.size());
    if (!plain) return std::nullopt;
    const bool accepted = forwarding() && port_.now().monotonic + hand_over_ms < fresh_until && accept(frame);
    const bool sent = accepted && timely() && forwarding() && stamp == stamp_ && send_record(RecordKind::frame, *plain, fresh_until);
    crypto::wipe(plain->data(), plain->size());
    if (accepted && !sent && running()) leave("media_send_failed", true);
    if (!sent) return std::nullopt;
    const auto bytes = RecordSender::packet_bytes(staff_console::header_bytes + frame_id_bytes + jpeg.size());
    pictures_.emplace(++last_sent_, Sent{message.frame, port_.now().monotonic, bytes, stamp});
    last_picture_ = frame;
    return last_picture_;
}

bool PeerTransport::upload_busy() {
    if (payload_ == Payload::console && !pictures_.empty()) return true; // One at a time. A switch must never wait behind a second one.
    if (pictures_.size() >= 2 || port_.buffered(Lane::media) > max_host_media_bytes) return true;
    return !pictures_.empty() && pictures_.begin()->second.bytes > 8 * 1024;
}

std::size_t PeerTransport::picture_room() {
    if (!forwarding() || !sender_ || upload_busy()) return 0;
    auto room = budget_.limit(port_.now().monotonic);
    for (const auto& [sequence, picture] : pictures_) room -= std::min(room, picture.bytes);
    const auto extra = RecordSender::packet_bytes(frame_id_bytes + (payload_ == Payload::console ? staff_console::header_bytes : 0));
    return room > extra ? room - extra : 0;
}

std::optional<std::int64_t> PeerTransport::send_picture(View picture) {
    if (payload_ != Payload::pictures || picture.empty() || picture.size() > picture_room()) return std::nullopt;
    const auto sequence = last_sent_ + 1;
    const auto id = make_picture_id(sequence);
    Bytes plain(id.begin(), id.end());
    plain.insert(plain.end(), picture.begin(), picture.end());
    if (!send_record(RecordKind::frame, plain)) {
        leave("media_send_failed", true);
        return std::nullopt;
    }
    last_sent_ = sequence;
    pictures_.emplace(sequence, Sent{id, port_.now().monotonic, RecordSender::packet_bytes(plain.size())});
    return sequence;
}

// ---- socket events

void PeerTransport::opened(Lane lane) {
    if (!running()) return;
    open_[index_of(lane)] = true;
    check();
    auto& ticket = lane == Lane::control ? boot_.control_ticket : boot_.media_ticket;
    if (phase_ != TransportPhase::joining || ticket.empty()) return;
    auto admission = "{\"sid\":\"" + boot_.scope.session + "\",\"ticket\":\"" + ticket + "\"}";
    crypto::wipe(ticket.data(), ticket.size());
    ticket.clear();
    const bool sent = lane == Lane::control ? send_text(admission) : port_.send(Lane::media, true, Bytes(admission.begin(), admission.end()));
    crypto::wipe(admission.data(), admission.size());
    if (lane == Lane::control) {
        if (sent) return;
        leave("control_admission_failed", false);
        return finish("control_admission_failed");
    }
    if (!sent) return leave("media_admission_failed", true);
    media_admitted_ = true;
    shake_hands();
}

void PeerTransport::closed(Lane lane) {
    if (phase_ == TransportPhase::prepared || phase_ == TransportPhase::ended) return;
    open_[index_of(lane)] = false;
    if (lane == Lane::media) return leave("lane_dropped", true);
    leave("lane_dropped", false);
    finish(reason_);
}

void PeerTransport::binary(Lane lane, View packet) {
    check();
    if (phase_ == TransportPhase::prepared || phase_ == TransportPhase::ended) return;
    if (lane == Lane::control) return fail("invalid_control_message");
    if (!running()) return;
    if (packet.empty() || packet.size() > max_viewer_media_bytes) return leave("invalid_media_size", true);
    if (local_ready_) return received(packet);
    if (packet.size() > early_packet_bytes || early_.size() >= early_packets || early_bytes_ + packet.size() > early_total_bytes) return leave("pre_ready_buffer_overflow", true);
    early_.emplace_back(packet.begin(), packet.end());
    early_bytes_ += packet.size();
}

void PeerTransport::text(Lane lane, std::string_view message) {
    check();
    if (phase_ == TransportPhase::prepared || phase_ == TransportPhase::ended) return;
    if (lane == Lane::media) return leave("invalid_media_frame_type", true);
    const auto read = read_server_message(message);
    switch (read.kind) {
    case ServerMessage::Kind::invalid: return fail("invalid_control_message");
    case ServerMessage::Kind::challenge: return challenged(read.nonce);
    case ServerMessage::Kind::signed_message: return signed_message(message);
    case ServerMessage::Kind::ready: break;
    }
    const bool due = manifest_ && !server_ready_ && (phase_ == TransportPhase::stopping ? drained_sequence_ != 0 : local_live(port_.now()));
    if (!due) return fail("invalid_control_ready");
    server_ready_ = true;
    if (running()) shake_hands();
}

// ---- signed messages

void PeerTransport::signed_message(std::string_view raw) {
    const auto arrived = port_.now();
    const auto envelope = open_envelope(raw, authority_);
    if (!envelope) return fail("invalid_authority_signature");
    const auto* found = envelope->fields.text("type");
    const std::string_view type = found ? std::string_view(*found) : std::string_view{};
    if (type == "frontera-manifest-v2") return on_manifest(*envelope, raw);
    if (!manifest_) return finish("message_before_manifest");
    if (type == "frontera-lease-v2") return on_lease(*envelope, raw, arrived);
    if (type == "frontera-stop-v2") return on_stop(*envelope, raw);
    if (type == "frontera-ended-v2") return on_ended(*envelope, raw);
    fail("unknown_control_type");
}

void PeerTransport::on_manifest(const Envelope& envelope, std::string_view raw) {
    if (manifest_ || phase_ != TransportPhase::joining || !keys_.exchange.secret) return fail("duplicate_manifest");
    auto manifest = read_manifest(envelope, boot_.scope, exchange_key_, signing_key_, port_.now().wall, payload_ == Payload::console);
    if (!manifest || raw.size() > max_evidence_bytes) return leave("invalid_manifest", true);
    const bool derived = crypto::host_keys(receive_key_, send_key_, keys_.exchange, manifest->viewer_exchange);
    keys_.exchange.secret.clear();
    if (!derived) return crypto_failed("kx_derivation_failed");
    manifest_ = std::move(manifest);
    tell(Evidence::manifest, raw);
}

void PeerTransport::drain_lease(const Envelope& envelope, bool required) {
    // An answer that was on its way when we stopped. It settles the question and renews nothing.
    if (phase_ != TransportPhase::stopping) return;
    const auto lease = draining_ ? read_lease(envelope.fields, manifest_->digest_text, "host", hard_.wall, drained_sequence_) : std::nullopt;
    if (!lease || lease->sequence != draining_->sequence || lease->nonce != draining_->nonce) {
        if (required) finish("invalid_lease");
        return;
    }
    draining_.reset();
    drained_sequence_ = lease->sequence;
}

void PeerTransport::on_lease(const Envelope& envelope, std::string_view raw, const Clock& arrived) {
    const bool stopping = phase_ == TransportPhase::stopping;
    check();
    if (!running()) return drain_lease(envelope, stopping);
    if (!inflight_) return leave("unsolicited_lease", true);
    const auto lease = read_lease(envelope.fields, manifest_->digest_text, "host", hard_.wall, local_sequence_);
    if (!lease || lease->sequence != inflight_->sequence || lease->nonce != inflight_->nonce) return leave("invalid_lease", true);
    const auto now = port_.now();
    if (const auto* reason = overdue(now)) { leave(reason, true); return drain_lease(envelope, false); } // Nothing that has run out is ever replaced.
    const auto wall = std::min(lease->expires, hard_.wall);
    if (arrived.wall >= wall) return leave("invalid_lease", true);
    // Counts from when we asked, never from when the answer came.
    const Limit until{std::min({inflight_->sent + static_cast<double>(lease->ttl_ms), arrived.monotonic + static_cast<double>(wall - arrived.wall),
                                now.monotonic + static_cast<double>(wall - now.wall), hard_.monotonic}), wall};
    if (!within(until, arrived) || !within(until, now)) return leave("lease_expired", true);
    inflight_.reset();
    local_ = until;
    local_sequence_ = drained_sequence_ = lease->sequence;
    lease_wire_ = raw;
    if (!local_ready_) return shake_hands();
    if (!send_record(RecordKind::lease, view_of(raw))) return leave("media_send_failed", true);
    grant();
}

void PeerTransport::on_stop(const Envelope& envelope, std::string_view raw) {
    if (stop_seen_) return finish("duplicate_stop_notice");
    const auto notice = read_stop(envelope.fields, manifest_->digest_text, hard_.wall);
    if (!notice || raw.size() > max_evidence_bytes) return fail("invalid_stop_notice");
    if (!within(hard_, port_.now())) return fail("hard_expiry");
    stop_seen_ = true;
    leave("remote_stop", false);
    if (phase_ == TransportPhase::ended) return;
    const auto now = port_.now();
    if (!tell(Evidence::stop, raw) || phase_ == TransportPhase::ended) return;
    if (notice->deadline <= now.wall || !within(hard_, now)) return keys_.signing.secret.clear();
    const auto left = std::min(stop_confirm_ms, static_cast<double>(notice->deadline - now.wall));
    stop_challenge_ = StopChallenge{notice->challenge, {std::min(hard_.monotonic, now.monotonic + left), notice->deadline}};
    confirm_stop();
}

void PeerTransport::on_ended(const Envelope& envelope, std::string_view raw) {
    const auto notice = read_ended(envelope.fields, manifest_->digest_text);
    // Only our own signed Stop, after a complete cleanup, can have been confirmed.
    if (!notice || raw.size() > max_evidence_bytes || (notice->confirmed && (!stopped_sent_ || !cleanup_done_ || cleanup_broken_))) return finish("invalid_ended_notice");
    const auto now = port_.now(); // Checking the signature took time.
    if (!within(hard_, now)) return finish("hard_expiry");
    if (phase_ == TransportPhase::stopping && now.monotonic >= observe_by_) return finish(reason_);
    const bool in_time = now.monotonic < stop_by_; // Later it is still evidence, but not a confirmed Stop.
    conclude({notice->reason, is_expiry(notice->reason), true, notice->confirmed && in_time, manifest_->digest_text, notice->at}, raw);
}

// ---- ending

void PeerTransport::confirm_stop() {
    if (phase_ != TransportPhase::stopping || stopped_sent_ || cleanup_broken_ || !cleanup_done_ || !stop_challenge_ || !manifest_ || !keys_.signing.secret || !open_[0]) return;
    const auto allowed = [&] { const auto now = port_.now(); return within(hard_, now) && now.monotonic < stop_by_ && within(stop_challenge_->until, now); };
    std::optional<std::string> envelope;
    if (allowed()) envelope = sign_envelope("{\"type\":\"frontera-stopped-v2\",\"digest\":\"" + manifest_->digest_text + "\",\"challenge\":\"" + stop_challenge_->challenge + "\"}", keys_.signing.secret);
    const bool still = envelope && allowed();
    keys_.signing.secret.clear();
    stop_challenge_.reset();
    if (!still) return;
    if (!send_text(*envelope)) return finish(reason_);
    stopped_sent_ = true;
}

void PeerTransport::stop(std::string reason) {
    if (running()) return leave(std::move(reason), true);
    if (phase_ != TransportPhase::prepared) return;
    phase_ = TransportPhase::ended;
    drop_secrets();
    keys_.signing.secret.clear();
}

void PeerTransport::cleaned_up(bool complete) {
    if (!cleanup_asked_ || cleanup_done_ || phase_ != TransportPhase::stopping) return;
    if (!complete) {
        cleanup_broken_ = true;
        keys_.signing.secret.clear();
        return;
    }
    check();
    if (phase_ != TransportPhase::stopping || cleanup_broken_) return;
    cleanup_done_ = true;
    confirm_stop();
}

bool PeerTransport::tell(Evidence kind, std::string_view raw) {
    if (observer_.evidence(kind, raw)) return true;
    refused();
    return false;
}

void PeerTransport::refused() {
    cleanup_broken_ = true;
    cleanup_done_ = false;
    keys_.signing.secret.clear();
    fail("callback_error");
}

void PeerTransport::fail(const char* reason) {
    if (phase_ == TransportPhase::stopping) finish(reason);
    else leave(reason, true);
}

void PeerTransport::crypto_failed(const char* reason) {
    keys_.signing.secret.clear();
    if (running()) send_text(stop_request);
    finish(reason);
}

void PeerTransport::drop_media() {
    open_[1] = false;
    media_admitted_ = false;
    port_.close(Lane::media);
    sender_.reset();
    receiver_.reset();
    scheduled_.reset();
    early_.clear();
    early_bytes_ = 0;
    pictures_.clear();
}

void PeerTransport::drop_secrets() {
    keys_.exchange.secret.clear();
    receive_key_.clear();
    send_key_.clear();
    for (auto* ticket : {&boot_.control_ticket, &boot_.media_ticket}) {
        if (!ticket->empty()) crypto::wipe(ticket->data(), ticket->size());
        ticket->clear();
    }
}

void PeerTransport::leave(std::string reason, bool tell_relay) {
    if (!running()) return;
    phase_ = TransportPhase::stopping;
    reason_ = std::move(reason);
    draining_ = std::exchange(inflight_, std::nullopt);
    const auto began = port_.now().monotonic;
    stop_by_ = std::min(began + stop_confirm_ms, hard_.monotonic);
    observe_by_ = std::min(began + stop_observe_ms, hard_.monotonic);
    drop_media();
    drop_secrets();
    cleanup_asked_ = true;
    observer_.clean_up(); // May answer right here.
    if (phase_ == TransportPhase::ended) return;
    const bool told = !tell_relay || send_text(stop_request); // Also after a failed cleanup, so that the signed end still arrives.
    if (!manifest_ || !open_[0] || !told) return finish(reason_);
    if (!within(hard_, port_.now())) return finish("hard_expiry");
    confirm_stop();
}

void PeerTransport::finish(std::string reason) {
    const bool expired = is_expiry(reason);
    conclude({std::move(reason), expired, false, false, manifest_ ? manifest_->digest_text : std::string{}, 0}, {});
}

void PeerTransport::conclude(TransportEnd end, std::string_view raw) {
    if (phase_ == TransportPhase::ended) return;
    phase_ = TransportPhase::ended;
    inflight_.reset();
    draining_.reset();
    stop_challenge_.reset();
    drop_media();
    drop_secrets();
    keys_.signing.secret.clear();
    open_[0] = false;
    port_.close(Lane::control);
    if (!std::exchange(cleanup_asked_, true)) observer_.clean_up();
    if (!raw.empty() && !observer_.evidence(Evidence::ended, raw)) end.confirmed = false;
    end_ = std::move(end);
    observer_.ended(*end_);
}

} // namespace frontera::staff_peer
