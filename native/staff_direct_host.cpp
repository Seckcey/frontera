#include "staff_peer_transport.hpp"
#include <cmath>

namespace frontera::staff_peer {
namespace {
using direct::Op;
using direct::Role;
using direct::Record;
Bytes bytes(View data) { return {data.begin(), data.end()}; }
std::string candidate_text(View data) { return {data.begin(), data.end()}; }
bool matches(const Record& r, std::uint32_t epoch, staff_console::Stamp stamp) {
    return r.epoch == epoch && r.generation == stamp.generation && r.mapping == stamp.mapping;
}
bool fresh(DirectSession& v, const RtcDescription& d) {
    const auto unique = [&](const std::string& value) {
        return v.credentials.insert(crypto::sha256({reinterpret_cast<const std::uint8_t*>(value.data()), value.size()})).second;
    };
    return v.credentials.size() < 384 && unique(d.username) && unique(d.password) && v.credentials.insert(crypto::sha256(d.fingerprint)).second;
}
}

Record PeerTransport::make_record(Op op, std::uint32_t epoch) const {
    Record r;
    r.op = op;
    r.role = Role::host;
    r.digest = bytes(manifest_->digest);
    if (op != Op::hello && op < Op::hint) {
        r.epoch = epoch ? epoch : v_->epoch;
        r.generation = stamp_.generation;
        r.mapping = stamp_.mapping;
    }
    return r;
}

bool PeerTransport::direct_verify(Role sender, View message, View signature) const {
    if (!manifest_ || signature.size() != 64) return false;
    crypto::Signature sig{};
    std::copy(signature.begin(), signature.end(), sig.begin());
    const auto& key = sender == Role::viewer ? manifest_->viewer_signing : sender == Role::host ? keys_.signing.open : authority_;
    return crypto::verify(sig, message, key);
}

std::optional<Bytes> PeerTransport::direct_sign(Record r) const {
    const auto body = direct::signing_bytes(r);
    crypto::Signature signature{};
    if (!body || !crypto::sign(signature, *body, keys_.signing.secret)) return {};
    r.signature = bytes(signature);
    return direct::encode(r);
}

bool PeerTransport::direct_send(Record r, double until) {
    auto wire = direct::encode(r);
    const bool ok = wire && send_record(RecordKind::frame, *wire, until);
    if (!r.picture.empty()) crypto::wipe(r.picture.data(), r.picture.size());
    if (wire) crypto::wipe(wire->data(), wire->size());
    if (!ok && running()) leave("media_send_failed", true);
    return ok;
}

void PeerTransport::direct_open(std::uint32_t epoch, bool rtc) {
    if (!forwarding() || !epoch || v_->next > direct::max_number || (rtc && (!v_->trial || v_->trial->epoch != epoch)))
        return fail("invalid_open");
    const auto screen = staff_console::encode(screen_, staff_console::Direction::host_to_viewer);
    if (!screen) return fail("invalid_screen");
    auto open = make_record(Op::open, epoch);
    open.route = rtc ? direct::direct : direct::wss;
    open.screen = *screen;
    open.first = v_->next;
    v_->active = rtc;
    if (rtc) v_->backoff = 5000;
    else if (v_->tried_tenure == v_->tenure)
        v_->retry_at = std::max(v_->retry_at, port_.now().monotonic + 5000);
    v_->epoch = epoch;
    v_->copy_from = 0;
    v_->pause = 0;
    v_->release_by = 0;
    v_->recovery.reset();
    v_->window.reset(port_.now().monotonic);
    v_->need_whole = true;
    tab_requested_ = false;
    if (direct_send(std::move(open))) observer_.reopened();
}

void PeerTransport::direct_close() {
    if (v_->trial) {
        v_->retired_trial = v_->trial->epoch;
        v_->retry_at = port_.now().monotonic + v_->backoff;
        v_->backoff = std::min(60000.0, 2 * v_->backoff);
    }
    v_->trial.reset();
    if (v_->port && !v_->closing) {
        v_->closing = true;
        v_->port->close();
    }
}

void PeerTransport::direct_switch(bool screen, bool rtc) {
    if (frozen() || !forwarding()) return;
    if (!rtc && v_->allocated == UINT32_MAX) return fail("sequence_overflow");
    const auto now = port_.now().monotonic;
    auto r = make_record(Op::barrier);
    r.next_epoch = rtc ? v_->trial->epoch : ++v_->allocated;
    r.route = rtc ? direct::direct : direct::wss;
    r.highest = bytes(v_->window.highest());
    const auto wire = direct::encode(r);
    if (!wire) return fail("invalid_barrier");
    v_->barrier.emplace(DirectSession::Barrier{*wire, r.next_epoch, now, rtc, screen});
    v_->tail.reset();
    v_->taking.reset();
    v_->copy_from = 0;
    observer_.freeze(true);
    if (!running()) return;
    if (!rtc && v_->trial) {
        if (!v_->active && v_->trial->local) {
            auto cancel = make_record(Op::abandon, v_->trial->epoch);
            cancel.reason = 5;
            if (!direct_send(std::move(cancel))) return;
        }
        direct_close();
    }
    direct_send(std::move(r));
}

void PeerTransport::direct_settle() {
    if (!v_->barrier || !forwarding()) return;
    auto& b = *v_->barrier;
    if (v_->release_by && port_.now().monotonic >= v_->release_by && !b.settled) return fail("input_unsettled");
    const auto elapsed = port_.now().monotonic - b.began;
    if (elapsed >= 12000 || (!b.settled && elapsed >= 2500)) return fail("viewer_unsettled");
    if (!v_->closing && observer_.released()) b.settled = true;
    if (!b.cleared || !b.settled || !running()) return;
    if (!observer_.resumable()) b.screen_change = true;
    if (b.to_direct && (b.cancelled || b.screen_change)) {
        auto cancel = make_record(Op::abandon, b.next);
        cancel.reason = 5;
        if (!direct_send(std::move(cancel))) return;
        direct_close();
        if (v_->allocated == UINT32_MAX) return fail("sequence_overflow");
        b.next = ++v_->allocated;
        b.to_direct = false;
        if (v_->closing) { b.settled = false; return; }
    }
    const auto paid = *v_->barrier;
    v_->barrier.reset();
    v_->active = false;
    v_->epoch = 0;
    if (paid.screen_change) {
        v_->prepared = paid.next;
        if (!observer_.cleared(stamp_.generation)) return refused();
    } else direct_open(paid.next, paid.to_direct);
}

void PeerTransport::direct_setup() {
    if (!v_->rtc || !v_->eligible || paused() || !observer_.resumable() || !v_->tenure || frozen() || v_->active || v_->port || v_->trial ||
        screen_.kind != staff_console::ScreenKind::ordinary || v_->credentials.size() >= 384) return;
    // The previous port must have settled, and a fallback must be usable.
    // The mandatory streams and the input counter continue across proposals.
    const auto now = port_.now().monotonic;
    if (v_->tried_tenure == v_->tenure) {
        if (now < v_->retry_at || !v_->window.receipt() || !v_->copies.empty()) return;
    } else {
        v_->tried_tenure = v_->tenure;
        v_->backoff = 5000;
    }
    if (v_->allocated == UINT32_MAX) return fail("sequence_overflow");
    auto& t = v_->trial.emplace();
    t.epoch = ++v_->allocated;
    t.until = now + 5000;
    v_->port = v_->rtc.create();
    if (!v_->port || !v_->port->start(v_->rtc.profile)) direct_abandon(2);
}

void PeerTransport::direct_abandon(std::uint8_t reason, bool notify) {
    if (!v_->trial || !running()) return;
    if (v_->barrier) {
        v_->barrier->cancelled = true;
        direct_close();
        return;
    }
    if (notify && v_->trial->local) {
        auto r = make_record(Op::abandon, v_->trial->epoch);
        r.reason = reason;
        if (!direct_send(std::move(r))) return;
    }
    if (v_->active) direct_switch(false, false);
    else direct_close();
}

void PeerTransport::direct_signal(const Record& r) {
    if (!v_->trial || !matches(r, v_->trial->epoch, stamp_)) {
        if (r.epoch == v_->retired_trial && r.epoch) return;
        return fail("invalid_signal_scope");
    }
    auto& t = *v_->trial;
    if (r.op == Op::abandon) return direct_abandon(r.reason, false);
    if (r.op == Op::answer) {
        const auto remote = description(r.sdp, false);
        if (!t.local || t.remote || !remote || remote->mid != t.local->mid || r.offer_hash != t.offer_hash ||
            remote->fingerprint != r.fingerprint || !fresh(*v_, *remote) || !v_->port->answer(r.sdp)) return direct_abandon(3);
        t.remote = *remote;
    } else if (r.op == Op::direct_ready) {
        if (!t.remote || t.ready) return direct_abandon(3);
        t.ready = true;
    } else if (r.op == Op::gathered) {
        if (!t.remote || t.remote_end) return direct_abandon(3);
        t.remote_end = true;
    } else if (r.op == Op::candidate) {
        const auto candidate = candidate_text(r.candidate);
        if (!t.remote || t.remote_end || !t.theirs.empty() || !candidate_ok(v_->rtc.profile, candidate, false, t.remote->username) ||
            !t.theirs.insert(candidate).second || !v_->port->candidate(candidate, t.local->mid)) return direct_abandon(3);
    } else fail("invalid_signal");
}

void PeerTransport::direct_probe(View packet) {
    if (!v_->trial || !v_->trial->paired) return direct_abandon(3);
    auto& t = *v_->trial;
    const auto r = direct::decode(packet, Role::viewer);
    if (!r || direct::lane(r->op) != direct::Lane::probe || !crypto::same(r->digest, manifest_->digest) ||
        !direct_verify(Role::viewer, packet.first(packet.size()-64), r->signature)) return direct_abandon(3);
    if (r->op == Op::hint) return leave("remote_stop", true);
    if (!matches(*r, t.epoch, stamp_)) return direct_abandon(3);
    if (r->op == Op::probe && t.other.empty() && r->token != t.token) {
        auto reply = make_record(Op::echo_probe, t.epoch);
        reply.token = t.other = r->token;
        const auto wire = direct_sign(reply);
        if (!wire || !forwarding() || !v_->port->send(*wire, true)) return direct_abandon(3);
    } else if (r->op == Op::echo_probe && !t.echoed && r->token == t.token) t.echoed = true;
    else direct_abandon(3);
}

void PeerTransport::direct_event(RtcEvent event) {
    if (!v_->trial || !forwarding()) return;
    auto& t = *v_->trial;
    switch (event.kind) {
    case RtcEvent::offer: {
        const auto local = description(event.data, true);
        if (t.local || !local || !fresh(*v_, *local)) return direct_abandon(3);
        t.local = *local;
        auto r = make_record(Op::offer, t.epoch);
        r.sdp = std::move(event.data);
        r.fingerprint = local->fingerprint;
        const auto wire = direct::encode(r);
        if (!wire) return direct_abandon(3);
        t.offer_hash = bytes(crypto::sha256(*wire));
        direct_send(std::move(r));
        break;
    }
    case RtcEvent::candidate: {
        const auto candidate = candidate_text(event.data);
        if (!t.local || t.local_end || !t.own.empty() || !candidate_ok(v_->rtc.profile, candidate, true, t.local->username) ||
            !t.own.insert(candidate).second) return direct_abandon(3);
        auto r = make_record(Op::candidate, t.epoch);
        r.candidate = std::move(event.data);
        direct_send(std::move(r));
        break;
    }
    case RtcEvent::gathered:
        if (t.local_end || !t.local) return direct_abandon(3);
        t.local_end = true;
        direct_send(make_record(Op::gathered, t.epoch));
        break;
    case RtcEvent::connected: {
        if (!t.remote || t.paired || !candidate_ok(v_->rtc.profile, event.local, true, t.local->username) ||
            !candidate_ok(v_->rtc.profile, event.remote, false, t.remote->username, true) ||
            !std::any_of(t.own.begin(), t.own.end(), [&](const auto& value) { return same_candidate(value, event.local); }) ||
            !std::any_of(t.theirs.begin(), t.theirs.end(), [&](const auto& value) { return same_candidate(value, event.remote); })) return direct_abandon(3);
        t.paired = true;
        t.token.resize(32);
        crypto::random(t.token);
        auto r = make_record(Op::probe, t.epoch);
        r.token = t.token;
        const auto wire = direct_sign(r);
        if (!wire || !forwarding() || !v_->port->send(*wire, true)) return direct_abandon(3);
        break;
    }
    case RtcEvent::probe: return direct_probe(event.data);
    case RtcEvent::copy: return received(event.data, true);
    case RtcEvent::failed: return direct_abandon(2);
    }
}

void PeerTransport::direct_tick() {
    if (!forwarding()) return;
    if (v_->closing && v_->port->settled()) { v_->port.reset(); v_->closing = false; }
    if (v_->trial && !v_->active && !v_->barrier && port_.now().monotonic >= v_->trial->until) direct_abandon(1);
    for (int n = 0; n < 32 && running() && v_->trial && !v_->closing; ++n) {
        auto event = v_->port->next();
        if (!event) break;
        direct_event(std::move(*event));
    }
    if (!running()) return;
    if (v_->barrier) return direct_settle();
    if (frozen()) return;
    const auto now = port_.now().monotonic;
    if (v_->trial && !v_->active) {
        const auto& t = *v_->trial;
        if (now >= t.until) return direct_abandon(1);
        if (t.paired && t.ready && t.echoed && !t.other.empty() && !paused()) return direct_switch(false, true);
    }
    // A short media gap fences input immediately below. Keep polling the
    // established path for recovery before paying for a route change.
    if (v_->picture_timeout(now)) return direct_abandon(4);
    if (!paused() && now - std::min(v_->window.last_paint(), peer_renewed_at_) >= 1500) pause_direct();
    if (!running()) return;
    if (v_->release_by && now >= v_->release_by) return fail("input_unsettled");
    if (v_->release_by && observer_.released()) v_->release_by = 0;
    v_->window.expire(now);
    direct_setup();
    direct_flush();
}

void PeerTransport::direct_record(const MediaRecord& packet) {
    const View wire = packet.payload;
    if (!v_->hello && packet.kind == RecordKind::input) return fail("expected_hello");
    if (packet.kind == RecordKind::input || (packet.kind == RecordKind::frame_ack && wire.size() >= 4 &&
        std::equal(wire.begin(), wire.begin()+4, "FVI2"))) return direct_action(packet);
    if (packet.kind != RecordKind::frame_ack) return fail("forbidden_viewer_record");
    const auto record = direct::decode(wire, Role::viewer);
    if (!record || direct::lane(record->op) != direct::Lane::media || !crypto::same(record->digest, manifest_->digest))
        return fail("invalid_media_record");
    const auto& r = *record;
    if (r.op == Op::hello) {
        if (v_->hello) return fail("duplicate_hello");
        v_->hello = true;
        v_->eligible = r.features == 15;
        return;
    }
    if (!v_->hello) return fail("expected_hello");
    if (r.op == Op::answer || r.op == Op::candidate || r.op == Op::gathered || r.op == Op::abandon || r.op == Op::direct_ready)
        return direct_signal(r);
    if (r.op == Op::clear) {
        const auto verify = [&](Role role, View m, View s) { return direct_verify(role, m, s); };
        if (!v_->barrier || v_->barrier->cleared || !direct::cleared(v_->barrier->wire, wire, verify) ||
            port_.now().monotonic - v_->barrier->began >= 12000) return fail("invalid_clear");
        v_->barrier->cleared = true;
        return direct_settle();
    }
    if (!matches(r, v_->epoch, stamp_)) return fail("invalid_media_scope");
    if (r.op == Op::ack) return direct_ack(r);
    if (frozen()) return; // Crossed the barrier. Never acknowledge a retired route.
    const auto now = port_.now();
    switch (r.op) {
    case Op::lease_seen:
        if (!v_->learn(r.lease, now.monotonic, now.wall)) return fail("invalid_lease_seen");
        break;
    case Op::copy_from:
        if (!v_->active || v_->copy_from || r.index != static_cast<std::uint64_t>(packet.index + 1)) return fail("invalid_copy_from");
        v_->copy_from = r.index;
        break;
    case Op::need_whole:
        if (!v_->need_whole) v_->window.reduce();
        v_->need_whole = true;
        break;
    case Op::pause_request:
        if (r.request <= v_->request || screen_.kind != staff_console::ScreenKind::ordinary) return fail("invalid_pause_request");
        v_->request = r.request;
        return pause_direct(r.request);
    default: return fail("forbidden_viewer_record");
    }
}

void PeerTransport::input_refused(std::uint32_t sequence) {
    if (!v_ || !sequence || frozen() || !forwarding()) return;
    auto reply = make_record(Op::input_refused);
    reply.request = sequence;
    direct_send(std::move(reply));
}

void PeerTransport::pause_direct(std::uint32_t request) {
    if (!v_ || frozen() || !forwarding()) return;
    if (screen_.kind != staff_console::ScreenKind::ordinary) {
        if (!v_->pause) { v_->pause = 1; observer_.freeze(false); }
        return;
    }
    if (v_->last_pause == UINT32_MAX) return fail("sequence_overflow");
    v_->pause = ++v_->last_pause;
    v_->window.discard_pending(); // The fence retires a WSS picture even if its ACK never comes.
    v_->taking.reset();
    v_->tail.reset();
    v_->recovery.reset();
    v_->need_whole = true;
    if (!v_->release_by) v_->release_by = port_.now().monotonic + 2500;
    observer_.freeze(false);
    auto r = make_record(Op::pause);
    r.request = request;
    r.pause = v_->pause;
    direct_send(std::move(r));
}

void PeerTransport::direct_ack(const Record& r) {
    const auto read = staff_console::read_proof(r.proof);
    if (!read || read->message.op != staff_console::Op::ack ||
        !crypto::verify(read->signature, staff_console::SignedText(manifest_->digest, r.proof).view(), manifest_->viewer_signing))
        return fail("invalid_viewer_signature");
    if (!forwarding() || frozen()) return;
    const auto now = port_.now();
    const auto& id = read->message.frame;
    // The socket callback can run before the next periodic tick.
    if (v_->picture_timeout(now.monotonic)) return direct_abandon(4);
    if (!paused() && now.monotonic - std::min(v_->window.last_paint(), peer_renewed_at_) >= 1500) pause_direct();
    if (!running() || frozen()) return;
    if (v_->release_by && now.monotonic >= v_->release_by) return fail("input_unsettled");
    if (r.pause > v_->pause && r.pause > v_->last_pause) return fail("invalid_pause");
    if (r.pause != v_->pause) {
        if (!v_->active && id == v_->window.highest()) v_->window.discard_pending();
        return;
    }
    const auto result = v_->window.accept(id, r.pause, now.monotonic);
    if (result == PictureWindow::Result::stale) return;
    if (result != PictureWindow::Result::accepted || !v_->learn(r.lease, now.monotonic, now.wall)) return fail("forged_frame_ack");
    const auto& receipt = *v_->window.receipt();
    if (!v_->active) console_budget_.painted(receipt.ticket.began, now.monotonic, receipt.bytes + staff_console::wss_frame_overhead + staff_console::record_overhead_bytes);
    tab_requested_ = false;
    if (paused()) {
        if (r.recovery && v_->recovery && receipt.ticket.echo == *v_->recovery && receipt.ticket.began >= v_->heard &&
            now.monotonic - v_->heard < 1000 && now.monotonic - peer_renewed_at_ < 1500 &&
            now.monotonic - last_challenge_ < 1500 && observer_.released() && observer_.resumable()) {
            auto resume = make_record(Op::resume);
            resume.echo = bytes(*v_->recovery);
            resume.frame = bytes(id);
            resume.pause = v_->pause;
            if (!direct_send(std::move(resume))) return;
            v_->pause = 0;
            v_->release_by = 0;
            v_->recovery.reset();
            v_->taking.reset();
            v_->tail.reset();
        } else if (!r.recovery) {
            v_->recovery = id;
            v_->heard = now.monotonic;
        } else {
            // A viewer that submitted B holds it until a reliable decision.
            // Do not leave it waiting if the host-side clocks disagree.
            pause_direct();
            return;
        }
    }
    if (forwarding() && !observer_.console(read->message, r.proof)) refused();
}

void PeerTransport::direct_action(const MediaRecord& packet) {
    using Action = staff_console::Op;
    const auto read = staff_console::read_proof(packet.payload);
    if (!v_->hello || !read || !crypto::verify(read->signature, staff_console::SignedText(manifest_->digest, packet.payload).view(), manifest_->viewer_signing))
        return fail("invalid_viewer_signature");
    const auto& m = read->message;
    if ((packet.kind == RecordKind::input) != (m.op == Action::input) ||
        (m.op != Action::input && m.op != Action::resync && m.op != Action::quality && m.op != Action::move_tab)) return fail("invalid_remote_input");
    if (!forwarding() || m.generation < stamp_.generation) return;
    if (stamp_ != staff_console::Stamp{m.generation, m.mapping}) return fail("invalid_remote_input");
    const auto at = port_.now().monotonic;
    if (m.op == Action::input) {
        if (!screen_.control) return fail("invalid_remote_input");
        if (!paused() && at - std::min(v_->window.last_paint(), peer_renewed_at_) >= 1500) pause_direct();
        v_->input_by = frozen() || paused() ? 0 : std::min(v_->window.input_until(m.frame, at, read->painted_ms), granted_->monotonic);
    } else {
        if (frozen() || paused()) return;
        if (m.op == Action::resync) {
            if (m.frame != v_->window.echo() && m.frame != v_->window.highest()) return fail("invalid_resync");
        } else {
            if (screen_.kind != staff_console::ScreenKind::ordinary) return fail("invalid_remote_input");
            if (m.frame != v_->window.echo()) return;
            if (m.op == Action::move_tab && (!screen_.control || std::exchange(tab_requested_, true))) return;
        }
    }
    if (forwarding() && !observer_.console(m, packet.payload)) refused();
}

bool PeerTransport::reserve_capture() {
    if (!v_) return true;
    if (!record_room() || v_->taking) return false;
    if (v_->next > direct::max_number) { fail("sequence_overflow"); return false; }
    const auto now = port_.now();
    if (now.monotonic < v_->source_after) return false;
    const auto lease = v_->active ? v_->newest(now.monotonic, now.wall) : static_cast<std::uint64_t>(local_sequence_);
    if (!lease) return false;
    v_->source_after = now.monotonic + 100;
    v_->taking = PictureTicket{v_->epoch, v_->pause, v_->next, lease, v_->window.echo(), now.monotonic};
    if (v_->active) ++v_->next; // A failed direct encode burns its sequence.
    return true;
}
void PeerTransport::source_acquired() { if (v_ && v_->taking) v_->window.acquired(v_->taking->began); }
void PeerTransport::abort_capture() { if (v_) v_->taking.reset(); }

std::optional<staff_console::FrameRef> PeerTransport::direct_picture(View jpeg, const std::array<std::uint8_t, 16>& nonce, double until, const Accept& accept) {
    if (!v_->taking) return {};
    const auto ticket = *std::exchange(v_->taking, std::nullopt);
    const auto now = port_.now();
    until = std::min(ticket.began + 500, until);
    if (!record_room() || ticket.epoch != v_->epoch || ticket.pause != v_->pause || now.monotonic >= until ||
        (v_->active && !v_->live(ticket.lease, now.monotonic, now.wall))) return {};
    const auto id = picture_id_of(static_cast<std::int64_t>(ticket.sequence), nonce);
    if (!id) return {};
    const staff_console::FrameRef frame{stamp_, *id};
    staff_console::Message m;
    m.op = staff_console::Op::frame;
    m.generation = stamp_.generation;
    m.mapping = stamp_.mapping;
    m.frame = *id;
    m.body.assign(jpeg.begin(), jpeg.end());
    auto plain = staff_console::encode(m, staff_console::Direction::host_to_viewer);
    crypto::wipe(m.body.data(), m.body.size());
    if (!plain) return {};
    const auto size = plain->size();
    if (size > (v_->active ? v_->window.budget() : 245646) || !accept(frame) || !forwarding() || port_.now().monotonic >= until) {
        crypto::wipe(plain->data(), size);
        return {};
    }
    v_->need_whole = false;
    if (!v_->active) {
        auto r = make_record(Op::wss_frame);
        r.pause = ticket.pause;
        r.echo = bytes(ticket.echo);
        r.picture = std::move(*plain);
        if (!direct_send(std::move(r), until)) return {};
        ++v_->next;
        v_->window.issued({ticket, *id, size, true});
    } else {
        if (v_->tail) { v_->tail.reset(); v_->window.reduce(); }
        auto& tail = v_->tail.emplace();
        tail.until = until;
        tail.plain = std::move(*plain);
        tail.id = *id;
        auto& r = tail.piece;
        r = make_record(Op::piece);
        r.width = static_cast<std::uint16_t>(screen_.width);
        r.height = static_cast<std::uint16_t>(screen_.height);
        r.pause = ticket.pause;
        r.echo = bytes(ticket.echo);
        r.lease = ticket.lease;
        r.frame = bytes(*id);
        r.base.resize(24);
        r.codec = 1;
        r.config = 1;
        r.flags = 1;
        r.total = static_cast<std::uint32_t>(size);
        r.count = static_cast<std::uint16_t>((size + 899) / 900);
        r.whole_hash = bytes(crypto::sha256(tail.plain));
        v_->window.issued({ticket, *id, size + 198u * r.count, false});
        direct_flush();
    }
    return frame;
}

void PeerTransport::direct_flush() {
    while (v_->tail && v_->active && !frozen() && forwarding()) {
        if (!observer_.resumable()) { v_->tail.reset(); return; }
        auto& tail = *v_->tail;
        auto& r = tail.piece;
        const auto live = [&] {
            const auto now = port_.now();
            return now.monotonic < tail.until && v_->live(r.lease, now.monotonic, now.wall);
        };
        if (!live()) { v_->tail.reset(); v_->window.reduce(); return; }
        const auto chunk = View(tail.plain).subspan(900u*r.part, std::min(900u, r.total - 900u*r.part));
        if (!v_->window.room(port_.now().monotonic, v_->port->buffered(), 198 + chunk.size())) return;
        const auto context = direct::piece_context(r);
        // Consume the tuple before calling sodium, including on error. No resend path.
        ++r.part;
        Bytes sealed;
        if (!context || !crypto::seal_piece(sealed, chunk, context->aad, context->nonce, v_->picture)) return crypto_failed("crypto_error");
        auto wire = std::move(context->aad);
        wire.insert(wire.end(), sealed.begin(), sealed.end());
        if (!forwarding()) return;
        if (!live() || !v_->port->send(wire, false)) return direct_abandon(2);
        if (r.part == r.count) {
            v_->window.completed(tail.id);
            v_->tail.reset();
        }
    }
}

void PeerTransport::direct_leave() {
    if (std::exchange(v_->stopped, true)) return;
    if (v_->barrier || !v_->copies.empty() || !both_open() || (reason_ != "remote_stop" && reason_ != "local_stop" && reason_ != "revoked" && reason_ != "shutdown"))
        v_->unclean = true;
    v_->tail.reset();
    v_->taking.reset();
    if (manifest_ && v_->trial && v_->trial->paired && !v_->closing) {
        if (const auto hint = direct_sign(make_record(Op::hint))) v_->port->send(*hint, true);
    }
    direct_close();
    v_->leases.clear();
    v_->window.reset(0);
}

void PeerTransport::direct_confirm() {
    if (phase_ != TransportPhase::stopping || stopped_sent_) return;
    const auto now = port_.now();
    if (v_->closing && v_->port->settled()) {
        v_->closing = false;
        v_->port.reset();
        if (v_->settled_at) {
            const auto closed = port_.now();
            v_->settled_at = closed.monotonic;
            if (closed.wall - v_->stop_wall >= 2500) v_->unclean = true;
        }
    }
    if (v_->unclean || cleanup_broken_ || !cleanup_done_ || !v_->settled_at || v_->closing || !v_->challenge || !keys_.signing.secret || !open_[0]) return;
    const auto elapsed = *v_->settled_at - v_->stop_at;
    const auto allowed = [&](Clock at) {
        return within(hard_, at) && at.wall >= v_->last_wall && at.wall - v_->stop_wall < 3000 && at.monotonic >= v_->last_tick && at.monotonic < stop_by_ &&
               at.wall < static_cast<std::int64_t>(v_->challenge->deadline);
    };
    if (elapsed < 0 || elapsed >= 2500 || !allowed(now)) { v_->unclean = true; return; }
    auto r = make_record(Op::host_stopped);
    r.challenge = v_->challenge->challenge;
    r.flags = 7;
    r.settled = static_cast<std::uint16_t>(elapsed);
    const auto wire = direct_sign(r);
    keys_.signing.secret.clear();
    if (!wire || !allowed(port_.now()) || !port_.send(Lane::control, false, *wire, stop_by_)) return finish("stop_unconfirmed");
    v_->receipt = *wire;
    stopped_sent_ = true;
}

void PeerTransport::direct_control(View wire) {
    if (!manifest_ || wire.size() > max_wire_bytes || !open_[0]) return fail("invalid_control_message");
    const auto r = direct::scoped(wire, Role::authority, direct::Lane::control, manifest_->digest, 0, 0, 0);
    if (!r || !direct_verify(Role::authority, wire.first(wire.size()-64), r->signature)) return fail("invalid_authority_signature");
    const auto now = port_.now();
    if (r->op == Op::stop) {
        if (v_->challenge) {
            if (!crypto::same(wire, v_->notice)) return finish("stop_unconfirmed");
            return;
        }
        if (r->deadline > static_cast<std::uint64_t>(hard_.wall) || r->started > static_cast<std::uint64_t>(now.wall))
            return fail("invalid_stop_notice");
        by_relay_ = by_relay_ || running();
        leave("remote_stop", false);
        if (phase_ != TransportPhase::stopping) return;
        drop_media();
        v_->notice = bytes(wire);
        v_->challenge = *r;
        stop_by_ = std::min(stop_by_, now.monotonic + static_cast<double>(static_cast<std::int64_t>(r->deadline) - now.wall));
        if (tell(Evidence::stop, to_base64url(wire))) direct_confirm();
        return;
    }
    constexpr const char* reasons[] = {"", "stop_confirmed", "stop_unconfirmed", "join_timeout", "progress_timeout", "lease_expired", "hard_expiry", "lane_dropped"};
    if (r->op != Op::ended || r->ended > static_cast<std::uint64_t>(now.wall) ||
        (v_->challenge && (v_->challenge->challenge != r->challenge || r->ended < v_->challenge->started)))
        return fail("invalid_ended_notice");
    // A lost control lane can force a signed negative before any Stop
    // challenge can be issued. Preserve its reason without granting credit.
    if (!v_->challenge) {
        if (r->reason == 1) return fail("invalid_ended_notice");
        by_relay_ = by_relay_ || running();
        return conclude({reasons[r->reason], r->reason > 2, true, false, manifest_->digest_text,
                         static_cast<std::int64_t>(r->ended)}, to_base64url(wire));
    }
    const auto check_proof = [&](Role role, View m, View sig) { return direct_verify(role, m, sig); };
    const bool clean = stopped_sent_ && cleanup_done_ && !cleanup_broken_ && !v_->unclean && !v_->barrier &&
        r->evidence.size() == 298 && crypto::same(View(r->evidence).first(149), v_->receipt) && now.monotonic >= v_->stop_at;
    const bool proved = direct::confirmed(manifest_->digest, v_->notice, wire,
        {static_cast<std::uint64_t>(now.wall), static_cast<std::uint64_t>(now.monotonic - v_->stop_at), clean}, check_proof);
    check();
    if (phase_ != TransportPhase::stopping) return;
    const auto after = port_.now();
    const bool yes = proved && within(hard_, after) && after.monotonic >= now.monotonic && after.wall >= now.wall &&
        after.monotonic < stop_by_ && after.wall - v_->stop_wall < 3000 && after.wall < static_cast<std::int64_t>(v_->challenge->deadline);
    conclude({r->reason == 1 && !yes ? "stop_unconfirmed" : reasons[r->reason], r->reason > 2, true, yes,
        manifest_->digest_text, static_cast<std::int64_t>(r->ended)}, to_base64url(wire));
}
} // namespace frontera::staff_peer
