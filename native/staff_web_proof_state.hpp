#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "staff_web_surface.hpp"

namespace frontera::staff_web {

inline constexpr std::size_t max_frame_metadata = 32;

struct IncomingMessage {
    std::optional<tunnel_web::Message> bridge;
    std::optional<ProofMessage> proof;

    bool valid() const { return bridge.has_value() != proof.has_value(); }
    bool is_ready() const { return proof && proof->kind == ProofKind::ready; }

    std::string_view run() const {
        if (bridge) return bridge->run;
        if (proof) return proof->run;
        return {};
    }

    bool is_cleanup() const {
        if (bridge) {
            return bridge->kind == Kind::released || bridge->kind == Kind::drain || bridge->kind == Kind::ended;
        }
        return proof && (proof->kind == ProofKind::stop || proof->kind == ProofKind::ended);
    }
};

inline bool is_early_ready_wire(std::string_view wire) {
    const auto parsed = decode_proof(wire);
    return parsed && parsed->kind == ProofKind::ready;
}

// Decodes web-to-native bridge and proof wires while rejecting legacy H2 READY.
inline std::optional<IncomingMessage> decode_incoming(std::string_view wire, const Manifest& package) {
    if (const auto proof = decode_proof(wire)) {
        return IncomingMessage{std::nullopt, *proof};
    }
    if (const auto bridge = decode(wire, Sender::web, package)) {
        if (bridge->kind == Kind::ready) return std::nullopt;
        return IncomingMessage{*bridge, std::nullopt};
    }
    return std::nullopt;
}

enum class OutgoingKind { prepare, begin, idle, stop, drained };

struct OutgoingCommand {
    OutgoingKind kind = OutgoingKind::prepare;
    std::optional<tunnel_web::Message> bridge;
    std::optional<IdleMessage> idle;

    bool is_stop() const { return kind == OutgoingKind::stop; }
    bool is_idle() const { return kind == OutgoingKind::idle; }
};

inline std::optional<OutgoingCommand> decode_outgoing(std::string_view wire, const Manifest& package) {
    if (const auto bridge = decode(wire, Sender::native, package)) {
        switch (bridge->kind) {
            case Kind::prepare: return OutgoingCommand{OutgoingKind::prepare, *bridge, std::nullopt};
            case Kind::begin: return OutgoingCommand{OutgoingKind::begin, *bridge, std::nullopt};
            case Kind::stop: return OutgoingCommand{OutgoingKind::stop, *bridge, std::nullopt};
            case Kind::drained: return OutgoingCommand{OutgoingKind::drained, *bridge, std::nullopt};
            default: return std::nullopt;
        }
    }
    if (const auto idle = decode_idle(wire)) {
        return OutgoingCommand{OutgoingKind::idle, std::nullopt, *idle};
    }
    return std::nullopt;
}

struct BufferCloseNotice {
    std::string run;
    Time capture_grant = 0;
    Time frame_id = 0;
    BufferCloseDisposition disposition = BufferCloseDisposition::failed_or_uncertain;
};

struct FrameMetadata {
    Time capture_grant = 0;
    Time native_frame = 0;
    Time not_after_unix_ms = 0;
};

// Bounded live metadata window for frames that were actually posted, released, and closed.
class FrameMetadataWindow {
public:
    static bool live_time(Time now_unix_ms) {
        return now_unix_ms > 0 && now_unix_ms <= tunnel_web::maximum_wire_integer;
    }

    static bool entry_live(const FrameMetadata& entry, Time now_unix_ms) {
        return live_time(now_unix_ms) && entry.capture_grant > 0 && entry.native_frame > 0
            && entry.not_after_unix_ms > now_unix_ms && entry.not_after_unix_ms <= tunnel_web::maximum_wire_integer;
    }

    void clear() { entries_.clear(); }

    void prune_expired(Time now_unix_ms) {
        if (!live_time(now_unix_ms)) {
            entries_.clear();
            return;
        }
        std::erase_if(entries_, [now_unix_ms](const FrameMetadata& entry) {
            return now_unix_ms >= entry.not_after_unix_ms;
        });
    }

    bool record(FrameMetadata entry, Time now_unix_ms) {
        prune_expired(now_unix_ms);
        if (!entry_live(entry, now_unix_ms)) return false;
        if (!entries_.empty() && entry.native_frame <= entries_.back().native_frame) return false;
        while (entries_.size() >= max_frame_metadata) entries_.pop_front();
        entries_.push_back(entry);
        return true;
    }

    bool matches(Time capture_grant, Time native_frame, Time now_unix_ms) {
        prune_expired(now_unix_ms);
        return find(capture_grant, native_frame) != entries_.end();
    }

    bool consume(Time capture_grant, Time native_frame, Time now_unix_ms) {
        prune_expired(now_unix_ms);
        const auto it = find(capture_grant, native_frame);
        if (it == entries_.end()) return false;
        entries_.erase(entries_.begin(), it + 1);
        return true;
    }

    std::size_t size() const { return entries_.size(); }
    bool empty() const { return entries_.empty(); }

private:
    std::deque<FrameMetadata>::iterator find(Time capture_grant, Time native_frame) {
        return std::find_if(entries_.begin(), entries_.end(),
            [capture_grant, native_frame](const FrameMetadata& entry) {
                return entry.capture_grant == capture_grant && entry.native_frame == native_frame;
            });
    }

    std::deque<FrameMetadata> entries_;
};

enum class DeferResult { not_deferred, deferred, duplicate };

enum class OrderTag { prepared, proof_manifest, drain, proof_stop, proof_ended, ended };

inline bool is_terminal_order_tag(OrderTag slot) {
    return slot == OrderTag::drain || slot == OrderTag::proof_stop || slot == OrderTag::proof_ended;
}

inline std::optional<OrderTag> order_tag(const IncomingMessage& message) {
    if (message.bridge) {
        switch (message.bridge->kind) {
            case Kind::prepared: return OrderTag::prepared;
            case Kind::drain: return OrderTag::drain;
            case Kind::ended: return OrderTag::ended;
            default: return std::nullopt;
        }
    }
    if (message.proof) {
        switch (message.proof->kind) {
            case ProofKind::manifest: return OrderTag::proof_manifest;
            case ProofKind::stop: return OrderTag::proof_stop;
            case ProofKind::ended: return OrderTag::proof_ended;
            default: return std::nullopt;
        }
    }
    return std::nullopt;
}

// Holds ordered lifecycle/evidence replies deferred during an outgoing COM post
// or behind an earlier in-flight/queued ordered event until taken for replay.
// Cleared immediately on failure, close, or abandonment.
class DeferredReplies {
public:
    static constexpr std::size_t max_entries = 4;

    static bool should_defer_for_post(OutgoingKind posting, OrderTag slot) {
        switch (posting) {
            case OutgoingKind::prepare:
                return slot == OrderTag::prepared;
            case OutgoingKind::begin:
                return slot == OrderTag::proof_manifest || slot == OrderTag::drain
                    || slot == OrderTag::proof_stop || slot == OrderTag::proof_ended;
            case OutgoingKind::idle:
                return slot == OrderTag::drain || slot == OrderTag::proof_stop || slot == OrderTag::proof_ended;
            case OutgoingKind::stop:
                return slot == OrderTag::drain || slot == OrderTag::proof_stop || slot == OrderTag::proof_ended;
            case OutgoingKind::drained:
                return slot == OrderTag::proof_stop || slot == OrderTag::proof_ended || slot == OrderTag::ended;
            default:
                return false;
        }
    }

    struct TakenEntry {
        OrderTag tag;
        std::string wire;
    };

    bool has_tag(OrderTag slot) const {
        return std::any_of(entries_.begin(), entries_.end(), [slot](const Entry& entry) {
            return entry.tag == slot;
        });
    }

    bool has_pending_stop_evidence() const { return has_tag(OrderTag::proof_stop); }
    bool has_pending_ended_evidence() const { return has_tag(OrderTag::proof_ended); }

    bool has_terminal_reply() const {
        return std::any_of(entries_.begin(), entries_.end(), [](const Entry& entry) {
            return is_terminal_order_tag(entry.tag);
        });
    }

    bool has_manifest_before_terminal() const {
        for (const auto& entry : entries_) {
            if (entry.tag == OrderTag::proof_manifest) return true;
            if (is_terminal_order_tag(entry.tag)) return false;
        }
        return false;
    }

    DeferResult enqueue(OrderTag slot, std::string_view wire, std::optional<OrderTag> in_flight_tag) {
        if (in_flight_tag && *in_flight_tag == slot) return DeferResult::duplicate;
        if (slot == OrderTag::proof_stop && in_flight_tag && *in_flight_tag == OrderTag::proof_ended) {
            return DeferResult::duplicate;
        }
        for (const auto& entry : entries_) {
            if (entry.tag == slot) return DeferResult::duplicate;
            if (slot == OrderTag::proof_stop && entry.tag == OrderTag::proof_ended) return DeferResult::duplicate;
        }
        if (entries_.size() >= max_entries) return DeferResult::duplicate;
        entries_.push_back(Entry{slot, std::string(wire)});
        return DeferResult::deferred;
    }

    std::optional<TakenEntry> take_next() {
        if (entries_.empty()) return std::nullopt;
        const auto slot = entries_.front().tag;
        auto wire = std::move(entries_.front().wire);
        entries_.pop_front();
        return TakenEntry{slot, std::move(wire)};
    }

    void clear() { entries_.clear(); }
    bool empty() const { return entries_.empty(); }

private:
    struct Entry {
        OrderTag tag;
        std::string wire;
    };

    std::deque<Entry> entries_;
};

enum class BridgePhase { initial, waiting, preparing, prepared, active, stopping, drained, ended };
enum class EvidencePhase { none, manifest, stop, ended };
enum class Decision { accept, defer, reject, fail };

struct IncomingPlan {
    Decision decision = Decision::reject;
    Action action = Action::message;
    IncomingMessage message{};
    const char* reason = nullptr;
    std::uint64_t order_token = 0;
};

// Pure UI-thread state machine for the private staff WebView2 surface.
// Evidence envelopes are treated as untrusted and are never retained past forwarding.
class ProofState {
public:
    class OrderLease {
    public:
        OrderLease() = default;
        OrderLease(ProofState* state, std::uint64_t token) : state_(state), token_(token) {}
        OrderLease(const OrderLease&) = delete;
        OrderLease& operator=(const OrderLease&) = delete;
        OrderLease(OrderLease&& other) noexcept
            : state_(std::exchange(other.state_, nullptr)), token_(std::exchange(other.token_, 0)) {}
        OrderLease& operator=(OrderLease&& other) noexcept {
            if (this != &other) {
                release();
                state_ = std::exchange(other.state_, nullptr);
                token_ = std::exchange(other.token_, 0);
            }
            return *this;
        }
        ~OrderLease() { release(); }

        std::uint64_t token() const { return token_; }
        explicit operator bool() const { return token_ != 0; }

        void adopt(ProofState& state, std::uint64_t token) {
            if (token == 0 || (state_ == &state && token_ == token)) return;
            release();
            state_ = &state;
            token_ = token;
        }

        void release();

    private:
        ProofState* state_ = nullptr;
        std::uint64_t token_ = 0;
    };

    struct IncomingStart {
        Decision decision = Decision::accept;
        OrderLease lease{};
        const char* reason = nullptr;
    };

    struct DeferredReply {
        std::string wire;
        OrderLease order_lease;
    };

    ProofState(Manifest manifest, std::string attempt)
        : manifest_(std::move(manifest)), attempt_(std::move(attempt)) {}

    BridgePhase phase() const { return phase_; }
    EvidencePhase evidence() const { return evidence_; }
    bool loaded() const { return loaded_; }
    bool revoked() const { return revoked_; }
    bool failed() const { return failed_; }
    const char* failure_reason() const { return failure_reason_; }
    std::string_view run() const { return run_; }
    std::string_view drain_nonce() const { return drain_; }
    bool begin_written() const { return begin_written_; }
    bool manifest_seen() const { return evidence_ != EvidencePhase::none; }
    bool grant_seen() const { return grant_seen_; }
    bool stop_written() const { return stop_written_; }
    bool peer_drain_accepted() const { return peer_drain_accepted_; }
    bool stop_evidence_lost() const { return stop_evidence_lost_; }
    bool first_paint_accepted() const { return first_paint_accepted_; }
    bool bridge_ended() const { return bridge_ended_; }
    bool end_uncertain() const { return end_uncertain_; }
    bool uncertain_post() const { return uncertain_post_; }
    bool buffer_open() const { return buffer_open_; }
    bool slot_drained() const { return slot_.drained(); }
    bool post_busy() const { return posting_.has_value() || pixel_posting_; }
    bool has_pending_demand() const { return pending_demand_.has_value(); }
    std::optional<Time> pending_demand_grant() const {
        return pending_demand_ ? std::optional<Time>{pending_demand_->capture_grant} : std::nullopt;
    }
    std::optional<Time> pending_demand_frame() const {
        return pending_demand_ ? std::optional<Time>{pending_demand_->frame_id} : std::nullopt;
    }
    std::optional<Time> current_grant_sequence() const {
        return current_grant_ ? std::optional<Time>{current_grant_->sequence} : std::nullopt;
    }
    std::optional<BufferCloseNotice> take_buffer_close_notice() {
        return std::exchange(pending_close_notice_, std::nullopt);
    }
    std::size_t frame_metadata_count() const { return frames_.size(); }
    bool deferred_empty() const { return deferred_.empty(); }
    bool has_pending_stop_evidence() const {
        return (in_flight_ && in_flight_->tag == OrderTag::proof_stop) || deferred_.has_pending_stop_evidence();
    }
    bool has_pending_ended_evidence() const {
        return (in_flight_ && in_flight_->tag == OrderTag::proof_ended) || deferred_.has_pending_ended_evidence();
    }
    bool has_pending_terminal() const {
        return (in_flight_ && is_terminal_order_tag(in_flight_->tag)) || deferred_.has_terminal_reply();
    }

    Decision on_early_message(std::string_view wire) {
        if (failed_ || loaded_) return Decision::reject;
        if (is_early_ready_wire(wire) && !ready_early_) {
            ready_early_ = true;
            return Decision::defer;
        }
        mark_failed("bridge before completed page");
        return Decision::fail;
    }

    bool on_navigation_completed() {
        if (loaded_ || failed_) return false;
        loaded_ = true;
        return std::exchange(ready_early_, false);
    }

    bool observe_time(Time now_unix_ms) {
        frames_.prune_expired(now_unix_ms);
        if (run_expired(now_unix_ms)) {
            revoke();
            return false;
        }
        return true;
    }

    bool run_expired(Time now_unix_ms) const {
        return begin_written_ && begin_expires_at_unix_ms_ > 0
            && (!FrameMetadataWindow::live_time(now_unix_ms) || now_unix_ms >= begin_expires_at_unix_ms_);
    }

    bool sockets_allowed(Time now_unix_ms) {
        return !failed_ && observe_time(now_unix_ms) && active_sharing_allowed();
    }

    bool pulse_allowed(Time now) const {
        return loaded_ && !failed_ && !uncertain_post_ && !post_busy() && begin_written_ &&
            manifest_seen() && grant_seen_ && active_sharing_allowed() && !run_expired(now) && current_grant_live(now);
    }

    void revoke() {
        revoked_ = true;
        allow_pre_terminal_manifest_ = false;
        current_grant_.reset();
        pending_demand_.reset();
        clear_active_paint_state();
        if (phase_ != BridgePhase::drained && phase_ != BridgePhase::ended) phase_ = BridgePhase::stopping;
    }

    void on_close() {
        revoke();
        deferred_.clear();
        in_flight_.reset();
        settle_open_buffer_uncertain();
    }

    void mark_failed(const char* reason) {
        revoke();
        failed_ = true;
        end_uncertain_ = true;
        if (!failure_reason_) failure_reason_ = reason;
        deferred_.clear();
        in_flight_.reset();
        settle_open_buffer_uncertain();
    }

    std::optional<Action> outgoing_action(const OutgoingCommand& cmd, Time now_unix_ms) const {
        if (failed_ || uncertain_post_ || posting_ || pixel_posting_) return std::nullopt;
        if (cmd.is_idle()) {
            if (!cmd.idle || run_.empty() || cmd.idle->run != run_) return std::nullopt;
            if (!active_sharing_allowed() || !manifest_seen() || run_expired(now_unix_ms)) return std::nullopt;
            if (buffer_open_ || pending_frame_ || !current_grant_live(now_unix_ms) || !pending_demand_) return std::nullopt;
            if (cmd.idle->capture_grant != pending_demand_->capture_grant ||
                cmd.idle->frame_id != pending_demand_->frame_id) {
                return std::nullopt;
            }
            if (!FrameMetadataWindow::live_time(now_unix_ms) || now_unix_ms >= pending_demand_->grant_not_after_unix_ms) {
                return std::nullopt;
            }
            return Action::idle;
        }
        if (!cmd.bridge) return std::nullopt;
        const auto& m = *cmd.bridge;
        if (m.kind == Kind::prepare) {
            return phase_ == BridgePhase::waiting && !revoked_ ? std::optional<Action>{Action::prepare} : std::nullopt;
        }
        if (run_.empty() || m.run != run_) return std::nullopt;
        if (m.kind == Kind::begin) {
            if (phase_ == BridgePhase::prepared && !revoked_ && m.fields[1] == attempt_
                && FrameMetadataWindow::live_time(now_unix_ms) && now_unix_ms < m.numbers[0]) {
                return Action::begin;
            }
            return std::nullopt;
        }
        if (m.kind == Kind::stop) {
            return phase_ == BridgePhase::stopping && !stop_written_ && drain_.empty()
                ? std::optional<Action>{Action::stop} : std::nullopt;
        }
        if (m.kind == Kind::drained) {
            if (phase_ == BridgePhase::stopping && !drain_.empty() && m.fields[0] == drain_
                && (stop_written_ || peer_drain_accepted_) && slot_.drained() && !buffer_open_ && !pending_frame_
                && !has_pending_stop_evidence()) {
                return Action::drained;
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

    bool outgoing_result(OutgoingKind kind) const {
        if (failed_) return false;
        return kind == OutgoingKind::stop || kind == OutgoingKind::drained || (!revoked_ && !terminal_intent_latched_);
    }

    bool begin_outgoing_post(const OutgoingCommand& cmd, Time now_unix_ms) {
        if (cmd.is_idle() && !observe_time(now_unix_ms)) return false;
        if (!outgoing_action(cmd, now_unix_ms)) return false;
        if (cmd.is_idle()) {
            pending_demand_.reset();
        }
        posting_ = cmd.kind;
        return true;
    }

    bool finish_outgoing_post(const OutgoingCommand& cmd, bool com_succeeded, Time now_unix_ms) {
        if (posting_ != cmd.kind) {
            mark_failed("mismatched outgoing post");
            return false;
        }
        posting_.reset();
        if (!com_succeeded || failed_) {
            uncertain_post_ = true;
            mark_failed("native bridge write");
            return false;
        }
        if (cmd.kind == OutgoingKind::prepare) {
            if (!revoked_ && cmd.bridge) {
                run_ = cmd.bridge->run;
                phase_ = BridgePhase::preparing;
            } else {
                deferred_.clear();
            }
        } else if (cmd.kind == OutgoingKind::begin) {
            if (!cmd.bridge) {
                mark_failed("mismatched outgoing post");
                return false;
            }
            begin_written_ = true;
            begin_expires_at_unix_ms_ = cmd.bridge->numbers[0];
            if (!revoked_ && observe_time(now_unix_ms)) {
                if (terminal_intent_latched_ || deferred_.has_terminal_reply()) {
                    terminal_intent_latched_ = true;
                    const bool allow_manifest = deferred_.has_manifest_before_terminal();
                    revoke();
                    allow_pre_terminal_manifest_ = allow_manifest;
                } else {
                    phase_ = BridgePhase::active;
                }
            }
        } else if (cmd.kind == OutgoingKind::idle) {
            observe_time(now_unix_ms);
        } else if (cmd.kind == OutgoingKind::stop) {
            stop_written_ = true;
        } else if (cmd.kind == OutgoingKind::drained) {
            phase_ = BridgePhase::drained;
        }
        return outgoing_result(cmd.kind);
    }

    // Single bounded arrival-order intake executed before any current() pump once
    // exact page source, wire syntax, and page-loaded state have been verified.
    IncomingStart begin_incoming(std::string_view wire, Time now_unix_ms) {
        if (failed_ || !loaded_) return {Decision::reject};
        const auto decoded = decode_incoming(wire, manifest_);
        if (!decoded) return {Decision::accept};
        const auto slot = order_tag(*decoded);
        if (!slot) return {Decision::accept};

        const bool run_matches = !run_.empty() && decoded->run() == run_;
        if (posting_) {
            const bool post_run_ok = (*posting_ == OutgoingKind::prepare) || run_matches;
            if (post_run_ok && DeferredReplies::should_defer_for_post(*posting_, *slot)) {
                if (*posting_ == OutgoingKind::idle && !can_defer_during_idle(*slot, *decoded)) {
                    return {Decision::accept};
                }
                const auto in_flight_tag = in_flight_ ? std::optional<OrderTag>{in_flight_->tag} : std::nullopt;
                if (deferred_.enqueue(*slot, wire, in_flight_tag) == DeferResult::deferred) {
                    if (*posting_ == OutgoingKind::begin && is_terminal_order_tag(*slot)) {
                        terminal_intent_latched_ = true;
                    } else if (*posting_ == OutgoingKind::idle && is_terminal_order_tag(*slot)) {
                        terminal_intent_latched_ = true;
                        revoke();
                    }
                    return {Decision::defer};
                }
                mark_failed("duplicate bridge reply during post");
                return {Decision::fail, {}, "duplicate bridge reply during post"};
            }
            return {Decision::accept};
        }

        if (!run_matches || phase_ == BridgePhase::ended) return {Decision::accept};

        if ((in_flight_ && in_flight_->tag == *slot)
            || (*slot == OrderTag::proof_stop && in_flight_ && in_flight_->tag == OrderTag::proof_ended)
            || deferred_.has_tag(*slot)
            || (*slot == OrderTag::proof_stop && deferred_.has_tag(OrderTag::proof_ended))) {
            mark_failed("duplicate bridge reply during post");
            return {Decision::fail, {}, "duplicate bridge reply during post"};
        }

        if (in_flight_ || !deferred_.empty()) {
            if (!can_defer_direct(*slot, *decoded)) return {Decision::accept};
            if (is_terminal_order_tag(*slot)) revoke_for_peer_terminal();
            const auto in_flight_tag = in_flight_ ? std::optional<OrderTag>{in_flight_->tag} : std::nullopt;
            if (deferred_.enqueue(*slot, wire, in_flight_tag) == DeferResult::deferred) {
                return {Decision::defer};
            }
            mark_failed("duplicate bridge reply during post");
            return {Decision::fail, {}, "duplicate bridge reply during post"};
        }

        if (!can_start_direct(*slot, *decoded, now_unix_ms)) return {Decision::accept};
        if (is_terminal_order_tag(*slot)) revoke();
        const auto token = ++next_order_token_;
        in_flight_ = InFlightOrder{token, *slot};
        return {Decision::accept, OrderLease{this, token}};
    }

    std::optional<DeferredReply> take_deferred_reply() {
        if (failed_ || posting_ || in_flight_) return std::nullopt;
        auto entry = deferred_.take_next();
        if (!entry) return std::nullopt;
        const auto token = ++next_order_token_;
        in_flight_ = InFlightOrder{token, entry->tag};
        if (entry->tag != OrderTag::proof_manifest) allow_pre_terminal_manifest_ = false;
        return DeferredReply{std::move(entry->wire), OrderLease{this, token}};
    }

    void clear_deferred_replies() {
        deferred_.clear();
        allow_pre_terminal_manifest_ = false;
    }

    std::optional<std::size_t> stage_pixels(std::string_view wire, std::size_t rgba_size, Time now_unix_ms) {
        if (failed_ || uncertain_post_ || posting_ || pixel_posting_ || buffer_open_ || pending_frame_) return std::nullopt;
        if (!active_sharing_allowed() || !manifest_seen() || !grant_seen_ || !pending_demand_) {
            return std::nullopt;
        }
        if (!observe_time(now_unix_ms)) return std::nullopt;
        if (!current_grant_live(now_unix_ms)) return std::nullopt;
        const auto message = decode(wire, Sender::native, manifest_);
        if (!message || message->kind != Kind::pixels || message->run != run_) return std::nullopt;
        if (message->numbers[0] != pending_demand_->capture_grant || message->numbers[1] != pending_demand_->frame_id) {
            return std::nullopt;
        }
        const auto bytes = rgba_bytes(message->numbers[2], message->numbers[3]);
        if (!bytes || rgba_size != *bytes) return std::nullopt;
        const Time effective_not_after = std::min(message->numbers[4], pending_demand_->grant_not_after_unix_ms);
        if (!FrameMetadataWindow::live_time(now_unix_ms) || now_unix_ms >= effective_not_after) return std::nullopt;
        if (!slot_.stage(message->numbers[1])) return std::nullopt;
        pixel_posting_ = true;
        pending_frame_ = PendingFrame{
            run_, message->numbers[0], message->numbers[1], effective_not_after, false, false, false};
        return *bytes;
    }

    void abort_staged_pixels(bool close_ok = true) {
        const auto pending = std::exchange(pending_frame_, std::nullopt);
        pixel_posting_ = false;
        sync_release_.reset();
        forced_close_during_post_ = false;
        if (close_ok) {
            slot_.abort_stage();
        } else {
            slot_.fail_stage();
            uncertain_post_ = true;
            mark_failed("unposted buffer close");
        }
        if (pending && !pending->issued && !pending->close_notified) {
            enqueue_buffer_close(BufferCloseNotice{
                pending->run, pending->capture_grant, pending->native_frame,
                close_ok ? BufferCloseDisposition::unissued_discarded : BufferCloseDisposition::failed_or_uncertain});
        }
    }

    bool staged_pixels_live(Time now_unix_ms) {
        if (failed_ || uncertain_post_ || posting_ || !pixel_posting_ || !active_sharing_allowed()
            || !manifest_seen() || !grant_seen_ || !pending_frame_ || pending_frame_->issued || !pending_demand_) {
            return false;
        }
        if (!observe_time(now_unix_ms)) return false;
        if (!current_grant_live(now_unix_ms)) return false;
        if (pending_demand_->capture_grant != pending_frame_->capture_grant
            || pending_demand_->frame_id != pending_frame_->native_frame) {
            return false;
        }
        return FrameMetadataWindow::live_time(now_unix_ms)
            && now_unix_ms < pending_demand_->grant_not_after_unix_ms
            && now_unix_ms < pending_frame_->not_after_unix_ms;
    }

    bool issue_staged_pixels(Time now_unix_ms) {
        if (!staged_pixels_live(now_unix_ms)) return false;
        if (!slot_.issue()) return false;
        pending_demand_.reset();
        pending_frame_->issued = true;
        buffer_open_ = true;
        release_seen_ = false;
        sync_release_.reset();
        forced_close_during_post_ = false;
        return true;
    }

    void finish_pixels_post(bool posted, Time now_unix_ms) {
        pixel_posting_ = false;
        slot_.returned(posted);
        if (!posted) {
            uncertain_post_ = true;
            end_uncertain_ = true;
            revoke();
            if (forced_close_during_post_ || failed_) {
                settle_open_buffer_uncertain();
            } else if (pending_frame_ && pending_frame_->issued && !pending_frame_->close_notified) {
                pending_frame_->close_notified = true;
                enqueue_buffer_close(BufferCloseNotice{
                    pending_frame_->run, pending_frame_->capture_grant, pending_frame_->native_frame,
                    BufferCloseDisposition::failed_or_uncertain});
            }
            return;
        }
        if (pending_frame_) pending_frame_->post_succeeded = true;
        if (forced_close_during_post_ || failed_) {
            settle_open_buffer_uncertain();
            return;
        }
        observe_time(now_unix_ms);
    }

    bool try_close_released_buffer() {
        if (failed_ || forced_close_during_post_ || !pending_frame_ || !pending_frame_->issued) return false;
        return slot_.close_released();
    }

    bool complete_buffer_close(bool close_succeeded, Time now_unix_ms) {
        buffer_open_ = false;
        release_seen_ = false;
        const auto pending = std::exchange(pending_frame_, std::nullopt);
        const auto sync = std::exchange(sync_release_, std::nullopt);
        const bool forced = std::exchange(forced_close_during_post_, false);
        if (!close_succeeded) {
            if (pending && pending->issued && !pending->close_notified) {
                enqueue_buffer_close(BufferCloseNotice{
                    pending->run, pending->capture_grant, pending->native_frame,
                    BufferCloseDisposition::failed_or_uncertain});
            }
            mark_failed("released buffer close");
            return false;
        }
        const bool valid_sync = !sync || (!sync->invalidated && pending &&
            sync->run == pending->run && sync->capture_grant == pending->capture_grant &&
            sync->frame_id == pending->native_frame);
        const bool genuine_released_and_closed = pending && pending->issued && pending->post_succeeded
            && !uncertain_post_ && !failed_ && !forced && valid_sync;
        if (genuine_released_and_closed && active_sharing_allowed() && manifest_seen() && observe_time(now_unix_ms)) {
            frames_.record(FrameMetadata{pending->capture_grant, pending->native_frame, pending->not_after_unix_ms}, now_unix_ms);
        }
        if (pending && pending->issued && !pending->close_notified) {
            enqueue_buffer_close(BufferCloseNotice{
                pending->run, pending->capture_grant, pending->native_frame,
                genuine_released_and_closed
                    ? BufferCloseDisposition::released_and_closed
                    : BufferCloseDisposition::failed_or_uncertain});
        }
        return true;
    }

    IncomingPlan prepare_incoming(std::string_view wire, Time now_unix_ms, std::uint64_t order_token = 0) {
        if (failed_ || !loaded_) return {};
        const auto decoded = decode_incoming(wire, manifest_);
        if (!decoded) {
            mark_failed("invalid host bridge data");
            return {Decision::fail, Action::message, {}, "invalid host bridge data"};
        }
        const auto slot = order_tag(*decoded);
        const bool active_order = slot && order_token != 0 && is_active_order(order_token, *slot);
        if (order_token != 0 && !active_order) return {};
        if (slot && !active_order) {
            const bool run_matches = !run_.empty() && decoded->run() == run_;
            if (posting_) {
                const bool post_run_ok = (*posting_ == OutgoingKind::prepare) || run_matches;
                if (post_run_ok && DeferredReplies::should_defer_for_post(*posting_, *slot)) {
                    if (*posting_ != OutgoingKind::idle || can_defer_during_idle(*slot, *decoded)) {
                        const auto in_flight_tag = in_flight_ ? std::optional<OrderTag>{in_flight_->tag} : std::nullopt;
                        if (deferred_.enqueue(*slot, wire, in_flight_tag) == DeferResult::deferred) {
                            if (*posting_ == OutgoingKind::begin && is_terminal_order_tag(*slot)) {
                                terminal_intent_latched_ = true;
                            } else if (*posting_ == OutgoingKind::idle && is_terminal_order_tag(*slot)) {
                                terminal_intent_latched_ = true;
                                revoke();
                            }
                            return {Decision::defer};
                        }
                        mark_failed("duplicate bridge reply during post");
                        return {Decision::fail, Action::message, {}, "duplicate bridge reply during post"};
                    }
                }
            } else if (run_matches && phase_ != BridgePhase::ended && (in_flight_ || !deferred_.empty())) {
                if ((in_flight_ && in_flight_->tag == *slot)
                    || (*slot == OrderTag::proof_stop && in_flight_ && in_flight_->tag == OrderTag::proof_ended)
                    || deferred_.has_tag(*slot)
                    || (*slot == OrderTag::proof_stop && deferred_.has_tag(OrderTag::proof_ended))) {
                    mark_failed("duplicate bridge reply during post");
                    return {Decision::fail, Action::message, {}, "duplicate bridge reply during post"};
                }
                if (can_defer_direct(*slot, *decoded)) {
                    if (is_terminal_order_tag(*slot)) revoke_for_peer_terminal();
                    const auto in_flight_tag = in_flight_ ? std::optional<OrderTag>{in_flight_->tag} : std::nullopt;
                    if (deferred_.enqueue(*slot, wire, in_flight_tag) == DeferResult::deferred) {
                        return {Decision::defer};
                    }
                    mark_failed("duplicate bridge reply during post");
                    return {Decision::fail, Action::message, {}, "duplicate bridge reply during post"};
                }
            }
        }
        if (decoded->is_ready()) {
            if (phase_ != BridgePhase::initial || revoked_) {
                mark_failed("unexpected host readiness");
                return {Decision::fail, Action::message, {}, "unexpected host readiness"};
            }
            return {Decision::accept, Action::message, *decoded, nullptr};
        }
        if (run_.empty() || decoded->run() != run_ || phase_ == BridgePhase::ended) {
            mark_failed("unexpected host run");
            return {Decision::fail, Action::message, {}, "unexpected host run"};
        }
        const auto ensure_order = [&](OrderTag tag) -> std::optional<std::uint64_t> {
            if (active_order) return order_token;
            if (in_flight_) {
                mark_failed("duplicate bridge reply during post");
                return std::nullopt;
            }
            const auto token = ++next_order_token_;
            in_flight_ = InFlightOrder{token, tag};
            return token;
        };
        if (decoded->proof) {
            switch (decoded->proof->kind) {
                case ProofKind::manifest: {
                    if (!begin_written_ || evidence_ != EvidencePhase::none || grant_seen_) {
                        mark_failed("unexpected host manifest");
                        return {Decision::fail, Action::message, {}, "unexpected host manifest"};
                    }
                    if (!observe_time(now_unix_ms)) return {};
                    const bool active_ok = active_sharing_allowed();
                    const bool pre_terminal_ok = active_order && allow_pre_terminal_manifest_
                        && revoked_ && phase_ == BridgePhase::stopping;
                    if (!active_ok && !pre_terminal_ok) return {};
                    const auto token = ensure_order(OrderTag::proof_manifest);
                    if (!token) return {Decision::fail, Action::message, {}, "duplicate bridge reply during post"};
                    return {Decision::accept, Action::message, *decoded, nullptr, *token};
                }
                case ProofKind::stop: {
                    if (!begin_written_ || evidence_ != EvidencePhase::manifest) {
                        mark_failed("unexpected stop evidence");
                        return {Decision::fail, Action::cleanup, {}, "unexpected stop evidence"};
                    }
                    revoke();
                    const auto token = ensure_order(OrderTag::proof_stop);
                    if (!token) return {Decision::fail, Action::cleanup, {}, "duplicate bridge reply during post"};
                    return {Decision::accept, Action::cleanup, *decoded, nullptr, *token};
                }
                case ProofKind::ended: {
                    if (!begin_written_ || (evidence_ != EvidencePhase::manifest && evidence_ != EvidencePhase::stop)) {
                        mark_failed("unexpected ended evidence");
                        return {Decision::fail, Action::cleanup, {}, "unexpected ended evidence"};
                    }
                    revoke();
                    const auto token = ensure_order(OrderTag::proof_ended);
                    if (!token) return {Decision::fail, Action::cleanup, {}, "duplicate bridge reply during post"};
                    return {Decision::accept, Action::cleanup, *decoded, nullptr, *token};
                }
                case ProofKind::painted:
                    if (!begin_written_) {
                        mark_failed("unexpected host paint");
                        return {Decision::fail, Action::message, {}, "unexpected host paint"};
                    }
                    if (!observe_time(now_unix_ms) || !active_sharing_allowed() || !manifest_seen()) return {};
                    if (!frames_.matches(decoded->proof->capture_grant, decoded->proof->native_frame, now_unix_ms)) return {};
                    return {Decision::accept, Action::message, *decoded, nullptr};
                default:
                    mark_failed("invalid host bridge data");
                    return {Decision::fail, Action::message, {}, "invalid host bridge data"};
            }
        }
        switch (decoded->bridge->kind) {
            case Kind::prepared: {
                if (revoked_) return {};
                if (phase_ != BridgePhase::preparing) {
                    mark_failed("unexpected host preparation");
                    return {Decision::fail, Action::message, {}, "unexpected host preparation"};
                }
                const auto token = ensure_order(OrderTag::prepared);
                if (!token) return {Decision::fail, Action::message, {}, "duplicate bridge reply during post"};
                return {Decision::accept, Action::message, *decoded, nullptr, *token};
            }
            case Kind::grant:
                if (!begin_written_) {
                    mark_failed("unexpected host grant");
                    return {Decision::fail, Action::message, {}, "unexpected host grant"};
                }
                if (!observe_time(now_unix_ms) || !active_sharing_allowed()) return {};
                if (!manifest_seen()) {
                    mark_failed("grant before manifest");
                    return {Decision::fail, Action::message, {}, "grant before manifest"};
                }
                if (!can_accept_grant(*decoded->bridge, now_unix_ms)) return {};
                return {Decision::accept, Action::message, *decoded, nullptr};
            case Kind::frame:
                if (!begin_written_) {
                    mark_failed("unexpected host frame");
                    return {Decision::fail, Action::message, {}, "unexpected host frame"};
                }
                if (!observe_time(now_unix_ms) || !active_sharing_allowed()) return {};
                if (!manifest_seen()) {
                    mark_failed("frame before manifest");
                    return {Decision::fail, Action::message, {}, "frame before manifest"};
                }
                if (!can_accept_frame(*decoded->bridge, now_unix_ms)) return {};
                return {Decision::accept, Action::message, *decoded, nullptr};
            case Kind::input:
                if (!begin_written_) {
                    mark_failed("unexpected host input");
                    return {Decision::fail, Action::message, {}, "unexpected host input"};
                }
                if (!observe_time(now_unix_ms) || !active_sharing_allowed()) return {};
                if (!manifest_seen() || !first_paint_accepted_) return {};
                return {Decision::accept, Action::message, *decoded, nullptr};
            case Kind::released:
                if (!buffer_open_ || !pending_frame_ || !pending_frame_->issued
                    || pending_frame_->native_frame != decoded->bridge->numbers[0]
                    || release_seen_) {
                    mark_failed("unexpected buffer release");
                    return {Decision::fail, Action::cleanup, {}, "unexpected buffer release"};
                }
                return {Decision::accept, Action::cleanup, *decoded, nullptr};
            case Kind::drain: {
                if ((!begin_written_ && !stop_written_) || !drain_.empty() || phase_ == BridgePhase::drained) {
                    mark_failed("unexpected host drain");
                    return {Decision::fail, Action::cleanup, {}, "unexpected host drain"};
                }
                if (decoded->bridge->fields[0] == run_ || decoded->bridge->fields[0] == attempt_) {
                    mark_failed("non-fresh drain nonce");
                    return {Decision::fail, Action::cleanup, {}, "non-fresh drain nonce"};
                }
                revoke();
                const auto token = ensure_order(OrderTag::drain);
                if (!token) return {Decision::fail, Action::cleanup, {}, "duplicate bridge reply during post"};
                return {Decision::accept, Action::cleanup, *decoded, nullptr, *token};
            }
            case Kind::ended: {
                if (phase_ != BridgePhase::drained || !slot_.drained() || buffer_open_ || pending_frame_ || uncertain_post_
                    || (!active_order && (has_pending_stop_evidence() || has_pending_ended_evidence()))) {
                    mark_failed("unexpected host completion");
                    return {Decision::fail, Action::cleanup, {}, "unexpected host completion"};
                }
                const auto token = ensure_order(OrderTag::ended);
                if (!token) return {Decision::fail, Action::cleanup, {}, "duplicate bridge reply during post"};
                return {Decision::accept, Action::cleanup, *decoded, nullptr, *token};
            }
            default:
                mark_failed("invalid host bridge data");
                return {Decision::fail, Action::message, {}, "invalid host bridge data"};
        }
    }

    // Rechecks all invariants after the reentrant owner authorization callback returns.
    Decision commit_incoming(const IncomingPlan& plan, Time now_unix_ms) {
        if (plan.decision != Decision::accept || failed_ || !loaded_) {
            release_in_flight_order(plan.order_token);
            return Decision::reject;
        }
        if (plan.message.is_ready()) {
            if (phase_ != BridgePhase::initial || revoked_) return Decision::reject;
            phase_ = BridgePhase::waiting;
            return Decision::accept;
        }
        if (run_.empty() || plan.message.run() != run_ || phase_ == BridgePhase::ended) {
            release_in_flight_order(plan.order_token);
            return Decision::reject;
        }
        if (plan.message.proof) {
            switch (plan.message.proof->kind) {
                case ProofKind::manifest: {
                    if (!begin_written_ || evidence_ != EvidencePhase::none || grant_seen_ || !observe_time(now_unix_ms)
                        || !is_active_order(plan.order_token, OrderTag::proof_manifest)) {
                        release_in_flight_order(plan.order_token);
                        return Decision::reject;
                    }
                    const bool active_ok = active_sharing_allowed();
                    const bool pre_terminal_ok = allow_pre_terminal_manifest_
                        && revoked_ && phase_ == BridgePhase::stopping;
                    if (!active_ok && !pre_terminal_ok) {
                        release_in_flight_order(plan.order_token);
                        return Decision::reject;
                    }
                    evidence_ = EvidencePhase::manifest;
                    release_in_flight_order(plan.order_token);
                    return Decision::accept;
                }
                case ProofKind::stop:
                    if (!begin_written_ || evidence_ != EvidencePhase::manifest || !revoked_
                        || !is_active_order(plan.order_token, OrderTag::proof_stop)) {
                        release_in_flight_order(plan.order_token);
                        return Decision::reject;
                    }
                    evidence_ = EvidencePhase::stop;
                    release_in_flight_order(plan.order_token);
                    return Decision::accept;
                case ProofKind::ended:
                    if (!begin_written_ || (evidence_ != EvidencePhase::manifest && evidence_ != EvidencePhase::stop) || !revoked_
                        || has_pending_stop_evidence()
                        || !is_active_order(plan.order_token, OrderTag::proof_ended)) {
                        release_in_flight_order(plan.order_token);
                        return Decision::reject;
                    }
                    if (evidence_ == EvidencePhase::manifest) stop_evidence_lost_ = true;
                    evidence_ = EvidencePhase::ended;
                    release_in_flight_order(plan.order_token);
                    return Decision::accept;
                case ProofKind::painted:
                    if (!begin_written_ || !observe_time(now_unix_ms) || !active_sharing_allowed() || !manifest_seen()) {
                        return Decision::reject;
                    }
                    if (!frames_.consume(plan.message.proof->capture_grant, plan.message.proof->native_frame, now_unix_ms)) {
                        return Decision::reject;
                    }
                    first_paint_accepted_ = true;
                    return Decision::accept;
                default:
                    return Decision::reject;
            }
        }
        switch (plan.message.bridge->kind) {
            case Kind::prepared:
                if (phase_ != BridgePhase::preparing || revoked_
                    || !is_active_order(plan.order_token, OrderTag::prepared)) {
                    release_in_flight_order(plan.order_token);
                    return Decision::reject;
                }
                phase_ = BridgePhase::prepared;
                release_in_flight_order(plan.order_token);
                return Decision::accept;
            case Kind::grant: {
                if (!begin_written_ || !observe_time(now_unix_ms) || !active_sharing_allowed() || !manifest_seen()
                    || !can_accept_grant(*plan.message.bridge, now_unix_ms)) {
                    return Decision::reject;
                }
                const Time cutoff = std::min(begin_expires_at_unix_ms_, plan.message.bridge->numbers[2]);
                current_grant_ = ActiveGrant{
                    plan.message.bridge->numbers[0],
                    plan.message.bridge->numbers[1],
                    cutoff,
                };
                grant_seen_ = true;
                return Decision::accept;
            }
            case Kind::frame: {
                if (!begin_written_ || !observe_time(now_unix_ms) || !active_sharing_allowed() || !manifest_seen()
                    || !can_accept_frame(*plan.message.bridge, now_unix_ms)) {
                    return Decision::reject;
                }
                pending_demand_ = FrameDemand{
                    plan.message.bridge->numbers[0],
                    plan.message.bridge->numbers[1],
                    current_grant_->not_after_unix_ms,
                };
                last_demand_frame_id_ = plan.message.bridge->numbers[1];
                return Decision::accept;
            }
            case Kind::input:
                if (!begin_written_ || !observe_time(now_unix_ms) || !active_sharing_allowed()
                    || !manifest_seen() || !first_paint_accepted_) {
                    return Decision::reject;
                }
                return Decision::accept;
            case Kind::released:
                if (!buffer_open_ || !pending_frame_ || !pending_frame_->issued
                    || pending_frame_->native_frame != plan.message.bridge->numbers[0]
                    || release_seen_ || !slot_.release(plan.message.bridge->numbers[0])) {
                    mark_failed("unexpected buffer release");
                    return Decision::fail;
                }
                release_seen_ = true;
                if (pixel_posting_) {
                    sync_release_ = SyncReleaseTag{
                        pending_frame_->run,
                        pending_frame_->capture_grant,
                        pending_frame_->native_frame,
                        forced_close_during_post_ || failed_,
                    };
                }
                return Decision::accept;
            case Kind::drain:
                if ((!begin_written_ && !stop_written_) || !revoked_ || phase_ != BridgePhase::stopping || !drain_.empty()
                    || plan.message.bridge->fields[0] == run_ || plan.message.bridge->fields[0] == attempt_
                    || !is_active_order(plan.order_token, OrderTag::drain)) {
                    release_in_flight_order(plan.order_token);
                    return Decision::reject;
                }
                drain_ = std::string(plan.message.bridge->fields[0]);
                peer_drain_accepted_ = !stop_written_;
                release_in_flight_order(plan.order_token);
                return Decision::accept;
            case Kind::ended:
                if (phase_ != BridgePhase::drained || !slot_.drained() || buffer_open_ || pending_frame_ || uncertain_post_
                    || !is_active_order(plan.order_token, OrderTag::ended)) {
                    release_in_flight_order(plan.order_token);
                    return Decision::reject;
                }
                phase_ = BridgePhase::ended;
                bridge_ended_ = true;
                if (plan.message.bridge->numbers[0] == 0) end_uncertain_ = true;
                release_in_flight_order(plan.order_token);
                return Decision::accept;
            default:
                return Decision::reject;
        }
    }

private:
    struct ActiveGrant {
        Time sequence = 0;
        Time elapsed = 0;
        Time not_after_unix_ms = 0;
    };

    struct FrameDemand {
        Time capture_grant = 0;
        Time frame_id = 0;
        Time grant_not_after_unix_ms = 0;
    };

    struct PendingFrame {
        std::string run;
        Time capture_grant = 0;
        Time native_frame = 0;
        Time not_after_unix_ms = 0;
        bool issued = false;
        bool post_succeeded = false;
        bool close_notified = false;
    };

    struct SyncReleaseTag {
        std::string run;
        Time capture_grant = 0;
        Time frame_id = 0;
        bool invalidated = false;
    };

    struct InFlightOrder {
        std::uint64_t token = 0;
        OrderTag tag = OrderTag::prepared;
    };

    bool current_grant_live(Time now_unix_ms) const {
        return current_grant_ && FrameMetadataWindow::live_time(now_unix_ms)
            && now_unix_ms < current_grant_->not_after_unix_ms;
    }

    bool can_accept_grant(const tunnel_web::Message& m, Time now_unix_ms) const {
        const Time sequence = m.numbers[0];
        const Time elapsed = m.numbers[1];
        const Time until_unix_ms = m.numbers[2];
        const Time expected_sequence = current_grant_ ? current_grant_->sequence + 1 : 1;
        if (sequence != expected_sequence) return false;
        if (current_grant_) {
            if (!current_grant_live(now_unix_ms) || elapsed < current_grant_->elapsed) return false;
        }
        const Time cutoff = std::min(begin_expires_at_unix_ms_, until_unix_ms);
        return FrameMetadataWindow::live_time(now_unix_ms) && now_unix_ms < cutoff;
    }

    bool can_accept_frame(const tunnel_web::Message& m, Time now_unix_ms) const {
        if (posting_ || pixel_posting_ || pending_demand_ || buffer_open_ || pending_frame_) return false;
        if (!current_grant_live(now_unix_ms)) return false;
        const Time capture_grant = m.numbers[0];
        const Time frame_id = m.numbers[1];
        return capture_grant == current_grant_->sequence && frame_id > last_demand_frame_id_;
    }

    bool can_defer_during_idle(OrderTag slot, const IncomingMessage& message) const {
        switch (slot) {
            case OrderTag::drain:
                return begin_written_ && drain_.empty() && phase_ != BridgePhase::drained
                    && message.bridge && message.bridge->fields[0] != run_ && message.bridge->fields[0] != attempt_;
            case OrderTag::proof_stop:
                return begin_written_ && evidence_ == EvidencePhase::manifest;
            case OrderTag::proof_ended:
                return begin_written_ && (evidence_ == EvidencePhase::manifest || evidence_ == EvidencePhase::stop);
            default:
                return false;
        }
    }

    void enqueue_buffer_close(BufferCloseNotice notice) {
        if (!pending_close_notice_) {
            pending_close_notice_ = std::move(notice);
        }
    }

    void settle_open_buffer_uncertain() {
        if (!pending_frame_) return;
        if (pixel_posting_) {
            if (pending_frame_->issued) {
                forced_close_during_post_ = true;
                if (sync_release_) sync_release_->invalidated = true;
            }
            return;
        }
        buffer_open_ = false;
        release_seen_ = false;
        sync_release_.reset();
        forced_close_during_post_ = false;
        const auto pending = std::exchange(pending_frame_, std::nullopt);
        if (pending->issued && !pending->close_notified) {
            enqueue_buffer_close(BufferCloseNotice{
                pending->run, pending->capture_grant, pending->native_frame,
                BufferCloseDisposition::failed_or_uncertain});
        }
    }

    bool active_sharing_allowed() const {
        return !failed_ && phase_ == BridgePhase::active && !revoked_
            && !terminal_intent_latched_ && !has_pending_terminal();
    }

    bool is_active_order(std::uint64_t token, OrderTag tag) const {
        return token != 0 && in_flight_ && in_flight_->token == token && in_flight_->tag == tag;
    }

    bool manifest_pending_valid() const {
        const bool pending_manifest = (in_flight_ && in_flight_->tag == OrderTag::proof_manifest)
            || deferred_.has_tag(OrderTag::proof_manifest);
        if (!pending_manifest) return false;
        if (!revoked_ && phase_ == BridgePhase::active) return true;
        return allow_pre_terminal_manifest_ && revoked_ && phase_ == BridgePhase::stopping;
    }

    void revoke_for_peer_terminal() {
        const bool preserve_manifest = manifest_pending_valid();
        revoke();
        allow_pre_terminal_manifest_ = preserve_manifest;
    }

    bool can_defer_direct(OrderTag slot, const IncomingMessage& message) const {
        switch (slot) {
            case OrderTag::prepared:
            case OrderTag::proof_manifest:
                return false;
            case OrderTag::drain:
                return (begin_written_ || stop_written_) && drain_.empty() && phase_ != BridgePhase::drained
                    && message.bridge && message.bridge->fields[0] != run_ && message.bridge->fields[0] != attempt_;
            case OrderTag::proof_stop:
                return begin_written_ && (evidence_ == EvidencePhase::manifest
                    || (evidence_ == EvidencePhase::none && manifest_pending_valid()));
            case OrderTag::proof_ended:
                return begin_written_ && (evidence_ == EvidencePhase::manifest || evidence_ == EvidencePhase::stop
                    || (evidence_ == EvidencePhase::none && manifest_pending_valid()));
            case OrderTag::ended:
                return phase_ == BridgePhase::drained && slot_.drained() && !buffer_open_
                    && !pending_frame_ && !uncertain_post_;
        }
        return false;
    }

    bool can_start_direct(OrderTag slot, const IncomingMessage& message, Time now_unix_ms) const {
        switch (slot) {
            case OrderTag::prepared:
                return !revoked_ && phase_ == BridgePhase::preparing;
            case OrderTag::proof_manifest:
                return begin_written_ && evidence_ == EvidencePhase::none && !grant_seen_
                    && !revoked_ && phase_ == BridgePhase::active && !run_expired(now_unix_ms);
            case OrderTag::drain:
                return (begin_written_ || stop_written_) && drain_.empty() && phase_ != BridgePhase::drained
                    && message.bridge && message.bridge->fields[0] != run_ && message.bridge->fields[0] != attempt_;
            case OrderTag::proof_stop:
                return begin_written_ && evidence_ == EvidencePhase::manifest;
            case OrderTag::proof_ended:
                return begin_written_ && (evidence_ == EvidencePhase::manifest || evidence_ == EvidencePhase::stop);
            case OrderTag::ended:
                return phase_ == BridgePhase::drained && slot_.drained() && !buffer_open_
                    && !pending_frame_ && !uncertain_post_;
        }
        return false;
    }

    void release_in_flight_order(std::uint64_t token) {
        if (token != 0 && in_flight_ && in_flight_->token == token) {
            if (in_flight_->tag == OrderTag::proof_manifest) allow_pre_terminal_manifest_ = false;
            in_flight_.reset();
        }
    }

    void clear_active_paint_state() {
        frames_.clear();
        first_paint_accepted_ = false;
    }

    const Manifest manifest_;
    const std::string attempt_;
    FrameSlot slot_;
    FrameMetadataWindow frames_;
    DeferredReplies deferred_;
    BridgePhase phase_ = BridgePhase::initial;
    EvidencePhase evidence_ = EvidencePhase::none;
    std::optional<OutgoingKind> posting_;
    std::optional<ActiveGrant> current_grant_;
    std::optional<FrameDemand> pending_demand_;
    std::optional<PendingFrame> pending_frame_;
    std::optional<SyncReleaseTag> sync_release_;
    std::optional<BufferCloseNotice> pending_close_notice_;
    std::optional<InFlightOrder> in_flight_;
    std::string run_;
    std::string drain_;
    Time begin_expires_at_unix_ms_ = 0;
    Time last_demand_frame_id_ = 0;
    std::uint64_t next_order_token_ = 0;
    const char* failure_reason_ = nullptr;
    bool ready_early_ = false;
    bool loaded_ = false;
    bool begin_written_ = false;
    bool grant_seen_ = false;
    bool first_paint_accepted_ = false;
    bool revoked_ = false;
    bool terminal_intent_latched_ = false;
    bool allow_pre_terminal_manifest_ = false;
    bool stop_written_ = false;
    bool peer_drain_accepted_ = false;
    bool stop_evidence_lost_ = false;
    bool bridge_ended_ = false;
    bool end_uncertain_ = false;
    bool uncertain_post_ = false;
    bool buffer_open_ = false;
    bool release_seen_ = false;
    bool pixel_posting_ = false;
    bool forced_close_during_post_ = false;
    bool failed_ = false;
};

inline void ProofState::OrderLease::release() {
    if (state_ && token_) state_->release_in_flight_order(token_);
    state_ = nullptr;
    token_ = 0;
}

} // namespace frontera::staff_web
