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

    static bool should_defer_for_post(Kind posting, OrderTag slot) {
        switch (posting) {
            case Kind::prepare:
                return slot == OrderTag::prepared;
            case Kind::begin:
                return slot == OrderTag::proof_manifest || slot == OrderTag::drain
                    || slot == OrderTag::proof_stop || slot == OrderTag::proof_ended;
            case Kind::stop:
                return slot == OrderTag::drain || slot == OrderTag::proof_stop || slot == OrderTag::proof_ended;
            case Kind::drained:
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

    void revoke() {
        revoked_ = true;
        allow_pre_terminal_manifest_ = false;
        clear_active_paint_state();
        if (phase_ != BridgePhase::drained && phase_ != BridgePhase::ended) phase_ = BridgePhase::stopping;
    }

    void on_close() {
        revoke();
        deferred_.clear();
        in_flight_.reset();
    }

    void mark_failed(const char* reason) {
        revoke();
        failed_ = true;
        end_uncertain_ = true;
        if (!failure_reason_) failure_reason_ = reason;
        deferred_.clear();
        in_flight_.reset();
        pending_frame_.reset();
    }

    std::optional<Action> outgoing_action(const tunnel_web::Message& m, Time now_unix_ms) const {
        if (failed_ || uncertain_post_ || posting_ || pixel_posting_) return std::nullopt;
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

    bool outgoing_result(Kind kind) const {
        if (failed_) return false;
        return kind == Kind::stop || kind == Kind::drained || (!revoked_ && !terminal_intent_latched_);
    }

    bool begin_outgoing_post(Kind kind) {
        if (failed_ || uncertain_post_ || posting_ || pixel_posting_) return false;
        if (kind != Kind::prepare && kind != Kind::begin && kind != Kind::stop && kind != Kind::drained) return false;
        if (kind == Kind::drained && has_pending_stop_evidence()) return false;
        posting_ = kind;
        return true;
    }

    bool finish_outgoing_post(const tunnel_web::Message& m, bool com_succeeded, Time now_unix_ms) {
        if (posting_ != m.kind) {
            mark_failed("mismatched outgoing post");
            return false;
        }
        posting_.reset();
        if (!com_succeeded || failed_) {
            uncertain_post_ = true;
            mark_failed("native bridge write");
            return false;
        }
        if (m.kind == Kind::prepare) {
            if (!revoked_) {
                run_ = m.run;
                phase_ = BridgePhase::preparing;
            } else {
                deferred_.clear();
            }
        } else if (m.kind == Kind::begin) {
            begin_written_ = true;
            begin_expires_at_unix_ms_ = m.numbers[0];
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
        } else if (m.kind == Kind::stop) {
            stop_written_ = true;
        } else if (m.kind == Kind::drained) {
            phase_ = BridgePhase::drained;
        }
        return outgoing_result(m.kind);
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
            const bool post_run_ok = (*posting_ == Kind::prepare) || run_matches;
            if (post_run_ok && DeferredReplies::should_defer_for_post(*posting_, *slot)) {
                const auto in_flight_tag = in_flight_ ? std::optional<OrderTag>{in_flight_->tag} : std::nullopt;
                if (deferred_.enqueue(*slot, wire, in_flight_tag) == DeferResult::deferred) {
                    if (*posting_ == Kind::begin && is_terminal_order_tag(*slot)) terminal_intent_latched_ = true;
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
        if (!active_sharing_allowed() || !manifest_seen() || !grant_seen_) {
            return std::nullopt;
        }
        if (!observe_time(now_unix_ms)) return std::nullopt;
        const auto message = decode(wire, Sender::native, manifest_);
        if (!message || message->kind != Kind::pixels || message->run != run_) return std::nullopt;
        const auto bytes = rgba_bytes(message->numbers[2], message->numbers[3]);
        if (!bytes || rgba_size != *bytes) return std::nullopt;
        if (!FrameMetadataWindow::live_time(now_unix_ms) || now_unix_ms >= message->numbers[4]) return std::nullopt;
        if (!slot_.stage(message->numbers[1])) return std::nullopt;
        pixel_posting_ = true;
        pending_frame_ = PendingFrame{message->numbers[0], message->numbers[1], message->numbers[4], false};
        return *bytes;
    }

    void abort_staged_pixels() {
        slot_.abort_stage();
        pending_frame_.reset();
        pixel_posting_ = false;
    }

    bool staged_pixels_live(Time now_unix_ms) {
        if (failed_ || uncertain_post_ || posting_ || !pixel_posting_ || !active_sharing_allowed()
            || !manifest_seen() || !grant_seen_ || !pending_frame_) {
            return false;
        }
        if (!observe_time(now_unix_ms)) return false;
        return FrameMetadataWindow::live_time(now_unix_ms) && now_unix_ms < pending_frame_->not_after_unix_ms;
    }

    bool issue_staged_pixels(Time now_unix_ms) {
        if (!staged_pixels_live(now_unix_ms)) return false;
        if (!slot_.issue()) return false;
        buffer_open_ = true;
        release_seen_ = false;
        return true;
    }

    void finish_pixels_post(bool posted, Time now_unix_ms) {
        pixel_posting_ = false;
        if (posted && pending_frame_) pending_frame_->post_succeeded = true;
        slot_.returned(posted);
        if (!posted) {
            uncertain_post_ = true;
            end_uncertain_ = true;
            revoke();
            return;
        }
        observe_time(now_unix_ms);
    }

    bool try_close_released_buffer() { return slot_.close_released(); }

    bool complete_buffer_close(bool close_succeeded, Time now_unix_ms) {
        buffer_open_ = false;
        release_seen_ = false;
        const auto pending = std::exchange(pending_frame_, std::nullopt);
        if (!close_succeeded) {
            mark_failed("released buffer close");
            return false;
        }
        if (pending && pending->post_succeeded && !uncertain_post_ && active_sharing_allowed()
            && manifest_seen() && observe_time(now_unix_ms)) {
            frames_.record(FrameMetadata{pending->capture_grant, pending->native_frame, pending->not_after_unix_ms}, now_unix_ms);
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
                const bool post_run_ok = (*posting_ == Kind::prepare) || run_matches;
                if (post_run_ok && DeferredReplies::should_defer_for_post(*posting_, *slot)) {
                    const auto in_flight_tag = in_flight_ ? std::optional<OrderTag>{in_flight_->tag} : std::nullopt;
                    if (deferred_.enqueue(*slot, wire, in_flight_tag) == DeferResult::deferred) {
                        if (*posting_ == Kind::begin && is_terminal_order_tag(*slot)) terminal_intent_latched_ = true;
                        return {Decision::defer};
                    }
                    mark_failed("duplicate bridge reply during post");
                    return {Decision::fail, Action::message, {}, "duplicate bridge reply during post"};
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
                if (!grant_seen_) return {};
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
                if (!buffer_open_ || !pending_frame_ || pending_frame_->native_frame != decoded->bridge->numbers[0]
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
            case Kind::grant:
                if (!begin_written_ || !observe_time(now_unix_ms) || !active_sharing_allowed() || !manifest_seen()) {
                    return Decision::reject;
                }
                grant_seen_ = true;
                return Decision::accept;
            case Kind::frame:
                if (!begin_written_ || !observe_time(now_unix_ms) || !active_sharing_allowed()
                    || !manifest_seen() || !grant_seen_) {
                    return Decision::reject;
                }
                return Decision::accept;
            case Kind::input:
                if (!begin_written_ || !observe_time(now_unix_ms) || !active_sharing_allowed()
                    || !manifest_seen() || !first_paint_accepted_) {
                    return Decision::reject;
                }
                return Decision::accept;
            case Kind::released:
                if (!slot_.release(plan.message.bridge->numbers[0])) {
                    mark_failed("unexpected buffer release");
                    return Decision::fail;
                }
                release_seen_ = true;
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
    struct PendingFrame {
        Time capture_grant = 0;
        Time native_frame = 0;
        Time not_after_unix_ms = 0;
        bool post_succeeded = false;
    };

    struct InFlightOrder {
        std::uint64_t token = 0;
        OrderTag tag = OrderTag::prepared;
    };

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
    std::optional<Kind> posting_;
    std::optional<PendingFrame> pending_frame_;
    std::optional<InFlightOrder> in_flight_;
    std::string run_;
    std::string drain_;
    Time begin_expires_at_unix_ms_ = 0;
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
    bool failed_ = false;
};

inline void ProofState::OrderLease::release() {
    if (state_ && token_) state_->release_in_flight_order(token_);
    state_ = nullptr;
    token_ = 0;
}

} // namespace frontera::staff_web
