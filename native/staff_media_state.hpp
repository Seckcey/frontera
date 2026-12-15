#pragma once

#include "staff_media_protocol.hpp"

#include <algorithm>
#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace frontera::staff_media {

inline constexpr std::size_t max_frame_metadata = 32;
inline constexpr std::size_t max_early_frames = 1;
inline constexpr Time max_drain_ms = tunnel_web::drain_ms;

// Aligned with frontera::staff_web::Action for later STA surface integration.
enum class Action {
    startup,
    message,
    prepare,
    begin,
    pixels,
    idle,
    control_socket,
    media_socket,
    stop,
    drained,
    cleanup,
};

// Aligned with frontera::staff_web::Decision.
enum class Decision { accept, defer, reject, fail };

// Lifecycle: WAIT -> PREPARED -> STAGE -> BEGUN-committed -> ACTIVE pending
// -> exact grant-approved -> irrevocably revoked/draining -> drained -> ended.
enum class MediaPhase {
    waiting,
    prepared,
    staged,
    begun_committed,
    active_pending,
    active_granted,
    draining,
    drained,
    ended,
};

enum class OutgoingPost { begin, pixels, idle, stop, drained };

enum class FrameStage {
    requested,
    capturing,
    posting_pixels,
    posted_pixels,
    closing_unposted,
    posting_idle,
};

enum class StopReason {
    none,
    local_stop,
    service_revoke,
    peer_drain,
    consent_lost,
    desktop_lost,
    stop_not_visible,
    deadline_expired,
    clock_fault,
    binding_mismatch,
    protocol_fault,
    post_failed,
    cleanup_failed,
};

// Aligned with frontera::staff_web::Page without Win32/COM dependencies.
struct Page {
    std::uint64_t generation = 0;
    bool completed = false;

    bool operator==(const Page&) const = default;
};

struct Binding {
    std::uint64_t generation = 0;
    std::string connection;
    std::string attempt;

    bool operator==(const Binding&) const = default;
};

// Fresh local STA observation supplied at every use.
// Clocks come from pure QPC/UTC samples (see make_receipt_clocks in staff_media_protocol.hpp).
struct LocalObservation {
    Clocks now{};
    Page page{};
    std::string_view connection{};
    std::string_view attempt{};
    bool consent_authenticated = false;
    bool desktop_ready = false;
    bool stop_visible = false;
};

struct IdleMessage {
    std::string_view run{};
    Time grant_sequence = 0;
    Time frame_id = 0;

    bool operator==(const IdleMessage&) const = default;
};

struct FrameMetadata {
    Time capture_grant = 0;
    Time native_frame = 0;
    Time not_after_mono = 0;
    Time not_after_unix_ms = 0;

    bool operator==(const FrameMetadata&) const = default;
};

struct PendingFrameInfo {
    Time grant_sequence = 0;
    Time frame_id = 0;
    Clocks original_cutoff{};
    FrameStage stage = FrameStage::requested;
    bool is_early = false;
    bool release_seen = false;
    bool post_succeeded = false;
    Time not_after_unix_ms = 0;
};

struct InputDispatch {
    std::uint64_t token = 0;
    Time grant_sequence = 0;
    Packet packet{};
};

struct ActivePostInfo {
    std::uint64_t token = 0;
    OutgoingPost kind = OutgoingPost::begin;
    Action action = Action::begin;
    std::string_view wire{};
    std::optional<Time> grant_sequence;
    std::optional<Time> frame_id;
    std::optional<Time> width;
    std::optional<Time> height;
    std::optional<std::size_t> rgba_bytes;
    std::optional<Clocks> frozen_cutoff;
    std::optional<Time> not_after_unix_ms;
};

struct ActivePostMeta {
    std::optional<Time> grant_sequence;
    std::optional<Time> frame_id;
    std::optional<Time> width;
    std::optional<Time> height;
    std::optional<std::size_t> rgba_bytes;
    std::optional<Clocks> frozen_cutoff;
    std::optional<Time> not_after_unix_ms;
};

// Independent stop, revocation, and cleanup facts.
struct StopFacts {
    bool revoked = false;
    bool local_stop_requested = false;
    bool service_revoked = false;
    bool peer_drain_received = false;
    bool peer_drain_initiated = false;
    bool stop_post_started = false;
    bool stop_post_succeeded = false;
    bool stop_post_failed = false;
    bool drained_post_started = false;
    bool drained_post_succeeded = false;
    bool drained_post_failed = false;
    bool bridge_ended = false;
    // Peer-reported H2 ENDED 1 observed alongside clean local drain; never a signed outcome.
    bool peer_reported_end_clean = false;
    bool end_uncertain = false;
    bool uncertain_post = false;
    bool cleanup_failed = false;
    bool browser_usable = true;
    StopReason first_reason = StopReason::none;
};

// Independent settlement facts required before DRAINED and reported in SETTLED.
struct SettlementFacts {
    bool work_settled = false;
    bool injection_settled = false;
    bool held_released = false;
    bool buffers_returned = false;
    bool posts_settled = false;

    bool all_settled() const {
        return work_settled && injection_settled && held_released && buffers_returned && posts_settled;
    }
};

// Production H2 decoder reusing tunnel_web::detail::decode_bridge with non-loopback endpoints.
inline std::optional<tunnel_web::Message> decode_production_h2(std::string_view wire, tunnel_web::Sender sender) {
    return tunnel_web::detail::decode_bridge(
        wire,
        sender,
        [](std::string_view target) {
            const auto ep = tunnel_foreground::parse_endpoint(target, "wss://");
            return ep.has_value() && ep->host != "127.0.0.1";
        },
        [](std::string_view viewer, std::string_view socket) {
            const auto viewer_ep = tunnel_foreground::parse_endpoint(viewer, "https://");
            const auto socket_ep = tunnel_foreground::parse_endpoint(socket, "wss://");
            return viewer_ep.has_value() && socket_ep.has_value()
                && viewer_ep->host != "127.0.0.1" && socket_ep->host != "127.0.0.1";
        });
}

// Pure decoder for canonical "H2 IDLE <run> <grant> <frame>".
inline std::optional<IdleMessage> decode_idle(std::string_view wire) {
    if (wire.empty() || wire.size() > tunnel_web::maximum_message) return std::nullopt;
    for (const char c : wire) {
        if (c < ' ' || c > '~') return std::nullopt;
    }
    std::array<std::string_view, 5> tokens{};
    std::size_t count = 0;
    std::string_view rest = wire;
    for (;;) {
        const auto space = rest.find(' ');
        if (count == tokens.size() || rest.empty() || space == 0) return std::nullopt;
        tokens[count++] = rest.substr(0, space);
        if (space == std::string_view::npos) break;
        rest.remove_prefix(space + 1);
    }
    if (count != 5 || tokens[0] != "H2" || tokens[1] != "IDLE") return std::nullopt;
    if (!valid_id(tokens[2])) return std::nullopt;
    const auto grant_seq = tunnel_web::wire_number(tokens[3], false);
    const auto frame_id = tunnel_web::wire_number(tokens[4], false);
    if (!grant_seq || !frame_id) return std::nullopt;
    return IdleMessage{tokens[2], *grant_seq, *frame_id};
}

// Pure encoder for canonical "H2 IDLE <run> <grant> <frame>".
inline std::optional<std::string> encode_idle(std::string_view run, Time grant_sequence, Time frame_id) {
    if (!valid_id(run) || grant_sequence < 1 || grant_sequence > max_wire_integer
        || frame_id < 1 || frame_id > max_wire_integer) {
        return std::nullopt;
    }
    std::string wire;
    wire.reserve(64);
    wire.append("H2 IDLE ");
    wire.append(run);
    wire.push_back(' ');
    if (!detail::append_wire_integer(wire, grant_sequence)) return std::nullopt;
    wire.push_back(' ');
    if (!detail::append_wire_integer(wire, frame_id)) return std::nullopt;
    return decode_idle(wire) ? std::optional<std::string>{std::move(wire)} : std::nullopt;
}

// Bounded live metadata window for frames that were fully posted, RELEASED, and Close-complete.
// Enforces both monotonic QPC and effective UTC cutoffs to prevent frame drift.
class FrameMetadataWindow {
public:
    static bool live_clock(Clocks now) {
        return now.mono >= 0 && now.unix_ms > 0 && now.unix_ms <= max_wire_integer;
    }

    static bool entry_live(const FrameMetadata& entry, Clocks now) {
        return live_clock(now)
            && entry.capture_grant > 0
            && entry.native_frame > 0
            && entry.not_after_mono > now.mono
            && entry.not_after_unix_ms > now.unix_ms
            && entry.not_after_unix_ms <= max_wire_integer;
    }

    void clear() { entries_.clear(); }

    void prune_expired(Clocks now) {
        if (!live_clock(now)) {
            entries_.clear();
            return;
        }
        std::erase_if(entries_, [now](const FrameMetadata& entry) {
            return now.mono >= entry.not_after_mono || now.unix_ms >= entry.not_after_unix_ms;
        });
    }

    bool record(FrameMetadata entry, Clocks now) {
        prune_expired(now);
        if (!entry_live(entry, now)) return false;
        if (!entries_.empty() && entry.native_frame <= entries_.back().native_frame) return false;
        while (entries_.size() >= max_frame_metadata) entries_.pop_front();
        entries_.push_back(entry);
        return true;
    }

    bool matches(Time capture_grant, Time native_frame, Clocks now) {
        prune_expired(now);
        return find(capture_grant, native_frame) != entries_.end();
    }

    bool consume(Time capture_grant, Time native_frame, Clocks now) {
        prune_expired(now);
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

// Pure STA-thread production helper media state machine.
// Does not perform Win32/COM calls, clock reads, or signature verification;
// all observations, service messages, H2 wires, and completion outcomes are supplied explicitly.
class MediaState {
public:
    explicit MediaState(Binding binding)
        : generation_(binding.generation),
          connection_(std::move(binding.connection)),
          attempt_(std::move(binding.attempt)) {
        if (generation_ == 0 || !valid_id(connection_) || !valid_id(attempt_)) {
            phase_ = MediaPhase::draining;
            facts_.revoked = true;
            facts_.cleanup_failed = true;
            facts_.browser_usable = false;
            facts_.first_reason = StopReason::binding_mismatch;
        }
    }

    MediaState(const MediaState&) = delete;
    MediaState& operator=(const MediaState&) = delete;

    MediaPhase phase() const { return phase_; }
    bool revoked() const { return facts_.revoked; }
    bool cleanup_failed() const { return facts_.cleanup_failed; }
    bool browser_usable() const { return facts_.browser_usable; }
    bool uncertain_post() const { return facts_.uncertain_post; }
    bool first_paint_accepted() const { return first_paint_accepted_; }
    bool begin_post_succeeded() const { return begin_post_succeeded_; }
    Time last_painted_grant() const { return last_painted_grant_; }
    Time last_painted_frame() const { return last_painted_frame_; }
    bool buffer_open() const { return buffer_open_; }
    bool has_active_post() const { return active_post_.has_value(); }
    std::optional<OutgoingPost> active_post() const {
        return active_post_ ? std::optional<OutgoingPost>{active_post_->kind} : std::nullopt;
    }
    std::optional<std::uint64_t> active_post_token() const {
        return active_post_ ? std::optional<std::uint64_t>{active_post_->token} : std::nullopt;
    }
    std::optional<std::string_view> active_post_wire() const {
        return active_post_ ? std::optional<std::string_view>{active_post_->wire} : std::nullopt;
    }
    std::optional<ActivePostInfo> active_post_info() const {
        if (!active_post_) return std::nullopt;
        return ActivePostInfo{
            active_post_->token,
            active_post_->kind,
            active_post_->action,
            active_post_->wire,
            active_post_->grant_sequence,
            active_post_->frame_id,
            active_post_->width,
            active_post_->height,
            active_post_->rgba_bytes,
            active_post_->frozen_cutoff,
            active_post_->not_after_unix_ms,
        };
    }
    std::optional<std::string_view> paired_begin_wire() const {
        return paired_begin_wire_ ? std::optional<std::string_view>{*paired_begin_wire_} : std::nullopt;
    }

    std::uint64_t generation() const { return generation_; }
    std::string_view connection() const { return connection_; }
    std::string_view attempt() const { return attempt_; }
    std::string_view run() const { return run_; }
    std::string_view begin_nonce() const { return scope_ ? std::string_view{scope_->begin_nonce} : std::string_view{}; }
    std::string_view drain_nonce() const { return drain_nonce_; }
    const std::optional<Scope>& scope() const { return scope_; }
    Time prepare_anchor_mono() const { return prepare_anchor_mono_; }

    const std::optional<ProjectedDeadlines>& latest_deadlines() const {
        static const std::optional<ProjectedDeadlines> empty_deadlines{};
        return validator_ ? validator_->latest() : empty_deadlines;
    }

    std::optional<PendingScope> pending_scope() const {
        if (run_.empty() || !valid_id(attempt_) || !valid_id(run_) || attempt_ == run_) return std::nullopt;
        return PendingScope{attempt_, run_};
    }

    bool has_provisional_begin_nonce() const {
        return !facts_.revoked && validator_ && validator_->has_provisional_begin_nonce();
    }

    bool foreground_begin_authenticated() const {
        return !facts_.revoked && validator_ && validator_->begin_confirmed() && paired_begin_wire_.has_value();
    }

    bool begun_committed() const {
        return !facts_.revoked && begun_committed_
            && phase_ != MediaPhase::waiting
            && phase_ != MediaPhase::prepared
            && phase_ != MediaPhase::staged;
    }

    bool begin_confirmed() const {
        return foreground_begin_authenticated() && begun_committed();
    }

    bool provisional_stage() const {
        return !facts_.revoked
            && phase_ == MediaPhase::staged
            && validator_
            && validator_->has_provisional_begin_nonce()
            && !validator_->begin_confirmed();
    }

    bool has_deferred_begin_grant() const { return deferred_begin_grant_.has_value(); }
    bool has_deferred_begin_frame() const { return deferred_begin_frame_.has_value(); }
    bool has_ready_deferred_grant() const { return ready_deferred_grant_.has_value(); }
    const std::optional<GrantMessage>& ready_deferred_grant() const { return ready_deferred_grant_; }
    std::optional<GrantMessage> take_deferred_grant() {
        return std::exchange(ready_deferred_grant_, std::nullopt);
    }

    std::optional<TransportDeadline> approved_grant() const {
        if (!approved_grant_) return std::nullopt;
        return TransportDeadline{approved_grant_->sequence, approved_grant_->until};
    }

    std::optional<TransportDeadline> pending_grant() const {
        if (!pending_grant_) return std::nullopt;
        return TransportDeadline{pending_grant_->sequence, pending_grant_->until};
    }

    std::optional<Time> approved_grant_sequence() const {
        return approved_grant_ ? std::optional<Time>{approved_grant_->sequence} : std::nullopt;
    }

    std::optional<Time> pending_grant_sequence() const {
        return pending_grant_ ? std::optional<Time>{pending_grant_->sequence} : std::nullopt;
    }

    bool has_pending_frame() const { return active_frame_.has_value() || early_frame_.has_value(); }
    bool has_active_frame() const { return active_frame_.has_value(); }
    bool has_early_frame() const { return early_frame_.has_value(); }

    std::optional<PendingFrameInfo> pending_frame_info() const {
        if (active_frame_) {
            return PendingFrameInfo{
                active_frame_->grant_sequence,
                active_frame_->frame_id,
                active_frame_->original_cutoff,
                active_frame_->stage,
                false,
                active_frame_->release_seen,
                active_frame_->post_succeeded,
                active_frame_->not_after_unix_ms,
            };
        }
        if (early_frame_) {
            return PendingFrameInfo{
                early_frame_->grant_sequence,
                early_frame_->frame_id,
                early_frame_->original_cutoff,
                FrameStage::requested,
                true,
                false,
                false,
                0,
            };
        }
        return std::nullopt;
    }

    bool buffer_ready_to_close() const {
        if (!buffer_open_ || !active_frame_ || active_post_.has_value()) return false;
        if (active_frame_->stage == FrameStage::closing_unposted) return true;
        return active_frame_->stage == FrameStage::posted_pixels && active_frame_->release_seen;
    }

    std::size_t frame_metadata_count() const { return frames_.size(); }
    std::uint64_t input_count() const { return input_count_; }
    const std::optional<Packet>& last_input() const { return last_input_; }
    const std::bitset<256>& held_keys() const { return held_keys_; }
    const std::bitset<3>& held_buttons() const { return held_buttons_; }
    bool has_held_input() const { return held_keys_.any() || held_buttons_.any(); }
    std::size_t in_flight_injection_count() const { return in_flight_injections_.size(); }
    std::size_t pending_work_count() const { return pending_work_tokens_.size(); }
    const StopFacts& stop_facts() const { return facts_; }

    bool needs_stop_post() const {
        return facts_.revoked
            && !run_.empty()
            && !facts_.stop_post_started
            && !facts_.peer_drain_initiated
            && drain_nonce_.empty()
            && facts_.browser_usable
            && phase_ != MediaPhase::drained
            && phase_ != MediaPhase::ended;
    }

    SettlementFacts settlement_facts() const {
        const bool frame_work_active = active_frame_.has_value()
            && (active_frame_->stage == FrameStage::requested
                || active_frame_->stage == FrameStage::capturing
                || active_frame_->stage == FrameStage::posting_idle);
        const bool frame_buffer_active = active_frame_.has_value()
            && (active_frame_->stage == FrameStage::posting_pixels
                || active_frame_->stage == FrameStage::posted_pixels
                || active_frame_->stage == FrameStage::closing_unposted);

        SettlementFacts result{};
        result.work_settled = !frame_work_active && !early_frame_.has_value() && pending_work_tokens_.empty();
        result.injection_settled = in_flight_injections_.empty();
        result.held_released = !has_held_input() && in_flight_injections_.empty();
        result.buffers_returned = !buffer_open_ && !frame_buffer_active && !buffer_fault_ && !uncertain_pixel_post_;
        result.posts_settled = !active_post_.has_value() && !facts_.uncertain_post
            && !facts_.stop_post_failed && !needs_stop_post();
        return result;
    }

    std::optional<SettledMessage> settled_message() const {
        if (!facts_.revoked || !scope_.has_value()) return std::nullopt;
        const auto facts = settlement_facts();
        return SettledMessage{
            *scope_,
            facts.work_settled && facts.injection_settled && facts.posts_settled && !facts_.cleanup_failed,
            facts.held_released,
            facts.buffers_returned,
        };
    }

    // Checked cutoff access: advances clock monotonicity and latches clock faults,
    // rollbacks, UTC jumps, and deadline expirations on the real validator and state.
    std::optional<Clocks> effective_cutoff(Clocks now) {
        if (facts_.revoked || !facts_.browser_usable) {
            if (!facts_.browser_usable && !facts_.revoked) {
                fault_cleanup(StopReason::cleanup_failed, fallback_clock());
            }
            return std::nullopt;
        }
        const auto projected_now = project_local_clock_const(now);
        if (!projected_now) {
            facts_.browser_usable = false;
            fault_cleanup(StopReason::clock_fault, fallback_clock());
            return std::nullopt;
        }
        last_raw_clock_ = now;
        effective_wall_ = *projected_now;
        frames_.prune_expired(*projected_now);

        if (!validator_ || validator_->last_snapshot() == 0) return std::nullopt;

        const bool prior_live = check_prior_deadlines_live(*projected_now);
        const auto current = compute_dual_cutoff(*projected_now);
        if (!prior_live || !current) {
            enter_revoked(StopReason::deadline_expired, *projected_now);
            return std::nullopt;
        }
        const auto tightened = prior_cutoff_
            ? intersect_dual_cutoff(*projected_now, *prior_cutoff_, *current)
            : current;
        if (!tightened) {
            enter_revoked(StopReason::deadline_expired, *projected_now);
            return std::nullopt;
        }
        prior_cutoff_ = *tightened;
        return *tightened;
    }

    std::optional<Clocks> frame_effective_cutoff(Clocks now) {
        const auto session_cutoff = effective_cutoff(now);
        if (!session_cutoff) return std::nullopt;
        if (!active_frame_ || !approved_grant_ || active_frame_->grant_sequence != approved_grant_->sequence) {
            return std::nullopt;
        }
        return intersect_dual_cutoff(*effective_wall_, active_frame_->original_cutoff, *session_cutoff);
    }

    bool can_begin_stop_post(const LocalObservation& obs) const {
        if (!needs_stop_post() || active_post_.has_value() || !obs.page.completed) return false;
        const auto effective_now = check_cleanup_observation_const(obs);
        return effective_now.has_value() && cleanup_live(*effective_now);
    }

    bool can_begin_drained_post(const LocalObservation& obs) const {
        if (phase_ != MediaPhase::draining
            || !facts_.revoked
            || !facts_.browser_usable
            || facts_.cleanup_failed
            || facts_.drained_post_started
            || drain_nonce_.empty()
            || (!facts_.stop_post_succeeded && !facts_.peer_drain_initiated)
            || active_post_.has_value()
            || !obs.page.completed) {
            return false;
        }
        const auto effective_now = check_cleanup_observation_const(obs);
        if (!effective_now || !cleanup_live(*effective_now)) return false;
        return settlement_facts().all_settled();
    }

    // Re-verifies bindings, clocks, consent, desktop, visible Stop, and all active deadlines.
    bool poll(const LocalObservation& obs) {
        return observe_sharing(obs).has_value();
    }

    bool sockets_allowed(const LocalObservation& obs) {
        if (!observe_sharing(obs)) return false;
        const bool begin_eligible = (active_post_ && active_post_->kind == OutgoingPost::begin)
            || begin_post_succeeded_;
        return begin_eligible
            && begun_committed_
            && (phase_ == MediaPhase::begun_committed
                || phase_ == MediaPhase::active_pending
                || phase_ == MediaPhase::active_granted);
    }

    // Preflight authorization check consistent with staff_web::Surface::Callbacks::authorize.
    // Rejects active_post_, open pixel buffers, and already-started STOP/DRAINED posts.
    bool authorize(Action action, const LocalObservation& obs) {
        switch (action) {
            case Action::startup: {
                const auto effective_now = observe_base(obs, false);
                if (!effective_now || facts_.revoked || !facts_.browser_usable || phase_ != MediaPhase::waiting) {
                    if (effective_now && !facts_.browser_usable && !facts_.revoked) {
                        fault_cleanup(StopReason::cleanup_failed, *effective_now);
                    }
                    return false;
                }
                if (!obs.consent_authenticated) {
                    enter_revoked(StopReason::consent_lost, *effective_now);
                    return false;
                }
                if (!obs.desktop_ready) {
                    enter_revoked(StopReason::desktop_lost, *effective_now);
                    return false;
                }
                if (!obs.stop_visible) {
                    enter_revoked(StopReason::stop_not_visible, *effective_now);
                    return false;
                }
                return true;
            }
            case Action::prepare:
                return observe_sharing(obs).has_value() && phase_ == MediaPhase::waiting && !active_post_.has_value();
            case Action::begin:
                return observe_sharing(obs).has_value()
                    && (phase_ == MediaPhase::begun_committed || phase_ == MediaPhase::active_pending)
                    && begun_committed_
                    && paired_begin_wire_.has_value()
                    && !begin_post_started_
                    && !begin_post_succeeded_
                    && !active_post_.has_value()
                    && !pending_grant_.has_value()
                    && !approved_grant_.has_value();
            case Action::pixels: {
                const auto effective_now = observe_sharing(obs);
                return effective_now.has_value()
                    && phase_ == MediaPhase::active_granted
                    && begin_post_succeeded_
                    && !active_post_.has_value()
                    && !buffer_open_
                    && approved_grant_.has_value()
                    && active_frame_.has_value()
                    && active_frame_->stage == FrameStage::capturing
                    && active_frame_->grant_sequence == approved_grant_->sequence
                    && compute_frame_cutoff(active_frame_->original_cutoff, *effective_now).has_value();
            }
            case Action::idle: {
                const auto effective_now = observe_sharing(obs);
                return effective_now.has_value()
                    && phase_ == MediaPhase::active_granted
                    && begin_post_succeeded_
                    && !active_post_.has_value()
                    && !buffer_open_
                    && approved_grant_.has_value()
                    && active_frame_.has_value()
                    && (active_frame_->stage == FrameStage::requested || active_frame_->stage == FrameStage::capturing)
                    && active_frame_->grant_sequence == approved_grant_->sequence
                    && compute_frame_cutoff(active_frame_->original_cutoff, *effective_now).has_value();
            }
            case Action::control_socket:
            case Action::media_socket:
                return sockets_allowed(obs);
            case Action::message:
                return observe_sharing(obs).has_value();
            case Action::stop:
                return observe_cleanup(obs).has_value() && can_begin_stop_post(obs);
            case Action::drained:
                return observe_cleanup(obs).has_value() && can_begin_drained_post(obs);
            case Action::cleanup:
                return observe_cleanup(obs).has_value() && facts_.browser_usable;
            default:
                return false;
        }
    }

    // Distinct current-post dispatch authorization check matching the owned post token,
    // exact Action, frozen wire (including frame metadata, dimensions, and cutoff),
    // fresh bindings/page/consent/grant/deadlines (including tightening), and for STOP/DRAINED
    // the original cleanup budget and exact run/drain binding while ignoring only the post's own active marker.
    bool authorize_active_post(
        std::uint64_t post_token,
        Action action,
        std::string_view wire,
        const LocalObservation& obs,
        const std::optional<ActivePostMeta>& expected_meta = std::nullopt) {
        const bool is_sharing_post =
            action == Action::begin || action == Action::pixels || action == Action::idle;
        const bool is_cleanup_post =
            action == Action::stop || action == Action::drained;
        if (!is_sharing_post && !is_cleanup_post) {
            observe_cleanup(obs);
            return false;
        }

        std::optional<Clocks> effective_now;
        if (is_sharing_post) {
            effective_now = observe_sharing(obs);
            if (!effective_now) return false;
        } else {
            effective_now = observe_cleanup(obs);
            if (!effective_now || !facts_.browser_usable || !obs.page.completed || !facts_.revoked) {
                return false;
            }
        }

        if (!active_post_.has_value()
            || post_token == 0
            || active_post_->token != post_token
            || active_post_->action != action
            || active_post_->wire != wire) {
            return false;
        }

        if (expected_meta.has_value()) {
            const auto& meta = *expected_meta;
            if (action == Action::begin || action == Action::stop || action == Action::drained) {
                if (meta.grant_sequence.has_value() || meta.frame_id.has_value()
                    || meta.width.has_value() || meta.height.has_value()
                    || meta.rgba_bytes.has_value() || meta.frozen_cutoff.has_value()
                    || meta.not_after_unix_ms.has_value()) {
                    return false;
                }
            } else if (action == Action::idle) {
                if (meta.width.has_value() || meta.height.has_value()
                    || meta.rgba_bytes.has_value() || meta.not_after_unix_ms.has_value()) {
                    return false;
                }
                if (meta.grant_sequence.has_value() && meta.grant_sequence != active_post_->grant_sequence) {
                    return false;
                }
                if (meta.frame_id.has_value() && meta.frame_id != active_post_->frame_id) {
                    return false;
                }
                if (meta.frozen_cutoff.has_value()
                    && (!active_post_->frozen_cutoff.has_value()
                        || !same_clocks(*meta.frozen_cutoff, *active_post_->frozen_cutoff))) {
                    return false;
                }
            } else if (action == Action::pixels) {
                if (meta.grant_sequence.has_value() && meta.grant_sequence != active_post_->grant_sequence) {
                    return false;
                }
                if (meta.frame_id.has_value() && meta.frame_id != active_post_->frame_id) {
                    return false;
                }
                if (meta.width.has_value() && meta.width != active_post_->width) {
                    return false;
                }
                if (meta.height.has_value() && meta.height != active_post_->height) {
                    return false;
                }
                if (meta.rgba_bytes.has_value() && meta.rgba_bytes != active_post_->rgba_bytes) {
                    return false;
                }
                if (meta.frozen_cutoff.has_value()
                    && (!active_post_->frozen_cutoff.has_value()
                        || !same_clocks(*meta.frozen_cutoff, *active_post_->frozen_cutoff))) {
                    return false;
                }
                if (meta.not_after_unix_ms.has_value()
                    && meta.not_after_unix_ms != active_post_->not_after_unix_ms) {
                    return false;
                }
            }
        }

        switch (action) {
            case Action::begin: {
                if (active_post_->kind != OutgoingPost::begin
                    || (phase_ != MediaPhase::begun_committed && phase_ != MediaPhase::active_pending)
                    || !begun_committed_
                    || !scope_.has_value()
                    || !validator_
                    || !validator_->begin_confirmed()
                    || !begin_post_started_
                    || begin_post_succeeded_
                    || buffer_open_
                    || pending_grant_.has_value()
                    || approved_grant_.has_value()
                    || !paired_begin_wire_.has_value()
                    || wire != *paired_begin_wire_
                    || active_post_->run != scope_->run) {
                    return false;
                }
                const auto decoded = decode_production_h2(wire, tunnel_web::Sender::native);
                return decoded.has_value()
                    && decoded->kind == tunnel_web::Kind::begin
                    && decoded->run == scope_->run
                    && decoded->fields[1] == scope_->attempt
                    && decoded->numbers[0] > effective_now->unix_ms
                    && (!begin_expires_at_unix_ms_.has_value()
                        || decoded->numbers[0] == *begin_expires_at_unix_ms_);
            }
            case Action::pixels: {
                if (active_post_->kind != OutgoingPost::pixels
                    || phase_ != MediaPhase::active_granted
                    || !begin_post_succeeded_
                    || !buffer_open_
                    || buffer_fault_
                    || uncertain_pixel_post_
                    || !approved_grant_.has_value()
                    || !active_frame_.has_value()
                    || active_frame_->stage != FrameStage::posting_pixels
                    || active_frame_->post_succeeded
                    || active_frame_->release_seen
                    || !active_post_->grant_sequence.has_value()
                    || *active_post_->grant_sequence != approved_grant_->sequence
                    || active_frame_->grant_sequence != approved_grant_->sequence
                    || !active_post_->frame_id.has_value()
                    || *active_post_->frame_id != active_frame_->frame_id
                    || !active_post_->width.has_value()
                    || !active_post_->height.has_value()
                    || !active_post_->rgba_bytes.has_value()
                    || !active_post_->frozen_cutoff.has_value()
                    || !active_post_->not_after_unix_ms.has_value()
                    || *active_post_->width != active_frame_->width
                    || *active_post_->height != active_frame_->height
                    || *active_post_->width < 1 || *active_post_->width > tunnel_web::maximum_width
                    || *active_post_->height < 1 || *active_post_->height > tunnel_web::maximum_height
                    || *active_post_->not_after_unix_ms != active_frame_->not_after_unix_ms
                    || run_.empty()
                    || active_post_->run != run_) {
                    return false;
                }
                const std::size_t expected_bytes =
                    static_cast<std::size_t>(*active_post_->width)
                    * static_cast<std::size_t>(*active_post_->height)
                    * std::size_t{4};
                if (*active_post_->rgba_bytes != expected_bytes || active_frame_->rgba_bytes != expected_bytes) {
                    return false;
                }
                const auto current_frame_cutoff = compute_frame_cutoff(active_frame_->original_cutoff, *effective_now);
                if (!current_frame_cutoff || !clock_before(*effective_now, *active_post_->frozen_cutoff)) {
                    return false;
                }
                if (*active_post_->not_after_unix_ms <= effective_now->unix_ms
                    || *active_post_->not_after_unix_ms > current_frame_cutoff->unix_ms) {
                    return false;
                }
                const auto decoded = decode_production_h2(wire, tunnel_web::Sender::native);
                return decoded.has_value()
                    && decoded->kind == tunnel_web::Kind::pixels
                    && decoded->run == run_
                    && decoded->numbers[0] == approved_grant_->sequence
                    && decoded->numbers[1] == active_frame_->frame_id
                    && decoded->numbers[2] == *active_post_->width
                    && decoded->numbers[3] == *active_post_->height
                    && decoded->numbers[4] == *active_post_->not_after_unix_ms;
            }
            case Action::idle: {
                if (active_post_->kind != OutgoingPost::idle
                    || phase_ != MediaPhase::active_granted
                    || !begin_post_succeeded_
                    || buffer_open_
                    || !approved_grant_.has_value()
                    || !active_frame_.has_value()
                    || active_frame_->stage != FrameStage::posting_idle
                    || !active_post_->grant_sequence.has_value()
                    || *active_post_->grant_sequence != approved_grant_->sequence
                    || active_frame_->grant_sequence != approved_grant_->sequence
                    || !active_post_->frame_id.has_value()
                    || *active_post_->frame_id != active_frame_->frame_id
                    || !active_post_->frozen_cutoff.has_value()
                    || run_.empty()
                    || active_post_->run != run_) {
                    return false;
                }
                const auto current_frame_cutoff = compute_frame_cutoff(active_frame_->original_cutoff, *effective_now);
                if (!current_frame_cutoff || !clock_before(*effective_now, *active_post_->frozen_cutoff)) {
                    return false;
                }
                const auto decoded = decode_idle(wire);
                return decoded.has_value()
                    && decoded->run == run_
                    && decoded->grant_sequence == approved_grant_->sequence
                    && decoded->frame_id == active_frame_->frame_id;
            }
            case Action::stop: {
                if (active_post_->kind != OutgoingPost::stop
                    || phase_ != MediaPhase::draining
                    || !facts_.stop_post_started
                    || facts_.stop_post_succeeded
                    || facts_.stop_post_failed
                    || facts_.peer_drain_initiated
                    || run_.empty()
                    || active_post_->run != run_
                    || !revoked_at_.has_value()
                    || !active_post_->cleanup_anchor.has_value()
                    || !same_clocks(*revoked_at_, *active_post_->cleanup_anchor)
                    || !cleanup_live(*effective_now)) {
                    return false;
                }
                const auto decoded = decode_production_h2(wire, tunnel_web::Sender::native);
                return decoded.has_value()
                    && decoded->kind == tunnel_web::Kind::stop
                    && decoded->run == run_;
            }
            case Action::drained: {
                if (active_post_->kind != OutgoingPost::drained
                    || phase_ != MediaPhase::draining
                    || facts_.cleanup_failed
                    || !facts_.drained_post_started
                    || facts_.drained_post_succeeded
                    || facts_.drained_post_failed
                    || (!facts_.stop_post_succeeded && !facts_.peer_drain_initiated)
                    || run_.empty()
                    || active_post_->run != run_
                    || drain_nonce_.empty()
                    || active_post_->drain_nonce != drain_nonce_
                    || !revoked_at_.has_value()
                    || !active_post_->cleanup_anchor.has_value()
                    || !same_clocks(*revoked_at_, *active_post_->cleanup_anchor)
                    || !cleanup_live(*effective_now)) {
                    return false;
                }
                if (!settlement_facts_ignoring_active_drained().all_settled()) {
                    return false;
                }
                const auto decoded = decode_production_h2(wire, tunnel_web::Sender::native);
                return decoded.has_value()
                    && decoded->kind == tunnel_web::Kind::drained
                    && decoded->run == run_
                    && decoded->fields[0] == drain_nonce_;
            }
            default:
                return false;
        }
    }

    bool authorize_active_pixels_post(
        std::uint64_t post_token,
        Time frame_id,
        Time width,
        Time height,
        std::size_t rgba_bytes,
        std::string_view wire,
        const LocalObservation& obs) {
        ActivePostMeta meta{};
        meta.frame_id = frame_id;
        meta.width = width;
        meta.height = height;
        meta.rgba_bytes = rgba_bytes;
        return authorize_active_post(post_token, Action::pixels, wire, obs, meta);
    }

    // WAIT -> PREPARED: binds PREPARE run and monotonic PREPARE anchor.
    bool accept_prepared(std::string_view run_nonce, Time prepare_anchor_mono, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now) return false;
        if (phase_ != MediaPhase::waiting || !valid_id(run_nonce) || run_nonce == attempt_
            || prepare_anchor_mono < 0 || prepare_anchor_mono > effective_now->mono) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return false;
        }
        run_ = std::string(run_nonce);
        prepare_anchor_mono_ = prepare_anchor_mono;
        phase_ = MediaPhase::prepared;
        return true;
    }

    // WAIT -> PREPARED directly from verified H2 PREPARED wire.
    bool accept_prepared_wire(std::string_view wire, Time prepare_anchor_mono, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now) return false;
        const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
        if (!decoded || decoded->kind != tunnel_web::Kind::prepared) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return false;
        }
        return accept_prepared(decoded->run, prepare_anchor_mono, obs);
    }

    // PREPARED -> provisional STAGE (and clipped STAGE refreshes prior to foreground BEGIN).
    // Every first STAGE (typed, variant, or wire) creates a PendingScope validator and requires
    // authenticated canonical N2 BEGIN + explicit local BEGUN commit before ACTIVE or H2 BEGIN.
    std::optional<ProjectedDeadlines> accept_service(const StageMessage& msg, const LocalObservation& obs) {
        return accept_stage_impl(msg, obs);
    }

    // PREPARED -> provisional STAGE (requires exact confirm_foreground_begin + commit_begun before ACTIVE).
    std::optional<ProjectedDeadlines> accept_pending_stage(const StageMessage& msg, const LocalObservation& obs) {
        return accept_stage_impl(msg, obs);
    }

    // PREPARED -> provisional STAGE (and provisional STAGE refreshes) from canonical FRONTERA-MEDIA-2 STAGE wire.
    std::optional<ProjectedDeadlines> accept_pending_stage_wire(
        std::string_view wire,
        const LocalObservation& obs) {
        const auto local_now = observe_base(obs, true);
        if (!local_now || facts_.revoked) return std::nullopt;
        if (!check_sharing_conditions(obs, *local_now)) return std::nullopt;

        if (phase_ != MediaPhase::prepared && phase_ != MediaPhase::staged) {
            enter_revoked(StopReason::protocol_fault, *local_now);
            return std::nullopt;
        }
        const auto decoded = decode_pending_stage(wire, attempt_, run_);
        if (!decoded) {
            enter_revoked(StopReason::protocol_fault, *local_now);
            return std::nullopt;
        }
        return accept_stage_impl(*decoded, obs);
    }

    // Authenticates the exact matching canonical foreground N2 BEGIN frame against the provisional
    // STAGE scope, validates production endpoints, preserves its expiry and exact paired H2 BEGIN
    // payload, and confirms the provisional scope on the real validator.
    // Remains in MediaPhase::staged until explicit successful commit_begun(true, obs).
    bool confirm_foreground_begin(std::string_view foreground_wire, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now) return false;
        if (phase_ != MediaPhase::staged
            || !scope_.has_value()
            || !validator_
            || validator_->last_snapshot() == 0
            || validator_->begin_confirmed()
            || paired_begin_wire_.has_value()
            || begun_committed_) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return false;
        }

        const auto expiry = parse_foreground_begin_expiry(foreground_wire, *scope_);
        const auto frame = tunnel_foreground::decode(foreground_wire);
        if (!expiry || !frame || frame->kind != tunnel_foreground::Kind::begin
            || frame->nonce != scope_->begin_nonce || frame->fields[1] != scope_->attempt) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return false;
        }

        std::string paired;
        paired.reserve(foreground_wire.size() + 16);
        paired.append("H2 BEGIN ");
        paired.append(run_);
        for (const auto field : frame->fields) {
            paired.push_back(' ');
            paired.append(field);
        }
        const auto decoded_h2 = decode_production_h2(paired, tunnel_web::Sender::native);
        if (!decoded_h2 || decoded_h2->kind != tunnel_web::Kind::begin
            || decoded_h2->run != run_
            || decoded_h2->fields[1] != scope_->attempt
            || decoded_h2->numbers[0] != *expiry) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return false;
        }

        if (!validator_->confirm_foreground_begin(foreground_wire, *effective_now)) {
            enter_revoked(StopReason::deadline_expired, *effective_now);
            return false;
        }

        hard_unix_ = hard_unix_ ? std::min(*hard_unix_, *expiry) : *expiry;
        const auto updated = compute_dual_cutoff(*effective_now);
        if (!updated) {
            enter_revoked(StopReason::deadline_expired, *effective_now);
            return false;
        }
        prior_cutoff_ = prior_cutoff_ ? earlier(*prior_cutoff_, *updated) : *updated;
        paired_begin_wire_ = std::move(paired);
        begin_expires_at_unix_ms_ = *expiry;
        return true;
    }

    // STAGE (with authenticated canonical N2 BEGIN) -> BEGUN-committed after explicit local N2 BEGUN commit.
    // Fails and revokes if no canonical N2 BEGIN was authenticated or if local BEGUN write failed.
    bool commit_begun(bool local_begun_committed, const LocalObservation& obs) {
        if (!local_begun_committed) {
            const auto effective_now = observe_cleanup(obs);
            enter_revoked(StopReason::post_failed, effective_now.value_or(fallback_clock()));
            return false;
        }
        const auto effective_now = observe_sharing(obs);
        if (!effective_now) return false;
        if (phase_ != MediaPhase::staged
            || !scope_.has_value()
            || !validator_
            || validator_->last_snapshot() == 0
            || !validator_->begin_confirmed()
            || !paired_begin_wire_.has_value()
            || begun_committed_) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return false;
        }
        if (!begin_expires_at_unix_ms_.has_value()
            || *begin_expires_at_unix_ms_ <= effective_now->unix_ms
            || *begin_expires_at_unix_ms_ > max_wire_integer) {
            enter_revoked(StopReason::deadline_expired, *effective_now);
            return false;
        }
        begun_committed_ = true;
        phase_ = MediaPhase::begun_committed;
        return true;
    }

    bool commit_begun(const LocalObservation& obs) {
        return commit_begun(true, obs);
    }

    // One-shot outgoing H2 BEGIN post bound to the exact paired payload derived from authenticated N2 BEGIN.
    std::optional<std::string> begin_begin_post(const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now) return std::nullopt;
        if (active_post_.has_value()
            || begin_post_started_
            || begin_post_succeeded_
            || !begun_committed_
            || !paired_begin_wire_.has_value()
            || !scope_.has_value()
            || !validator_
            || !validator_->begin_confirmed()
            || (phase_ != MediaPhase::begun_committed && phase_ != MediaPhase::active_pending)
            || pending_grant_.has_value()
            || approved_grant_.has_value()) {
            return std::nullopt;
        }
        const auto decoded = decode_production_h2(*paired_begin_wire_, tunnel_web::Sender::native);
        if (!decoded || decoded->kind != tunnel_web::Kind::begin
            || decoded->run != scope_->run
            || decoded->fields[1] != scope_->attempt
            || decoded->numbers[0] <= effective_now->unix_ms) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return std::nullopt;
        }
        begin_post_started_ = true;
        ActivePostRecord post{};
        post.token = ++next_token_;
        post.kind = OutgoingPost::begin;
        post.action = Action::begin;
        post.wire = *paired_begin_wire_;
        post.run = scope_->run;
        active_post_ = std::move(post);
        return active_post_->wire;
    }

    bool finish_begin_post(bool delivered, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!active_post_ || active_post_->kind != OutgoingPost::begin) {
            mark_post_protocol_fault(effective_now);
            return false;
        }
        active_post_.reset();
        if (!delivered || !effective_now) {
            clear_deferred_begin_replies();
            facts_.uncertain_post = true;
            mark_cleanup_failed_flag();
            enter_revoked(StopReason::post_failed, effective_now.value_or(fallback_clock()));
            return false;
        }
        begin_post_succeeded_ = true;
        if (facts_.revoked || !facts_.browser_usable) {
            clear_deferred_begin_replies();
            return false;
        }
        const auto live_now = observe_sharing(obs);
        if (!live_now) {
            clear_deferred_begin_replies();
            return false;
        }
        if (phase_ == MediaPhase::active_pending && !promote_deferred_begin_replies(*live_now)) {
            return false;
        }
        return true;
    }

    // BEGUN-committed -> ACTIVE pending -> exact grant-approved (and same-grant refreshes / renewals).
    std::optional<ProjectedDeadlines> accept_service(const ActiveMessage& msg, const LocalObservation& obs) {
        const auto local_now = observe_base(obs, true);
        if (!local_now || facts_.revoked) return std::nullopt;
        if (!check_sharing_conditions(obs, *local_now)) return std::nullopt;

        if ((phase_ != MediaPhase::begun_committed
                && phase_ != MediaPhase::active_pending
                && phase_ != MediaPhase::active_granted)
            || !scope_.has_value()
            || !validator_
            || !validator_->begin_confirmed()
            || !paired_begin_wire_.has_value()
            || !begun_committed_) {
            enter_revoked(StopReason::protocol_fault, *local_now);
            return std::nullopt;
        }
        if (msg.scope != *scope_) {
            enter_revoked(StopReason::binding_mismatch, *local_now);
            return std::nullopt;
        }

        const auto receipt_now = project_with_service_observed(*local_now, msg.observed);
        if (!receipt_now) {
            enter_revoked(StopReason::clock_fault, *local_now);
            return std::nullopt;
        }
        if (!check_prior_deadlines_live(*receipt_now)) {
            enter_revoked(StopReason::deadline_expired, *receipt_now);
            return std::nullopt;
        }

        // Enforce grant approval strictly via verified H2 -> pending -> exact service echo.
        bool approving_pending = false;
        bool refreshing_approved = false;
        if (msg.transport) {
            if (phase_ == MediaPhase::begun_committed) {
                // Must enter ACTIVE pending and receive verified H2 GRANT before any granted ACTIVE.
                enter_revoked(StopReason::protocol_fault, *receipt_now);
                return std::nullopt;
            }
            const auto& wire_grant = *msg.transport;
            if (pending_grant_ && wire_grant.grant_sequence == pending_grant_->sequence) {
                if (wire_grant.transport_unix > pending_grant_->wire_until_unix
                    || wire_grant.transport_ms > pending_grant_->ttl_ms) {
                    enter_revoked(StopReason::protocol_fault, *receipt_now);
                    return std::nullopt;
                }
                approving_pending = true;
            } else if (approved_grant_ && wire_grant.grant_sequence == approved_grant_->sequence) {
                if (wire_grant.transport_unix > approved_grant_->wire_until_unix
                    || wire_grant.transport_ms > approved_grant_->ttl_ms) {
                    enter_revoked(StopReason::protocol_fault, *receipt_now);
                    return std::nullopt;
                }
                refreshing_approved = true;
            } else {
                // Unsolicited, mismatched, or stale grant echo.
                enter_revoked(StopReason::protocol_fault, *receipt_now);
                return std::nullopt;
            }
        } else if (approved_grant_.has_value()) {
            // Cannot regress from granted ACTIVE back to pre-grant ACTIVE.
            enter_revoked(StopReason::protocol_fault, *receipt_now);
            return std::nullopt;
        }

        auto projected = validator_->accept(msg, *receipt_now);
        if (!projected) {
            enter_revoked(StopReason::deadline_expired, *receipt_now);
            return std::nullopt;
        }

        effective_wall_ = projected->effective_receipt;
        frames_.prune_expired(*effective_wall_);

        if (approving_pending) {
            if (!projected->transport) {
                enter_revoked(StopReason::protocol_fault, *effective_wall_);
                return std::nullopt;
            }
            const auto clipped = intersect_dual_cutoff(*effective_wall_, projected->transport->until, pending_grant_->until);
            if (!clipped) {
                enter_revoked(StopReason::deadline_expired, *effective_wall_);
                return std::nullopt;
            }
            approved_grant_ = GrantRecord{
                pending_grant_->sequence,
                pending_grant_->elapsed,
                pending_grant_->wire_until_unix,
                pending_grant_->ttl_ms,
                *clipped,
            };
            pending_grant_.reset();
            ready_deferred_grant_.reset();
            projected->transport = TransportDeadline{approved_grant_->sequence, approved_grant_->until};
            phase_ = MediaPhase::active_granted;
        } else if (refreshing_approved) {
            if (!projected->transport) {
                enter_revoked(StopReason::protocol_fault, *effective_wall_);
                return std::nullopt;
            }
            const auto clipped = intersect_dual_cutoff(*effective_wall_, projected->transport->until, approved_grant_->until);
            if (!clipped) {
                enter_revoked(StopReason::deadline_expired, *effective_wall_);
                return std::nullopt;
            }
            approved_grant_->until = *clipped;
            projected->transport = TransportDeadline{approved_grant_->sequence, approved_grant_->until};
            if (pending_grant_ && !clock_before(*effective_wall_, pending_grant_->until)) {
                enter_revoked(StopReason::deadline_expired, *effective_wall_);
                return std::nullopt;
            }
        } else {
            if (pending_grant_ && !clock_before(*effective_wall_, pending_grant_->until)) {
                enter_revoked(StopReason::deadline_expired, *effective_wall_);
                return std::nullopt;
            }
            phase_ = MediaPhase::active_pending;
        }

        const auto next_cutoff = compute_dual_cutoff(*effective_wall_);
        if (!next_cutoff) {
            enter_revoked(StopReason::deadline_expired, *effective_wall_);
            return std::nullopt;
        }
        prior_cutoff_ = *next_cutoff;
        if (approving_pending) {
            promote_early_frame_if_ready(*effective_wall_);
        } else if (!refreshing_approved && begin_post_succeeded_ && deferred_begin_grant_.has_value()) {
            if (!promote_deferred_begin_replies(*effective_wall_)) {
                return std::nullopt;
            }
        }
        return projected;
    }

    // Service REVOKE for the bound scope.
    bool accept_service(const RevokeMessage& msg, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!effective_now) return false;
        if (!valid_scope(msg.scope)) return false;
        if (scope_) {
            if (msg.scope != *scope_) return false;
            if (validator_) validator_->accept_revoke(msg);
        } else {
            if (msg.scope.attempt != attempt_) return false;
            if (!run_.empty() && msg.scope.run != run_) return false;
        }
        facts_.service_revoked = true;
        enter_revoked(StopReason::service_revoke, *effective_now);
        return true;
    }

    std::optional<ProjectedDeadlines> accept_service(const ServiceMessage& msg, const LocalObservation& obs) {
        if (const auto* stage = msg.as_stage()) return accept_service(*stage, obs);
        if (const auto* active = msg.as_active()) return accept_service(*active, obs);
        if (const auto* revoke_msg = msg.as_revoke()) {
            accept_service(*revoke_msg, obs);
        }
        return std::nullopt;
    }

    // Decodes and applies a canonical FRONTERA-MEDIA-2 service->helper wire line.
    // In PREPARED (before begin nonce is bound), accepts only provisional STAGE via decode_pending_stage.
    // Once a scope is bound, decodes STAGE, ACTIVE, or REVOKE against the exact bound scope.
    std::optional<ProjectedDeadlines> accept_service_wire(
        std::string_view wire,
        const LocalObservation& obs) {
        if (!scope_.has_value()) {
            if (facts_.revoked) {
                observe_cleanup(obs);
                return std::nullopt;
            }
            if (phase_ == MediaPhase::prepared) {
                return accept_pending_stage_wire(wire, obs);
            }
            const auto local_now = observe_base(obs, true);
            if (!local_now || facts_.revoked) return std::nullopt;
            if (!check_sharing_conditions(obs, *local_now)) return std::nullopt;
            enter_revoked(StopReason::protocol_fault, *local_now);
            return std::nullopt;
        }

        const auto decoded = decode_service_message(wire, *scope_);
        if (decoded) {
            return accept_service(*decoded, obs);
        }

        if (facts_.revoked) {
            observe_cleanup(obs);
            return std::nullopt;
        }
        const auto local_now = observe_base(obs, true);
        if (!local_now || facts_.revoked) return std::nullopt;
        if (!check_sharing_conditions(obs, *local_now)) return std::nullopt;
        enter_revoked(StopReason::protocol_fault, *local_now);
        return std::nullopt;
    }

    // Verifies incoming H2 GRANT, binds pending grant, and returns GrantMessage for service echo.
    // Requires successful exact H2 BEGIN post; valid reentrant grants during an active H2 BEGIN post
    // are validated and deferred until finish_begin_post succeeds (retrievable via take_deferred_grant()).
    std::optional<GrantMessage> accept_grant(std::string_view wire, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now) return std::nullopt;

        const bool during_begin_post = active_post_.has_value() && active_post_->kind == OutgoingPost::begin;
        if (during_begin_post) {
            if (!scope_.has_value()
                || !begun_committed_
                || (phase_ != MediaPhase::begun_committed && phase_ != MediaPhase::active_pending)
                || deferred_begin_grant_.has_value()
                || pending_grant_.has_value()
                || approved_grant_.has_value()) {
                enter_revoked(StopReason::protocol_fault, *effective_now);
                return std::nullopt;
            }
            auto parsed = parse_and_validate_grant(wire, *effective_now);
            if (!parsed) return std::nullopt;
            deferred_begin_grant_ = std::move(*parsed);
            return std::nullopt;
        }

        if (!begin_post_succeeded_
            || (phase_ != MediaPhase::active_pending && phase_ != MediaPhase::active_granted)
            || !scope_.has_value()
            || pending_grant_.has_value()
            || deferred_begin_grant_.has_value()) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return std::nullopt;
        }

        auto parsed = parse_and_validate_grant(wire, *effective_now);
        if (!parsed) return std::nullopt;

        pending_grant_ = parsed->record;
        const auto updated_cutoff = compute_dual_cutoff(*effective_now);
        if (!updated_cutoff) {
            pending_grant_.reset();
            enter_revoked(StopReason::deadline_expired, *effective_now);
            return std::nullopt;
        }
        prior_cutoff_ = prior_cutoff_ ? earlier(*prior_cutoff_, *updated_cutoff) : *updated_cutoff;
        return parsed->message;
    }

    // Accepts H2 FRAME <run> <grant> <frame>.
    // Requires successful exact H2 BEGIN post; valid reentrant early FRAME matching a deferred
    // reentrant H2 GRANT during an active H2 BEGIN post is deferred until finish_begin_post succeeds.
    // Freezes original dual cutoff and grant sequence; enforces one pending frame and bounded early FRAME.
    Decision accept_frame_request(std::string_view wire, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now) return Decision::reject;

        const bool during_begin_post = active_post_.has_value() && active_post_->kind == OutgoingPost::begin;
        if (during_begin_post) {
            if (!scope_.has_value()
                || !begun_committed_
                || (phase_ != MediaPhase::begun_committed && phase_ != MediaPhase::active_pending)) {
                enter_revoked(StopReason::protocol_fault, *effective_now);
                return Decision::fail;
            }
            const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
            if (!decoded || decoded->kind != tunnel_web::Kind::frame || decoded->run != scope_->run) {
                enter_revoked(StopReason::protocol_fault, *effective_now);
                return Decision::fail;
            }
            if (deferred_begin_frame_.has_value() || active_frame_.has_value() || early_frame_.has_value()) {
                return Decision::reject;
            }
            const Time grant_seq = decoded->numbers[0];
            const Time frame_id = decoded->numbers[1];
            if (frame_id != next_frame_id_) {
                return Decision::reject;
            }
            if (!deferred_begin_grant_ || grant_seq != deferred_begin_grant_->record.sequence) {
                return Decision::reject;
            }
            const auto frozen = compute_receipt_frame_cutoff(
                *effective_now, deferred_begin_grant_->record.until, true);
            if (!frozen) {
                enter_revoked(StopReason::deadline_expired, *effective_now);
                return Decision::fail;
            }
            deferred_begin_frame_ = EarlyFrame{grant_seq, frame_id, *frozen};
            return Decision::defer;
        }

        if (!begin_post_succeeded_
            || (phase_ != MediaPhase::active_pending && phase_ != MediaPhase::active_granted)
            || !scope_.has_value()) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return Decision::fail;
        }
        const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
        if (!decoded || decoded->kind != tunnel_web::Kind::frame || decoded->run != scope_->run) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return Decision::fail;
        }

        // Enforce one pending frame total (active or early) and bounded early FRAME (max 1).
        if (active_frame_.has_value() || early_frame_.has_value()) {
            return Decision::reject;
        }

        const Time grant_seq = decoded->numbers[0];
        const Time frame_id = decoded->numbers[1];
        if (frame_id != next_frame_id_) {
            return Decision::reject;
        }

        if (approved_grant_ && grant_seq == approved_grant_->sequence) {
            const auto frozen = compute_receipt_frame_cutoff(*effective_now, approved_grant_->until, true);
            if (!frozen) {
                enter_revoked(StopReason::deadline_expired, *effective_now);
                return Decision::fail;
            }
            active_frame_ = ActiveFrame{
                grant_seq,
                frame_id,
                *frozen,
                FrameStage::requested,
                false,
                false,
                0,
                0,
                0,
                0,
            };
            ++next_frame_id_;
            return Decision::accept;
        }

        if (pending_grant_ && grant_seq == pending_grant_->sequence) {
            const auto frozen = compute_receipt_frame_cutoff(
                *effective_now, pending_grant_->until, !approved_grant_.has_value());
            if (!frozen) {
                enter_revoked(StopReason::deadline_expired, *effective_now);
                return Decision::fail;
            }
            early_frame_ = EarlyFrame{grant_seq, frame_id, *frozen};
            ++next_frame_id_;
            return Decision::defer;
        }

        // Unknown, stale, or pre-grant FRAME without a matching approved or pending grant.
        return Decision::reject;
    }

    bool begin_frame_capture(Time frame_id, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now || phase_ != MediaPhase::active_granted || !begin_post_succeeded_
            || active_post_.has_value() || buffer_open_) {
            return false;
        }
        if (!approved_grant_ || !active_frame_ || active_frame_->frame_id != frame_id
            || active_frame_->stage != FrameStage::requested) {
            return false;
        }
        // No cross-grant pixels/capture.
        if (active_frame_->grant_sequence != approved_grant_->sequence) return false;
        if (!compute_frame_cutoff(active_frame_->original_cutoff, *effective_now)) return false;

        active_frame_->stage = FrameStage::capturing;
        return true;
    }

    bool can_copy_frame(Time frame_id, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now || phase_ != MediaPhase::active_granted || !begin_post_succeeded_
            || active_post_.has_value() || buffer_open_) {
            return false;
        }
        if (!approved_grant_ || !active_frame_ || active_frame_->frame_id != frame_id
            || active_frame_->stage != FrameStage::capturing) {
            return false;
        }
        if (active_frame_->grant_sequence != approved_grant_->sequence) return false;
        return compute_frame_cutoff(active_frame_->original_cutoff, *effective_now).has_value();
    }

    bool cancel_frame_capture(Time frame_id, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!active_frame_ || active_frame_->frame_id != frame_id
            || active_frame_->stage != FrameStage::capturing || buffer_open_) {
            return false;
        }
        active_frame_.reset();
        enter_revoked(StopReason::protocol_fault, effective_now.value_or(fallback_clock()));
        return true;
    }

    // Resolves a matching pending frame request on static DXGI idle without posting fake pixels.
    // Emits canonical "H2 IDLE <run> <grant> <frame>".
    std::optional<std::string> begin_idle_post(Time frame_id, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now || phase_ != MediaPhase::active_granted || !begin_post_succeeded_
            || active_post_.has_value() || buffer_open_) {
            return std::nullopt;
        }
        if (!approved_grant_ || !active_frame_ || active_frame_->frame_id != frame_id) return std::nullopt;
        if (active_frame_->stage != FrameStage::requested && active_frame_->stage != FrameStage::capturing) {
            return std::nullopt;
        }
        if (active_frame_->grant_sequence != approved_grant_->sequence) return std::nullopt;
        const auto final_cutoff = compute_frame_cutoff(active_frame_->original_cutoff, *effective_now);
        if (!final_cutoff) return std::nullopt;

        auto wire = encode_idle(run_, active_frame_->grant_sequence, frame_id);
        if (!wire) return std::nullopt;

        active_frame_->stage = FrameStage::posting_idle;
        ActivePostRecord post{};
        post.token = ++next_token_;
        post.kind = OutgoingPost::idle;
        post.action = Action::idle;
        post.wire = std::move(*wire);
        post.run = run_;
        post.grant_sequence = active_frame_->grant_sequence;
        post.frame_id = frame_id;
        post.frozen_cutoff = *final_cutoff;
        active_post_ = std::move(post);
        return active_post_->wire;
    }

    bool finish_idle_post(Time frame_id, bool delivered, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!active_post_ || active_post_->kind != OutgoingPost::idle || !active_frame_
            || active_frame_->frame_id != frame_id || active_frame_->stage != FrameStage::posting_idle) {
            mark_post_protocol_fault(effective_now);
            return false;
        }
        active_post_.reset();
        active_frame_.reset();
        if (!delivered || !effective_now || !facts_.browser_usable) {
            facts_.uncertain_post = true;
            mark_cleanup_failed_flag();
            enter_revoked(StopReason::post_failed, effective_now.value_or(fallback_clock()));
            return false;
        }
        // Static DXGI idle never records FrameMetadata and never unlocks input.
        if (!facts_.revoked) {
            observe_sharing(obs);
        }
        return true;
    }

    // Emits canonical "H2 PIXELS <run> <grant> <frame> <width> <height> <not_after_unix>".
    // Enforces no crossed writes, no cross-grant pixels, and frozen original dual cutoff.
    std::optional<std::string> begin_pixels_post(
        Time frame_id,
        Time width,
        Time height,
        std::size_t rgba_bytes,
        const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now || phase_ != MediaPhase::active_granted || !begin_post_succeeded_
            || active_post_.has_value() || buffer_open_) {
            return std::nullopt;
        }
        if (!approved_grant_ || !active_frame_ || active_frame_->frame_id != frame_id
            || active_frame_->stage != FrameStage::capturing) {
            return std::nullopt;
        }
        if (active_frame_->grant_sequence != approved_grant_->sequence) return std::nullopt;
        if (width < 1 || width > tunnel_web::maximum_width || height < 1 || height > tunnel_web::maximum_height) {
            return std::nullopt;
        }
        const std::size_t expected_bytes =
            static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * std::size_t{4};
        if (rgba_bytes != expected_bytes) return std::nullopt;

        const auto final_cutoff = compute_frame_cutoff(active_frame_->original_cutoff, *effective_now);
        if (!final_cutoff) return std::nullopt;
        const Time not_after_unix = final_cutoff->unix_ms;
        if (not_after_unix <= effective_now->unix_ms || not_after_unix > max_wire_integer) {
            return std::nullopt;
        }

        std::string tail;
        tail.reserve(96);
        if (!detail::append_wire_integer(tail, active_frame_->grant_sequence)) return std::nullopt;
        tail.push_back(' ');
        if (!detail::append_wire_integer(tail, frame_id)) return std::nullopt;
        tail.push_back(' ');
        if (!detail::append_wire_integer(tail, width)) return std::nullopt;
        tail.push_back(' ');
        if (!detail::append_wire_integer(tail, height)) return std::nullopt;
        tail.push_back(' ');
        if (!detail::append_wire_integer(tail, not_after_unix)) return std::nullopt;

        std::string wire = tunnel_web::encode(tunnel_web::Kind::pixels, tunnel_web::Sender::native, run_, tail);
        if (wire.empty()) return std::nullopt;

        const auto parsed = decode_production_h2(wire, tunnel_web::Sender::native);
        if (!parsed || parsed->kind != tunnel_web::Kind::pixels || parsed->run != run_
            || parsed->numbers[0] != active_frame_->grant_sequence || parsed->numbers[1] != frame_id
            || parsed->numbers[2] != width || parsed->numbers[3] != height
            || parsed->numbers[4] != not_after_unix) {
            return std::nullopt;
        }

        active_frame_->stage = FrameStage::posting_pixels;
        active_frame_->width = width;
        active_frame_->height = height;
        active_frame_->rgba_bytes = rgba_bytes;
        active_frame_->not_after_unix_ms = not_after_unix;
        active_frame_->release_seen = false;
        active_frame_->post_succeeded = false;
        ActivePostRecord post{};
        post.token = ++next_token_;
        post.kind = OutgoingPost::pixels;
        post.action = Action::pixels;
        post.wire = std::move(wire);
        post.run = run_;
        post.grant_sequence = active_frame_->grant_sequence;
        post.frame_id = frame_id;
        post.width = width;
        post.height = height;
        post.rgba_bytes = rgba_bytes;
        post.frozen_cutoff = *final_cutoff;
        post.not_after_unix_ms = not_after_unix;
        active_post_ = std::move(post);
        buffer_open_ = true;
        return active_post_->wire;
    }

    bool finish_pixels_post(Time frame_id, tunnel_web::PixelPost outcome, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!active_post_ || active_post_->kind != OutgoingPost::pixels || !active_frame_
            || active_frame_->frame_id != frame_id || active_frame_->stage != FrameStage::posting_pixels) {
            mark_post_protocol_fault(effective_now);
            return false;
        }
        active_post_.reset();

        if (!effective_now || !facts_.browser_usable) {
            facts_.uncertain_post = true;
            mark_cleanup_failed_flag();
            uncertain_pixel_post_ = true;
            active_frame_->stage = FrameStage::posted_pixels;
            return false;
        }

        if (outcome == tunnel_web::PixelPost::posted) {
            active_frame_->post_succeeded = true;
            active_frame_->stage = FrameStage::posted_pixels;
            if (!facts_.revoked) {
                observe_sharing(obs);
            }
            return true;
        }

        if (outcome == tunnel_web::PixelPost::not_posted) {
            active_frame_->post_succeeded = false;
            if (active_frame_->release_seen) {
                // Contradictory early RELEASED for a buffer that reported not_posted.
                facts_.uncertain_post = true;
                mark_cleanup_failed_flag();
                buffer_fault_ = true;
            }
            active_frame_->stage = FrameStage::closing_unposted;
            enter_revoked(StopReason::post_failed, *effective_now);
            return false;
        }

        // PixelPost::unknown
        active_frame_->post_succeeded = false;
        facts_.uncertain_post = true;
        mark_cleanup_failed_flag();
        uncertain_pixel_post_ = true;
        active_frame_->stage = FrameStage::posted_pixels;
        enter_revoked(StopReason::post_failed, *effective_now);
        return false;
    }

    // Accepts H2 RELEASED <run> <frame_id>, including synchronous early release during PIXELS post.
    // Latches any live local loss observed on obs while still accounting for release/close.
    bool accept_released(std::string_view wire, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!effective_now || !facts_.browser_usable) return false;

        const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
        if (!decoded || decoded->kind != tunnel_web::Kind::released || run_.empty() || decoded->run != run_) {
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return false;
        }
        const Time released_id = decoded->numbers[0];
        if (!buffer_open_ || !active_frame_ || active_frame_->frame_id != released_id || active_frame_->release_seen
            || (active_frame_->stage != FrameStage::posting_pixels
                && active_frame_->stage != FrameStage::posted_pixels)) {
            buffer_fault_ = true;
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return false;
        }

        active_frame_->release_seen = true;
        return true;
    }

    // Completes closing the shared buffer after posted+RELEASED (or unposted close).
    // Records paint-eligible FrameMetadata ONLY when fully posted + RELEASED + Close-complete + live.
    bool complete_buffer_close(bool close_succeeded, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!buffer_ready_to_close()) {
            return false;
        }

        buffer_open_ = false;
        const auto finished = std::exchange(active_frame_, std::nullopt);
        if (!close_succeeded || !effective_now) {
            buffer_fault_ = true;
            fault_cleanup(StopReason::cleanup_failed, effective_now.value_or(fallback_clock()));
            return false;
        }

        if (!facts_.revoked) {
            if (!observe_sharing(obs)) {
                // Buffer itself closed cleanly, but sharing ceased so do not expose paint metadata.
                return true;
            }
        }

        if (finished && finished->post_succeeded && finished->release_seen
            && !facts_.revoked && !facts_.cleanup_failed && !facts_.uncertain_post
            && !buffer_fault_ && !uncertain_pixel_post_
            && phase_ == MediaPhase::active_granted
            && effective_wall_.has_value()) {
            const Clocks now = *effective_wall_;
            Time metadata_mono = finished->original_cutoff.mono;
            Time metadata_unix = std::min(finished->original_cutoff.unix_ms, finished->not_after_unix_ms);
            if (prior_cutoff_) {
                metadata_mono = std::min(metadata_mono, prior_cutoff_->mono);
                metadata_unix = std::min(metadata_unix, prior_cutoff_->unix_ms);
            }
            if (now.mono < metadata_mono && now.unix_ms < metadata_unix) {
                frames_.record(
                    FrameMetadata{finished->grant_sequence, finished->frame_id, metadata_mono, metadata_unix},
                    now);
            }
        }
        return true;
    }

    // Disposes tracking of an unreleased shared buffer only after browser exit.
    // Actual browser exit always revokes live/draining sessions even with no open slot
    // and permanently prevents clean DRAINED / buffers_returned when a slot or post was unresolved.
    void abandon_unreleased_buffer_after_browser_exit() {
        facts_.browser_usable = false;
        if (active_post_.has_value()) {
            facts_.uncertain_post = true;
            fault_cleanup(StopReason::cleanup_failed, fallback_clock());
            return;
        }
        if (buffer_open_ || active_frame_.has_value()) {
            buffer_fault_ = true;
            buffer_open_ = false;
            active_frame_.reset();
            fault_cleanup(StopReason::cleanup_failed, fallback_clock());
            return;
        }
        if (!facts_.revoked || phase_ == MediaPhase::draining || phase_ == MediaPhase::drained) {
            fault_cleanup(StopReason::cleanup_failed, fallback_clock());
        }
    }

    // Paint acknowledgment without signature verification in this layer.
    // Accepted ONLY for real encrypted acknowledged paint matching fully posted+RELEASED+Close-complete live metadata.
    bool acknowledge_paint(
        Time capture_grant,
        Time native_frame,
        bool encrypted_acknowledged,
        const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now || phase_ != MediaPhase::active_granted || !begin_post_succeeded_
            || !approved_grant_.has_value()) {
            return false;
        }
        if (!encrypted_acknowledged) return false;
        if (!frames_.consume(capture_grant, native_frame, *effective_now)) return false;
        first_paint_accepted_ = true;
        last_painted_grant_ = capture_grant;
        last_painted_frame_ = native_frame;
        return true;
    }

    // Input allowed ONLY with the current approved grant after real encrypted acknowledged paint.
    // Disallows conflicting overlap on the same key/button or across release, keeps outstanding
    // DOWN conservatively held until completion, and requires a fresh confirmed release after
    // any completed DOWN injection.
    std::optional<InputDispatch> begin_input(std::string_view wire, const LocalObservation& obs) {
        const auto effective_now = observe_sharing(obs);
        if (!effective_now || phase_ != MediaPhase::active_granted || !begin_post_succeeded_
            || !approved_grant_.has_value() || !first_paint_accepted_ || !scope_.has_value()) {
            return std::nullopt;
        }
        const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
        if (!decoded || decoded->kind != tunnel_web::Kind::input || decoded->run != scope_->run
            || !decoded->input.has_value()) {
            return std::nullopt;
        }
        if (decoded->numbers[0] != approved_grant_->sequence) {
            return std::nullopt;
        }

        const Packet packet = *decoded->input;
        if (conflicts_with_in_flight(packet)) {
            return std::nullopt;
        }

        const std::uint64_t token = ++next_token_;
        in_flight_injections_.push_back(InFlightInjection{token, packet});
        sync_held_state();
        last_input_ = packet;
        if (input_count_ != (std::numeric_limits<std::uint64_t>::max)()) ++input_count_;
        return InputDispatch{token, approved_grant_->sequence, packet};
    }

    bool finish_input_injection(std::uint64_t token, bool injected, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        const auto it = std::find_if(in_flight_injections_.begin(), in_flight_injections_.end(),
            [token](const InFlightInjection& item) { return item.token == token; });
        if (it == in_flight_injections_.end()) return false;

        const Packet packet = it->packet;
        in_flight_injections_.erase(it);
        if (injected) {
            if (packet.type == PacketType::key && packet.first < confirmed_held_keys_.size()) {
                confirmed_held_keys_.set(static_cast<std::size_t>(packet.first), packet.second == 1);
            } else if (packet.type == PacketType::button && packet.first < confirmed_held_buttons_.size()) {
                confirmed_held_buttons_.set(static_cast<std::size_t>(packet.first), packet.second == 1);
            } else if (packet.type == PacketType::release) {
                confirmed_held_keys_.reset();
                confirmed_held_buttons_.reset();
            }
        }
        sync_held_state();
        return effective_now.has_value();
    }

    bool mark_held_key_released(std::uint32_t key) {
        if (key >= confirmed_held_keys_.size()) return false;
        confirmed_held_keys_.set(static_cast<std::size_t>(key), false);
        sync_held_state();
        return !has_in_flight_key_down(key);
    }

    bool mark_held_button_released(std::uint32_t button) {
        if (button >= confirmed_held_buttons_.size()) return false;
        confirmed_held_buttons_.set(static_cast<std::size_t>(button), false);
        sync_held_state();
        return !has_in_flight_button_down(button);
    }

    void mark_all_held_input_released() {
        confirmed_held_keys_.reset();
        confirmed_held_buttons_.reset();
        sync_held_state();
    }

    // Tracks any additional in-flight native work that must settle before DRAINED.
    std::optional<std::uint64_t> begin_work(const LocalObservation& obs) {
        if (!observe_sharing(obs)) return std::nullopt;
        const std::uint64_t token = ++next_token_;
        pending_work_tokens_.push_back(token);
        return token;
    }

    bool finish_work(std::uint64_t token) {
        const auto it = std::find(pending_work_tokens_.begin(), pending_work_tokens_.end(), token);
        if (it == pending_work_tokens_.end()) return false;
        pending_work_tokens_.erase(it);
        return true;
    }

    // One-shot local stop request; irrevocably revokes sharing while preserving independent facts.
    void request_stop(const LocalObservation& obs) {
        facts_.local_stop_requested = true;
        const auto effective_now = observe_base(obs, false);
        enter_revoked(StopReason::local_stop, effective_now.value_or(fallback_clock()));
    }

    void mark_cleanup_failure(const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        fault_cleanup(StopReason::cleanup_failed, effective_now.value_or(fallback_clock()));
    }

    // One-shot outgoing H2 STOP post. Refused while any other write is in flight (no crossed writes).
    std::optional<std::string> begin_stop_post(const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!effective_now || !can_begin_stop_post(obs) || !revoked_at_.has_value()) return std::nullopt;

        std::string wire = tunnel_web::encode(tunnel_web::Kind::stop, tunnel_web::Sender::native, run_);
        if (wire.empty()) {
            fault_cleanup(StopReason::cleanup_failed, *effective_now);
            return std::nullopt;
        }
        facts_.stop_post_started = true;
        ActivePostRecord post{};
        post.token = ++next_token_;
        post.kind = OutgoingPost::stop;
        post.action = Action::stop;
        post.wire = std::move(wire);
        post.run = run_;
        post.cleanup_anchor = *revoked_at_;
        active_post_ = std::move(post);
        return active_post_->wire;
    }

    bool finish_stop_post(bool delivered, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!active_post_ || active_post_->kind != OutgoingPost::stop) {
            mark_post_protocol_fault(effective_now);
            return false;
        }
        active_post_.reset();
        if (!delivered || !effective_now || !facts_.browser_usable) {
            facts_.stop_post_failed = true;
            facts_.uncertain_post = true;
            mark_cleanup_failed_flag();
            return false;
        }
        facts_.stop_post_succeeded = true;
        return true;
    }

    // Accepts H2 DRAIN <run> <drain_nonce>. Safe during reentry (e.g. during STOP or PIXELS post).
    bool accept_drain(std::string_view wire, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!effective_now || !facts_.browser_usable) return false;

        const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
        if (!decoded || decoded->kind != tunnel_web::Kind::drain || run_.empty() || decoded->run != run_) {
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return false;
        }

        const bool lifecycle_eligible = phase_ == MediaPhase::begun_committed
            || phase_ == MediaPhase::active_pending
            || phase_ == MediaPhase::active_granted
            || phase_ == MediaPhase::draining
            || facts_.stop_post_started
            || facts_.revoked;
        if (!lifecycle_eligible || !drain_nonce_.empty()
            || phase_ == MediaPhase::drained || phase_ == MediaPhase::ended) {
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return false;
        }

        const std::string_view nonce = decoded->fields[0];
        if (nonce == run_ || nonce == attempt_ || (scope_ && nonce == scope_->begin_nonce)) {
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return false;
        }

        enter_revoked(StopReason::peer_drain, *effective_now);
        if (!cleanup_live(*effective_now)) {
            mark_cleanup_failed_flag();
            return false;
        }

        drain_nonce_ = std::string(nonce);
        facts_.peer_drain_received = true;
        if (!facts_.stop_post_started) {
            facts_.peer_drain_initiated = true;
        }
        return true;
    }

    // One-shot outgoing H2 DRAINED post.
    // Allowed ONLY after ALL work, injection, held keys/buttons, buffers, and posts have settled.
    std::optional<std::string> begin_drained_post(const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!effective_now || !can_begin_drained_post(obs) || !revoked_at_.has_value()) return std::nullopt;

        std::string wire = tunnel_web::encode(
            tunnel_web::Kind::drained, tunnel_web::Sender::native, run_, drain_nonce_);
        if (wire.empty()) {
            fault_cleanup(StopReason::cleanup_failed, *effective_now);
            return std::nullopt;
        }
        facts_.drained_post_started = true;
        ActivePostRecord post{};
        post.token = ++next_token_;
        post.kind = OutgoingPost::drained;
        post.action = Action::drained;
        post.wire = std::move(wire);
        post.run = run_;
        post.drain_nonce = drain_nonce_;
        post.cleanup_anchor = *revoked_at_;
        active_post_ = std::move(post);
        return active_post_->wire;
    }

    bool finish_drained_post(bool delivered, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!active_post_ || active_post_->kind != OutgoingPost::drained) {
            mark_post_protocol_fault(effective_now);
            return false;
        }
        active_post_.reset();

        const bool settled_now = effective_now.has_value()
            && delivered
            && facts_.browser_usable
            && !facts_.cleanup_failed
            && cleanup_live(*effective_now)
            && settlement_facts().all_settled();

        if (!settled_now) {
            facts_.drained_post_failed = true;
            facts_.uncertain_post = true;
            mark_cleanup_failed_flag();
            if (ended_during_drained_post_.has_value()) {
                facts_.bridge_ended = true;
                facts_.peer_reported_end_clean = false;
                facts_.end_uncertain = true;
                ended_during_drained_post_.reset();
                phase_ = MediaPhase::ended;
            }
            return false;
        }

        facts_.drained_post_succeeded = true;
        phase_ = MediaPhase::drained;
        if (ended_during_drained_post_.has_value()) {
            const bool peer_clean = *ended_during_drained_post_ && !facts_.cleanup_failed;
            ended_during_drained_post_.reset();
            facts_.bridge_ended = true;
            facts_.peer_reported_end_clean = peer_clean;
            facts_.end_uncertain = !peer_clean;
            phase_ = MediaPhase::ended;
        }
        return true;
    }

    // Accepts peer-reported H2 ENDED <run> <0|1>, including synchronous reentry during H2 DRAINED post.
    // Records peer-reported clean-end status only (never a cryptographically signed stop outcome).
    bool accept_ended(std::string_view wire, const LocalObservation& obs) {
        const auto effective_now = observe_cleanup(obs);
        if (!effective_now || !facts_.browser_usable) return false;

        const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
        if (!decoded || decoded->kind != tunnel_web::Kind::ended || run_.empty() || decoded->run != run_) {
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return false;
        }
        if (phase_ == MediaPhase::ended || ended_during_drained_post_.has_value()) {
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return false;
        }

        enter_revoked(StopReason::peer_drain, *effective_now);
        const bool peer_reported_clean = (decoded->numbers[0] == 1);

        if (active_post_ && active_post_->kind == OutgoingPost::drained) {
            ended_during_drained_post_ = peer_reported_clean && !facts_.cleanup_failed && cleanup_live(*effective_now);
            return true;
        }

        const bool clean_peer_end = peer_reported_clean
            && phase_ == MediaPhase::drained
            && facts_.drained_post_succeeded
            && !facts_.cleanup_failed
            && cleanup_live(*effective_now)
            && settlement_facts().all_settled();

        if (!clean_peer_end && phase_ != MediaPhase::drained) {
            mark_cleanup_failed_flag();
        }
        facts_.bridge_ended = true;
        facts_.peer_reported_end_clean = clean_peer_end;
        facts_.end_uncertain = !clean_peer_end;
        phase_ = MediaPhase::ended;
        return clean_peer_end;
    }

private:
    struct GrantRecord {
        Time sequence = 0;
        Time elapsed = 0;
        Time wire_until_unix = 0;
        Time ttl_ms = 0;
        Clocks until{};
    };

    struct DeferredGrant {
        GrantRecord record{};
        GrantMessage message{};
    };

    struct EarlyFrame {
        Time grant_sequence = 0;
        Time frame_id = 0;
        Clocks original_cutoff{};
    };

    struct ActiveFrame {
        Time grant_sequence = 0;
        Time frame_id = 0;
        Clocks original_cutoff{};
        FrameStage stage = FrameStage::requested;
        bool release_seen = false;
        bool post_succeeded = false;
        Time width = 0;
        Time height = 0;
        std::size_t rgba_bytes = 0;
        Time not_after_unix_ms = 0;
    };

    struct ActivePostRecord {
        std::uint64_t token = 0;
        OutgoingPost kind = OutgoingPost::begin;
        Action action = Action::begin;
        std::string wire;
        std::string run;
        std::string drain_nonce;
        std::optional<Time> grant_sequence;
        std::optional<Time> frame_id;
        std::optional<Time> width;
        std::optional<Time> height;
        std::optional<std::size_t> rgba_bytes;
        std::optional<Clocks> frozen_cutoff;
        std::optional<Time> not_after_unix_ms;
        std::optional<Clocks> cleanup_anchor;
    };

    struct InFlightInjection {
        std::uint64_t token = 0;
        Packet packet{};
    };

    static bool valid_clock(Clocks value) {
        return value.mono >= 0 && value.unix_ms > 0 && value.unix_ms <= max_wire_integer;
    }

    static bool clock_before(Clocks now, Clocks until) {
        return now.mono < until.mono && now.unix_ms < until.unix_ms;
    }

    static Clocks earlier(Clocks lhs, Clocks rhs) {
        return Clocks{std::min(lhs.mono, rhs.mono), std::min(lhs.unix_ms, rhs.unix_ms)};
    }

    static std::optional<Clocks> project_dual_clock(Clocks now, Clocks until) {
        if (!valid_clock(now) || !valid_clock(until) || !clock_before(now, until)) return std::nullopt;
        const Time rem = std::min(until.mono - now.mono, until.unix_ms - now.unix_ms);
        const auto mono_out = tunnel_web::checked_add(now.mono, rem);
        const auto unix_out = tunnel_web::checked_add(now.unix_ms, rem);
        if (!mono_out || !unix_out || *unix_out > max_wire_integer) return std::nullopt;
        return Clocks{*mono_out, *unix_out};
    }

    static std::optional<Clocks> intersect_dual_cutoff(Clocks now, Clocks first, Clocks second) {
        return project_dual_clock(now, earlier(first, second));
    }

    Clocks fallback_clock() const {
        if (effective_wall_) return *effective_wall_;
        if (last_raw_clock_) return *last_raw_clock_;
        return Clocks{0, 1};
    }

    bool binding_matches(const LocalObservation& obs) const {
        return generation_ != 0
            && obs.page.generation == generation_
            && obs.connection == connection_
            && obs.attempt == attempt_;
    }

    std::optional<Clocks> project_local_clock_const(Clocks raw) const {
        if (!valid_clock(raw)) return std::nullopt;
        if (last_raw_clock_ && (raw.mono < last_raw_clock_->mono || raw.unix_ms < last_raw_clock_->unix_ms)) {
            return std::nullopt;
        }
        Time effective_unix = raw.unix_ms;
        if (effective_wall_) {
            if (raw.mono < effective_wall_->mono) return std::nullopt;
            const auto from_prev = tunnel_web::checked_add(effective_wall_->unix_ms, raw.mono - effective_wall_->mono);
            if (!from_prev || *from_prev > max_wire_integer) return std::nullopt;
            effective_unix = std::max(effective_unix, *from_prev);
        }
        return Clocks{raw.mono, effective_unix};
    }

    std::optional<Clocks> check_cleanup_observation_const(const LocalObservation& obs) const {
        if (!binding_matches(obs) || !facts_.browser_usable) return std::nullopt;
        if (page_seen_completed_ && !obs.page.completed) return std::nullopt;
        return project_local_clock_const(obs.now);
    }

    std::optional<Clocks> project_with_service_observed(Clocks local_effective, Clocks observed) const {
        if (!valid_clock(observed) || local_effective.mono < observed.mono) return std::nullopt;
        const auto from_service = tunnel_web::checked_add(observed.unix_ms, local_effective.mono - observed.mono);
        if (!from_service || *from_service > max_wire_integer) return std::nullopt;
        return Clocks{local_effective.mono, std::max(local_effective.unix_ms, *from_service)};
    }

    bool cleanup_live(Clocks now) const {
        if (!revoked_at_ || !valid_clock(now)) return false;
        if (now.mono < revoked_at_->mono || now.unix_ms < revoked_at_->unix_ms) return false;
        return (now.mono - revoked_at_->mono) < max_drain_ms
            && (now.unix_ms - revoked_at_->unix_ms) < max_drain_ms;
    }

    // Validates bindings, raw clock monotonicity, effective UTC floor, and page completion continuity.
    std::optional<Clocks> observe_base(const LocalObservation& obs, bool require_page_completed) {
        if (!binding_matches(obs)) {
            facts_.browser_usable = false;
            fault_cleanup(StopReason::binding_mismatch, fallback_clock());
            return std::nullopt;
        }
        const auto effective_now = project_local_clock_const(obs.now);
        if (!effective_now) {
            facts_.browser_usable = false;
            fault_cleanup(StopReason::clock_fault, fallback_clock());
            return std::nullopt;
        }

        last_raw_clock_ = obs.now;
        effective_wall_ = *effective_now;
        frames_.prune_expired(*effective_now);

        if (page_seen_completed_ && !obs.page.completed) {
            facts_.browser_usable = false;
            fault_cleanup(StopReason::protocol_fault, *effective_now);
            return std::nullopt;
        }
        if (obs.page.completed) {
            page_seen_completed_ = true;
        } else if (require_page_completed && !facts_.revoked) {
            enter_revoked(StopReason::protocol_fault, *effective_now);
            return std::nullopt;
        }

        if (phase_ == MediaPhase::draining && !cleanup_live(*effective_now)) {
            mark_cleanup_failed_flag();
        }
        return effective_now;
    }

    void latch_live_local_loss(const LocalObservation& obs, Clocks effective_now) {
        if (facts_.revoked) return;
        if (!facts_.browser_usable) {
            fault_cleanup(StopReason::cleanup_failed, effective_now);
            return;
        }
        if (!obs.consent_authenticated) {
            enter_revoked(StopReason::consent_lost, effective_now);
            return;
        }
        if (!obs.desktop_ready) {
            enter_revoked(StopReason::desktop_lost, effective_now);
            return;
        }
        if (!obs.stop_visible) {
            enter_revoked(StopReason::stop_not_visible, effective_now);
            return;
        }
        if (validator_ && validator_->last_snapshot() > 0) {
            const bool prior_live = check_prior_deadlines_live(effective_now);
            const auto current = compute_dual_cutoff(effective_now);
            if (!prior_live || !current) {
                enter_revoked(StopReason::deadline_expired, effective_now);
                return;
            }
            const auto tightened = prior_cutoff_
                ? intersect_dual_cutoff(effective_now, *prior_cutoff_, *current)
                : current;
            if (!tightened) {
                enter_revoked(StopReason::deadline_expired, effective_now);
                return;
            }
            prior_cutoff_ = *tightened;
        }
    }

    std::optional<Clocks> observe_cleanup(const LocalObservation& obs) {
        const auto effective_now = observe_base(obs, false);
        if (!effective_now) return std::nullopt;
        if (!facts_.revoked) {
            latch_live_local_loss(obs, *effective_now);
        }
        return effective_now;
    }

    bool check_sharing_conditions(const LocalObservation& obs, Clocks effective_now) {
        if (!facts_.browser_usable) {
            fault_cleanup(StopReason::cleanup_failed, effective_now);
            return false;
        }
        if (!obs.page.completed) {
            enter_revoked(StopReason::protocol_fault, effective_now);
            return false;
        }
        if (!obs.consent_authenticated) {
            enter_revoked(StopReason::consent_lost, effective_now);
            return false;
        }
        if (!obs.desktop_ready) {
            enter_revoked(StopReason::desktop_lost, effective_now);
            return false;
        }
        if (!obs.stop_visible) {
            enter_revoked(StopReason::stop_not_visible, effective_now);
            return false;
        }
        return true;
    }

    bool check_prior_deadlines_live(Clocks now) const {
        if (prior_cutoff_ && !clock_before(now, *prior_cutoff_)) return false;
        if (hard_unix_ && now.unix_ms >= *hard_unix_) return false;
        if (approved_grant_ && !clock_before(now, approved_grant_->until)) return false;
        if (pending_grant_ && !clock_before(now, pending_grant_->until)) return false;
        return true;
    }

    static std::optional<Time> parse_foreground_begin_expiry(
        std::string_view foreground_wire,
        const Scope& expected_scope) {
        if (!match_foreground_begin(foreground_wire, expected_scope)) return std::nullopt;
        const auto frame = tunnel_foreground::decode(foreground_wire);
        if (!frame || frame->kind != tunnel_foreground::Kind::begin) return std::nullopt;
        return parse_wire_integer(frame->fields[5], false);
    }

    std::optional<ProjectedDeadlines> accept_stage_impl(
        const StageMessage& msg,
        const LocalObservation& obs) {
        const auto local_now = observe_base(obs, true);
        if (!local_now || facts_.revoked) return std::nullopt;
        if (!check_sharing_conditions(obs, *local_now)) return std::nullopt;

        if (phase_ != MediaPhase::prepared && phase_ != MediaPhase::staged) {
            enter_revoked(StopReason::protocol_fault, *local_now);
            return std::nullopt;
        }
        if (!valid_scope(msg.scope) || msg.scope.attempt != attempt_ || msg.scope.run != run_) {
            enter_revoked(StopReason::binding_mismatch, *local_now);
            return std::nullopt;
        }
        if (scope_ && msg.scope != *scope_) {
            enter_revoked(StopReason::binding_mismatch, *local_now);
            return std::nullopt;
        }
        if (validator_ && (validator_->begin_confirmed() || paired_begin_wire_.has_value() || begun_committed_)) {
            enter_revoked(StopReason::protocol_fault, *local_now);
            return std::nullopt;
        }

        const auto receipt_now = project_with_service_observed(*local_now, msg.observed);
        if (!receipt_now) {
            enter_revoked(StopReason::clock_fault, *local_now);
            return std::nullopt;
        }
        if (!check_prior_deadlines_live(*receipt_now)) {
            enter_revoked(StopReason::deadline_expired, *receipt_now);
            return std::nullopt;
        }

        const bool binding_scope = !scope_.has_value();
        if (binding_scope) {
            validator_.emplace(PendingScope{attempt_, run_});
        }

        const auto projected = validator_->accept(msg, *receipt_now);
        if (!projected) {
            enter_revoked(StopReason::deadline_expired, *receipt_now);
            return std::nullopt;
        }

        if (binding_scope) {
            scope_ = validator_->scope();
        }
        effective_wall_ = projected->effective_receipt;
        frames_.prune_expired(*effective_wall_);

        const auto next_cutoff = compute_dual_cutoff(*effective_wall_);
        if (!next_cutoff) {
            if (binding_scope) {
                scope_.reset();
            }
            enter_revoked(StopReason::deadline_expired, *effective_wall_);
            return std::nullopt;
        }

        prior_cutoff_ = *next_cutoff;
        phase_ = MediaPhase::staged;
        return projected;
    }

    std::optional<Clocks> observe_sharing(const LocalObservation& obs) {
        const auto effective_now = observe_base(obs, true);
        if (!effective_now) return std::nullopt;
        if (!facts_.browser_usable) {
            if (!facts_.revoked) {
                fault_cleanup(StopReason::cleanup_failed, *effective_now);
            }
            return std::nullopt;
        }
        if (facts_.revoked) return std::nullopt;
        if (!check_sharing_conditions(obs, *effective_now)) return std::nullopt;

        if (validator_ && validator_->last_snapshot() > 0) {
            const bool prior_live = check_prior_deadlines_live(*effective_now);
            const auto current = compute_dual_cutoff(*effective_now);
            if (!prior_live || !current) {
                enter_revoked(StopReason::deadline_expired, *effective_now);
                return std::nullopt;
            }
            const auto tightened = prior_cutoff_
                ? intersect_dual_cutoff(*effective_now, *prior_cutoff_, *current)
                : current;
            if (!tightened) {
                enter_revoked(StopReason::deadline_expired, *effective_now);
                return std::nullopt;
            }
            prior_cutoff_ = *tightened;
        }
        return effective_now;
    }

    std::optional<DeferredGrant> parse_and_validate_grant(std::string_view wire, Clocks effective_now) {
        const auto decoded = decode_production_h2(wire, tunnel_web::Sender::web);
        if (!decoded || decoded->kind != tunnel_web::Kind::grant || !scope_.has_value() || decoded->run != scope_->run) {
            enter_revoked(StopReason::protocol_fault, effective_now);
            return std::nullopt;
        }

        const Time sequence = decoded->numbers[0];
        const Time elapsed = decoded->numbers[1];
        const Time until_unix = decoded->numbers[2];
        const Time ttl_ms = decoded->numbers[3];

        if (approved_grant_ && approved_grant_->sequence >= max_wire_integer) {
            enter_revoked(StopReason::protocol_fault, effective_now);
            return std::nullopt;
        }
        const Time expected_seq = approved_grant_ ? approved_grant_->sequence + 1 : 1;
        if (sequence != expected_seq || ttl_ms < 1 || ttl_ms > max_grant_ttl_ms) {
            enter_revoked(StopReason::protocol_fault, effective_now);
            return std::nullopt;
        }
        if (approved_grant_ && elapsed < approved_grant_->elapsed) {
            enter_revoked(StopReason::clock_fault, effective_now);
            return std::nullopt;
        }

        const auto emission_mono = tunnel_web::checked_add(prepare_anchor_mono_, elapsed);
        if (!emission_mono || *emission_mono > effective_now.mono) {
            enter_revoked(StopReason::clock_fault, effective_now);
            return std::nullopt;
        }
        const auto by_anchor = tunnel_web::checked_add(*emission_mono, ttl_ms);
        const auto by_ttl = tunnel_web::checked_add(effective_now.mono, ttl_ms);
        if (!by_anchor || !by_ttl || until_unix <= effective_now.unix_ms || until_unix > max_wire_integer) {
            enter_revoked(StopReason::deadline_expired, effective_now);
            return std::nullopt;
        }
        const auto by_utc = tunnel_web::checked_add(effective_now.mono, until_unix - effective_now.unix_ms);
        if (!by_utc) {
            enter_revoked(StopReason::deadline_expired, effective_now);
            return std::nullopt;
        }

        const Time pending_mono = std::min({*by_anchor, *by_ttl, *by_utc});
        if (pending_mono <= effective_now.mono) {
            enter_revoked(StopReason::deadline_expired, effective_now);
            return std::nullopt;
        }
        const Time rem = pending_mono - effective_now.mono;
        const auto projected_unix = tunnel_web::checked_add(effective_now.unix_ms, rem);
        if (!projected_unix || *projected_unix > max_wire_integer) {
            enter_revoked(StopReason::deadline_expired, effective_now);
            return std::nullopt;
        }
        Time pending_unix = std::min(until_unix, *projected_unix);
        if (hard_unix_) pending_unix = std::min(pending_unix, *hard_unix_);
        const auto bounded_until = project_dual_clock(effective_now, Clocks{pending_mono, pending_unix});
        if (!bounded_until) {
            enter_revoked(StopReason::deadline_expired, effective_now);
            return std::nullopt;
        }

        const GrantMessage grant_msg{*scope_, sequence, elapsed, until_unix, ttl_ms};
        if (!encode_grant(grant_msg)) {
            enter_revoked(StopReason::protocol_fault, effective_now);
            return std::nullopt;
        }
        return DeferredGrant{GrantRecord{sequence, elapsed, until_unix, ttl_ms, *bounded_until}, grant_msg};
    }

    void clear_deferred_begin_replies() {
        deferred_begin_grant_.reset();
        deferred_begin_frame_.reset();
        ready_deferred_grant_.reset();
    }

    bool promote_deferred_begin_replies(Clocks effective_now) {
        if (!deferred_begin_grant_.has_value()) {
            deferred_begin_frame_.reset();
            return true;
        }
        const auto deferred_grant = std::exchange(deferred_begin_grant_, std::nullopt);
        const auto deferred_frame = std::exchange(deferred_begin_frame_, std::nullopt);

        if (pending_grant_.has_value() || approved_grant_.has_value() || !begin_post_succeeded_
            || phase_ != MediaPhase::active_pending) {
            enter_revoked(StopReason::protocol_fault, effective_now);
            return false;
        }
        if (!clock_before(effective_now, deferred_grant->record.until)) {
            enter_revoked(StopReason::deadline_expired, effective_now);
            return false;
        }

        pending_grant_ = deferred_grant->record;
        const auto updated_cutoff = compute_dual_cutoff(effective_now);
        if (!updated_cutoff) {
            pending_grant_.reset();
            enter_revoked(StopReason::deadline_expired, effective_now);
            return false;
        }
        prior_cutoff_ = prior_cutoff_ ? earlier(*prior_cutoff_, *updated_cutoff) : *updated_cutoff;
        ready_deferred_grant_ = deferred_grant->message;

        if (deferred_frame.has_value()
            && !early_frame_.has_value()
            && !active_frame_.has_value()
            && deferred_frame->grant_sequence == pending_grant_->sequence
            && deferred_frame->frame_id == next_frame_id_) {
            if (compute_frame_cutoff(deferred_frame->original_cutoff, effective_now).has_value()) {
                early_frame_ = *deferred_frame;
                ++next_frame_id_;
            }
        }
        return true;
    }

    SettlementFacts settlement_facts_ignoring_active_drained() const {
        auto facts = settlement_facts();
        facts.posts_settled = !facts_.uncertain_post
            && !facts_.stop_post_failed
            && !needs_stop_post()
            && (!active_post_.has_value() || active_post_->kind == OutgoingPost::drained);
        return facts;
    }

    bool conflicts_with_in_flight(const Packet& packet) const {
        for (const auto& item : in_flight_injections_) {
            if (packet.type == PacketType::release) {
                if (item.packet.type == PacketType::key
                    || item.packet.type == PacketType::button
                    || item.packet.type == PacketType::release) {
                    return true;
                }
            } else if (packet.type == PacketType::key) {
                if (item.packet.type == PacketType::release
                    || (item.packet.type == PacketType::key && item.packet.first == packet.first)) {
                    return true;
                }
            } else if (packet.type == PacketType::button) {
                if (item.packet.type == PacketType::release
                    || (item.packet.type == PacketType::button && item.packet.first == packet.first)) {
                    return true;
                }
            }
        }
        return false;
    }

    bool has_in_flight_key_down(std::uint32_t key) const {
        return std::any_of(in_flight_injections_.begin(), in_flight_injections_.end(),
            [key](const InFlightInjection& item) {
                return item.packet.type == PacketType::key
                    && item.packet.first == key
                    && item.packet.second == 1;
            });
    }

    bool has_in_flight_button_down(std::uint32_t button) const {
        return std::any_of(in_flight_injections_.begin(), in_flight_injections_.end(),
            [button](const InFlightInjection& item) {
                return item.packet.type == PacketType::button
                    && item.packet.first == button
                    && item.packet.second == 1;
            });
    }

    void sync_held_state() {
        held_keys_ = confirmed_held_keys_;
        held_buttons_ = confirmed_held_buttons_;
        for (const auto& item : in_flight_injections_) {
            if (item.packet.type == PacketType::key
                && item.packet.first < held_keys_.size()
                && item.packet.second == 1) {
                held_keys_.set(static_cast<std::size_t>(item.packet.first), true);
            } else if (item.packet.type == PacketType::button
                && item.packet.first < held_buttons_.size()
                && item.packet.second == 1) {
                held_buttons_.set(static_cast<std::size_t>(item.packet.first), true);
            }
        }
    }

    void mark_cleanup_failed_flag() {
        facts_.cleanup_failed = true;
        facts_.peer_reported_end_clean = false;
        if (facts_.bridge_ended || phase_ == MediaPhase::ended || phase_ == MediaPhase::drained) {
            facts_.end_uncertain = true;
        }
        if (ended_during_drained_post_.has_value()) {
            ended_during_drained_post_ = false;
        }
    }

    std::optional<Clocks> compute_dual_cutoff(Clocks effective_now) {
        if (!validator_ || validator_->last_snapshot() == 0) return std::nullopt;
        const auto validator_mono = validator_->effective_mono_cutoff(effective_now);
        if (!validator_mono || *validator_mono <= effective_now.mono) return std::nullopt;
        const auto base_utc = tunnel_web::checked_add(effective_now.unix_ms, *validator_mono - effective_now.mono);
        if (!base_utc || *base_utc > max_wire_integer) return std::nullopt;

        Clocks dual{*validator_mono, *base_utc};
        if (hard_unix_) dual.unix_ms = std::min(dual.unix_ms, *hard_unix_);
        if (approved_grant_) dual = earlier(dual, approved_grant_->until);
        if (pending_grant_) dual = earlier(dual, pending_grant_->until);
        return project_dual_clock(effective_now, dual);
    }

    std::optional<Clocks> compute_receipt_frame_cutoff(
        Clocks effective_now,
        Clocks target_grant_until,
        bool use_validator_cutoff) {
        if (!validator_ || validator_->last_snapshot() == 0 || !validator_->latest().has_value()) {
            return std::nullopt;
        }
        const auto validator_mono = validator_->effective_mono_cutoff(effective_now);
        if (!validator_mono || *validator_mono <= effective_now.mono) return std::nullopt;

        Clocks dual{};
        if (use_validator_cutoff) {
            const auto base_utc = tunnel_web::checked_add(
                effective_now.unix_ms, *validator_mono - effective_now.mono);
            if (!base_utc || *base_utc > max_wire_integer) return std::nullopt;
            dual = Clocks{*validator_mono, *base_utc};
        } else {
            const auto& latest = *validator_->latest();
            Time service_mono = std::min({
                latest.native_until,
                latest.poll_until,
                latest.offer_until,
                latest.hard_until,
                latest.visible_until,
            });
            if (!approved_grant_ && latest.join_until > 0) {
                service_mono = std::min(service_mono, latest.join_until);
            }
            if (service_mono <= effective_now.mono || service_mono <= latest.effective_receipt.mono) {
                return std::nullopt;
            }
            const auto service_utc = tunnel_web::checked_add(
                latest.effective_receipt.unix_ms, service_mono - latest.effective_receipt.mono);
            if (!service_utc || *service_utc > max_wire_integer) return std::nullopt;
            dual = Clocks{service_mono, *service_utc};
        }
        if (hard_unix_) dual.unix_ms = std::min(dual.unix_ms, *hard_unix_);
        dual = earlier(dual, target_grant_until);
        return project_dual_clock(effective_now, dual);
    }

    std::optional<Clocks> compute_frame_cutoff(Clocks original_cutoff, Clocks effective_now) {
        const auto current = compute_dual_cutoff(effective_now);
        if (!current) return std::nullopt;
        auto cut = intersect_dual_cutoff(effective_now, original_cutoff, *current);
        if (cut && prior_cutoff_) {
            cut = intersect_dual_cutoff(effective_now, *cut, *prior_cutoff_);
        }
        return cut;
    }

    void promote_early_frame_if_ready(Clocks effective_now) {
        if (!early_frame_ || !approved_grant_ || active_frame_.has_value()) return;
        if (early_frame_->grant_sequence != approved_grant_->sequence) return;
        const auto early = std::exchange(early_frame_, std::nullopt);
        // Preserve frozen original dual cutoff; never promote an expired early frame.
        if (!compute_frame_cutoff(early->original_cutoff, effective_now)) return;
        active_frame_ = ActiveFrame{
            early->grant_sequence,
            early->frame_id,
            early->original_cutoff,
            FrameStage::requested,
            false,
            false,
            0,
            0,
            0,
            0,
        };
    }

    void clear_active_paint_state() {
        frames_.clear();
        first_paint_accepted_ = false;
        last_painted_grant_ = 0;
        last_painted_frame_ = 0;
    }

    void enter_revoked(StopReason reason, Clocks now) {
        const bool first = !facts_.revoked;
        facts_.revoked = true;
        if (facts_.first_reason == StopReason::none) {
            facts_.first_reason = reason;
        }
        if (first && !revoked_at_ && valid_clock(now)) {
            revoked_at_ = now;
        }
        clear_active_paint_state();
        clear_deferred_begin_replies();
        pending_grant_.reset();
        approved_grant_.reset();
        early_frame_.reset();
        if (active_frame_ && active_frame_->stage == FrameStage::requested) {
            active_frame_.reset();
        }
        if (validator_) {
            validator_->revoke();
        }
        if (phase_ != MediaPhase::drained && phase_ != MediaPhase::ended) {
            phase_ = MediaPhase::draining;
        }
    }

    void fault_cleanup(StopReason reason, Clocks now) {
        mark_cleanup_failed_flag();
        enter_revoked(reason, now);
    }

    void mark_post_protocol_fault(const std::optional<Clocks>& effective_now) {
        facts_.uncertain_post = true;
        fault_cleanup(StopReason::protocol_fault, effective_now.value_or(fallback_clock()));
    }

    const std::uint64_t generation_;
    const std::string connection_;
    const std::string attempt_;

    std::string run_;
    Time prepare_anchor_mono_ = 0;
    std::optional<Scope> scope_;
    std::optional<ServiceDeadlineValidator> validator_;
    std::string drain_nonce_;
    std::optional<std::string> paired_begin_wire_;
    std::optional<Time> begin_expires_at_unix_ms_;

    MediaPhase phase_ = MediaPhase::waiting;
    StopFacts facts_{};
    bool page_seen_completed_ = false;
    bool begun_committed_ = false;
    bool begin_post_started_ = false;
    bool begin_post_succeeded_ = false;
    bool first_paint_accepted_ = false;
    bool buffer_open_ = false;
    bool buffer_fault_ = false;
    bool uncertain_pixel_post_ = false;

    std::optional<ActivePostRecord> active_post_;
    std::optional<bool> ended_during_drained_post_;
    std::optional<DeferredGrant> deferred_begin_grant_;
    std::optional<EarlyFrame> deferred_begin_frame_;
    std::optional<GrantMessage> ready_deferred_grant_;

    std::optional<Clocks> last_raw_clock_;
    std::optional<Clocks> effective_wall_;
    std::optional<Clocks> prior_cutoff_;
    std::optional<Clocks> revoked_at_;
    std::optional<Time> hard_unix_;

    std::optional<GrantRecord> pending_grant_;
    std::optional<GrantRecord> approved_grant_;

    Time next_frame_id_ = 1;
    std::optional<EarlyFrame> early_frame_;
    std::optional<ActiveFrame> active_frame_;
    FrameMetadataWindow frames_;
    Time last_painted_grant_ = 0;
    Time last_painted_frame_ = 0;

    std::uint64_t next_token_ = 0;
    std::vector<InFlightInjection> in_flight_injections_;
    std::vector<std::uint64_t> pending_work_tokens_;
    std::bitset<256> confirmed_held_keys_;
    std::bitset<3> confirmed_held_buttons_;
    std::bitset<256> held_keys_;
    std::bitset<3> held_buttons_;
    std::uint64_t input_count_ = 0;
    std::optional<Packet> last_input_;
};

} // namespace frontera::staff_media
