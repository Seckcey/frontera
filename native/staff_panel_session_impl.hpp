#pragma once

#include "staff_panel_session.hpp"
#include "staff_media_state.hpp"
#include "staff_web_surface.hpp"

#include <bcrypt.h>
#include <objbase.h>
#include <source_location>
#include <utility>

namespace frontera::staff_panel {
namespace {
namespace web = staff_web;
namespace media = staff_media;
namespace desk = staff_desktop;
namespace fg = tunnel_foreground;
namespace h2 = tunnel_web;

std::string fresh_nonce() {
    std::array<UCHAR, 16> bytes{};
    if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG))
        return {};
    std::string result;
    for (const auto byte : bytes) {
        constexpr char hex[] = "0123456789abcdef";
        result += hex[byte >> 4];
        result += hex[byte & 15];
    }
    return result;
}

template<class Backend>
class Session final : public std::enable_shared_from_this<Session<Backend>> {
    Backend& backend_;
    std::optional<Clocks> local_clocks() const { return backend_.clock(); }
    class Sink final : public desk::FrameSink {
        Session& owner_;
        std::shared_ptr<std::vector<std::uint8_t>> pixels_;
        void wipe() {
            if (pixels_) desk::secure_zero(pixels_->data(), pixels_->size());
            pixels_.reset();
        }
    public:
        explicit Sink(Session& owner) : owner_(owner) {}
        ~Sink() override { wipe(); }
        std::optional<desk::AcquiredBuffer> acquire_buffer(std::size_t size) override {
            if (pixels_ || !size || size > desk::max_output_bytes || !owner_.copy_allowed()) return {};
            pixels_ = std::make_shared<std::vector<std::uint8_t>>(size);
            return desk::AcquiredBuffer{pixels_->data(), size, static_cast<std::uint64_t>(owner_.request_)};
        }
        desk::CommitResult commit_frame(const desk::AcquiredBuffer& buffer, const desk::FrameMetadata& meta) override {
            if (!pixels_ || buffer.data != pixels_->data() || buffer.size != pixels_->size() ||
                buffer.token != static_cast<std::uint64_t>(owner_.request_)) return desk::CommitResult::failed;
            return owner_.post_pixels(meta, pixels_);
        }
        bool close_buffer(const desk::AcquiredBuffer& buffer) override {
            const bool matches = pixels_ && buffer.data == pixels_->data() && buffer.size == pixels_->size();
            wipe();
            return matches;
        }
        bool on_idle(const desk::FrameMetadata& meta) override { return owner_.post_idle(meta); }
    };

    const LinkConfig config_;
    Controls ui_;
    media::MediaState state_;
    std::unique_ptr<StaffPanelLink> link_;
    std::unique_ptr<fg::Host> host_;
    PeerSnapshot peer_{};
    std::unique_ptr<typename Backend::Surface> surface_;
    std::unique_ptr<desk::StaffDesktopAdapter> desktop_;
    FrameMap frames_;
    desk::PaintedFrameState paint_{};
    std::optional<web::BufferClosed> close_notice_;
    std::optional<ConnectedEvent> connected_;
    struct ApprovedStaff {
        Time id;
        std::string role;
        Clocks until;
    };
    std::optional<ApprovedStaff> approved_;
    std::optional<media::GrantMessage> renewal_;
    std::optional<std::uint64_t> posting_;
    std::uint64_t pixel_ = 0;
    Time request_ = 0, prepare_anchor_ = 0, visible_until_ = 0;
    std::optional<Time> service_prepare_received_;
    Time last_paint_seq_ = 0;
    ULONGLONG finish_by_ = 0;
    WriteCookie reply_ = 0, settled_ = 0, last_evidence_ = 0;
    std::string run_;
    bool stopping_ = false, closed_ = false, ready_ = false, prepared_ = false;
    bool page_complete_ = false, capture_ready_ = false, service_stop_ = false;
    bool idle_capture_expiry_ = false;
    bool bad_ = false, desktop_stopped_ = false, settled_written_ = false;
    // Fixed codes only. Never retain wire text, frame contents, peer IDs or input.
    unsigned stop_site_ = 0, stop_media_ = 0, stop_link_ = 0, stop_desktop_ = 0, stop_worker_ = 0;
    unsigned milestones_ = 0;
    unsigned cleanup_steps_ = 0;
    unsigned link_site_ = 0, cutoff_kind_ = 0;
    Time last_active_ = 0, last_pixels_ = 0, last_frame_ = 0;
    Time last_paint_ = 0, last_grant_ = 0;
    unsigned paint_age_ = 0, grant_age_ = 0, grant_ttl_ = 0;
    web::PulseSample pulse_sample_;
    unsigned check_age_ = 0, active_age_ = 0, pixel_age_ = 0, frame_age_ = 0, close_reason_ = 0;
    PanelLoss panel_loss_ = PanelLoss::none;
    bool surface_failed_ = false;

    bool live() const {
        if (approved_) {
            const auto now = local_clocks();
            if (!now || now->mono >= approved_->until.mono || now->unix_ms >= approved_->until.unix_ms) return false;
        }
        return !stopping_ && !ui_.stopped() && !link_->stopped() && !state_.revoked();
    }

    media::LocalObservation observe() {
        const bool visible = live() && ui_.visible() && live();
        const auto now = local_clocks().value_or(Clocks{});
        const bool consent = visible && ui_.allowed() && now.mono < visible_until_ && live();
        return {now, {config_.generation, page_complete_}, config_.rendezvous, config_.attempt,
                consent, visible, visible};
    }

    void stop(bool failed = false, std::source_location site = std::source_location::current()) {
        bad_ |= failed;
        if (stopping_) return;
        stopping_ = true;
        stop_site_ = site.line();
        if (ui_.panel_loss) panel_loss_ = ui_.panel_loss();
        stop_media_ = static_cast<unsigned>(state_.stop_facts().first_reason);
        const auto info = link_->stop_info();
        if (info) {
            stop_link_ = static_cast<unsigned>(info->reason);
            link_site_ = info->site;
        }
        // A browser-initiated drain precedes the pipe stop. Sample its ages
        // here too so it is distinguishable from an expired service grant.
        const auto sampled = local_clocks();
        const Time at = info ? info->at.mono : sampled ? sampled->mono : 0;
        const auto age = [at](Time when) -> unsigned {
            if (when <= 0 || when > at) return 9999u;
            return static_cast<unsigned>(std::min<Time>(9998, at - when));
        };
        check_age_ = age(visible_until_ - fg::visibility_ms);
        active_age_ = age(last_active_);
        pixel_age_ = age(last_pixels_);
        frame_age_ = age(last_frame_);
        paint_age_ = age(last_paint_);
        grant_age_ = age(last_grant_);
        if (surface_) pulse_sample_ = surface_->sample();
        if (desktop_) {
            const auto status = desktop_->settlement();
            stop_desktop_ = static_cast<unsigned>(status.reason);
            stop_worker_ = static_cast<unsigned>(status.worker_end);
        }
        surface_failed_ = surface_ && surface_->failure();
        renewal_.reset();
        finish_by_ = GetTickCount64() + 2500;
        if (!state_.revoked()) state_.request_stop(observe());
        link_->revoke_local();
        if (surface_) surface_->revoke();
        if (host_ && !service_stop_) {
            const auto peer = link_->make_peer(peer_, false, false);
            const auto now = local_clocks();
            auto nonce = fresh_nonce();
            if (peer && now && !nonce.empty() && nonce != config_.attempt && nonce != config_.rendezvous) {
                auto wire = host_->local_stop(nonce, *peer, now->mono);
                if (!wire.empty()) link_->send_foreground_stop(std::move(wire));
            }
        }
        ui_.hide();
    }

    bool authorize(web::Action action, web::Page page, std::string_view wire) {
        if (page.generation != config_.generation || (!page.completed && action != web::Action::startup)) return false;
        if (page.completed) page_complete_ = true;
        const auto obs = observe();
        using A = media::Action;
        switch (action) {
        case web::Action::startup: return wire == config_.attempt && state_.authorize(A::startup, obs);
        case web::Action::message: return state_.authorize(A::message, obs);
        case web::Action::prepare: return !run_.empty() && state_.authorize(A::prepare, obs);
        case web::Action::control_socket: return state_.authorize(A::control_socket, obs);
        case web::Action::media_socket: return state_.authorize(A::media_socket, obs);
        case web::Action::cleanup: return state_.authorize(A::cleanup, obs);
        case web::Action::begin: return posting_ && state_.authorize_active_post(*posting_, A::begin, wire, obs);
        case web::Action::idle: return posting_ && state_.authorize_active_post(*posting_, A::idle, wire, obs);
        case web::Action::stop: return posting_ && state_.authorize_active_post(*posting_, A::stop, wire, obs);
        case web::Action::drained: return posting_ && state_.authorize_active_post(*posting_, A::drained, wire, obs);
        case web::Action::pixels: {
            const auto p = state_.active_post_info();
            return posting_ && p && p->frame_id == request_ && p->width && p->height && p->rgba_bytes &&
                state_.authorize_active_pixels_post(*posting_, request_, *p->width, *p->height, *p->rgba_bytes, wire, obs);
        }
        }
        return false;
    }

    bool post(media::OutgoingPost kind, const std::optional<std::string>& wire) {
        if (!wire || !surface_ || posting_ || state_.active_post() != kind) return false;
        posting_ = state_.active_post_token();
        bool delivered = false;
        const bool valid = surface_->post(*wire, &delivered);
        posting_.reset();
        const auto obs = observe();
        bool committed = false;
        switch (kind) {
        case media::OutgoingPost::begin: committed = state_.finish_begin_post(delivered, obs); break;
        case media::OutgoingPost::idle: committed = state_.finish_idle_post(request_, delivered, obs); break;
        case media::OutgoingPost::stop: committed = state_.finish_stop_post(delivered, obs); break;
        case media::OutgoingPost::drained: committed = state_.finish_drained_post(delivered, obs); break;
        default: break;
        }
        return committed && valid;
    }

    void proof(const web::ProofMessage& msg) {
        using K = web::ProofKind;
        if (msg.kind == K::ready) {
            if (ready_ || !live()) { stop(true); return; }
            ready_ = true;
            return;
        }
        if (!state_.scope() || msg.run != run_) { stop(true); return; }
        if (msg.kind == K::painted) {
            if (!live() || msg.wire_frame_sequence <= last_paint_seq_ ||
                !state_.acknowledge_paint(msg.capture_grant, msg.native_frame, true, observe())) return;
            const auto pixel = frames_.paint(msg.capture_grant, msg.native_frame);
            if (!pixel) { stop(true); return; }
            last_paint_seq_ = msg.wire_frame_sequence;
            if (const auto now = local_clocks()) last_paint_ = now->mono;
            milestones_ |= 32u;
            paint_ = {desk::FrameAck::painted, true, true, config_.generation,
                      static_cast<std::uint64_t>(msg.capture_grant), pixel};
            return;
        }
        const auto kind = msg.kind == K::manifest ? media::EvidenceKind::manifest :
            msg.kind == K::stop ? media::EvidenceKind::stop : media::EvidenceKind::ended;
        const auto line = media::encode_evidence_base64url(*state_.scope(), kind, msg.encoded);
        if (!line || !(last_evidence_ = link_->send_media_evidence(*line))) { stop(true); return; }
        if (msg.kind != K::manifest) stop();
    }

    bool forward_grant(media::GrantMessage grant) {
        // The service measures from N2 PREPARE. WebView measures from H2
        // PREPARE, after the panel decision and browser startup. Count only
        // the interval between local receipt and dispatch, never pipe time.
        // Floor-rounded QPC samples can overstate an interval by <1 ms.
        if (!service_prepare_received_ || *service_prepare_received_ < 0 ||
            prepare_anchor_ < *service_prepare_received_) return false;
        const auto delay = prepare_anchor_ - *service_prepare_received_;
        const auto elapsed = h2::checked_add(grant.elapsed_since_prepare_ms, delay > 0 ? delay - 1 : 0);
        if (!elapsed) return false;
        // Preserve the signed expiry, TTL and sequence. Never include time
        // spent waiting on a capture or a queued renewal in this offset.
        grant.elapsed_since_prepare_ms = *elapsed;
        return link_->send_media_grant(grant) != 0;
    }

    void received(web::Page page, std::string_view wire) {
        if (!page.completed || page.generation != config_.generation) { stop(true); return; }
        if (const auto p = web::decode_proof(wire)) { proof(*p); return; }
        const auto msg = media::decode_production_h2(wire, h2::Sender::web);
        if (!msg || msg->run != run_ || run_.empty()) { stop(true); return; }
        const auto sample = observe();
        using K = h2::Kind;
        switch (msg->kind) {
        case K::prepared: {
            const auto peer = link_->make_peer(peer_, sample.stop_visible, sample.stop_visible);
            if (!host_ || !peer || !prepared_ || !state_.accept_prepared_wire(wire, prepare_anchor_, sample) ||
                !host_->complete_preparation(run_, msg->fields[0], msg->fields[1], *peer, sample.now.mono)) stop(true);
            break;
        }
        case K::grant: {
            const auto grant = state_.accept_grant(wire, sample);
            if (!grant) {
                if (!state_.has_deferred_begin_grant()) stop(true);
                break;
            }
            last_grant_ = sample.now.mono;
            grant_ttl_ = static_cast<unsigned>(grant->ttl_ms);
            // An echo rotates the adapter immediately. Finish the current
            // capture on its original grant before asking for that echo.
            // Both deadlines continue to run while the renewal waits.
            const auto frame = state_.pending_frame_info();
            if (frame && !frame->is_early && !frame->post_succeeded) renewal_ = *grant;
            else if (!forward_grant(*grant)) stop(true);
            break;
        }
        case K::frame:
            if (state_.accept_frame_request(wire, sample) == media::Decision::fail) stop(true);
            else last_frame_ = sample.now.mono;
            break;
        case K::released:
            if (!state_.accept_released(wire, sample)) stop(true);
            else milestones_ |= 16u;
            break;
        case K::input: {
            if (!desktop_ || !live()) break;
            const auto input = state_.begin_input(wire, sample);
            if (!input) break;
            const auto result = desktop_->inject_input({input->packet, config_.generation,
                static_cast<std::uint64_t>(input->grant_sequence)});
            const bool ok = result == desk::InputResult::injected || result == desk::InputResult::released;
            if (!state_.finish_input_injection(input->token, ok, observe()) || !ok) stop(true);
            break;
        }
        case K::drain: stop(!state_.accept_drain(wire, sample)); break;
        case K::ended: stop(!state_.accept_ended(wire, sample)); break;
        default: stop(true); break;
        }
    }

    void buffer_closed(const web::BufferClosed& notice) {
        const auto frame = state_.pending_frame_info();
        if (close_notice_ || !frame || notice.page.generation != config_.generation || notice.run != run_
            || notice.frame_id != frame->frame_id || notice.capture_grant != frame->grant_sequence) {
            stop(true);
            return;
        }
        close_notice_ = notice;
        // WebView may deliver PAINTED, INPUT or the next FRAME in the same
        // message pump. A nested RELEASED must wait for post_pixels to commit
        // and the adapter to retain the buffer. An asynchronous one need not.
        if (!posting_) complete_close();
    }

    void complete_close() {
        if (!close_notice_ || posting_) return;
        const auto notice = std::exchange(close_notice_, std::nullopt);
        const auto frame = state_.pending_frame_info();
        const bool ok = frame && (frame->post_succeeded
            ? notice->disposition == web::BufferCloseDisposition::released_and_closed && frame->release_seen
            : notice->disposition == web::BufferCloseDisposition::unissued_discarded);
        if (!state_.complete_buffer_close(ok, observe()) || !ok) { stop(true); return; }
        if (pixel_) {
            if (!desktop_ || !desktop_->notify_buffer_released(config_.generation, pixel_)) stop(true);
            pixel_ = 0;
        }
        request_ = 0;
    }

    desk::OwnerSnapshot owner_snapshot() {
        // No window or COM calls while inside adapter callbacks.
        desk::OwnerSnapshot out{};
        if (!live() || !ui_.allowed()) return out;
        const auto tick = backend_.ticks();
        const auto now = local_clocks();
        const auto grant = state_.approved_grant();
        if (!now || !grant || now->mono >= visible_until_) return out;
        const auto end = state_.effective_cutoff(*now);
        if (!end || !live()) return out;
        out.generation = config_.generation;
        out.grant_sequence = static_cast<std::uint64_t>(grant->grant_sequence);
        out.grant_deadline = to_ticks(tick, *now, grant->until);
        // The adapter freezes session_cutoff into the transport grant. Keep the
        // renewable visibility and heartbeat limits in the worker and consent
        // deadlines so a fresh CHECK + ACTIVE can move them within that grant.
        const auto& limits = state_.latest_deadlines();
        if (!limits) return {};
        out.session_cutoff = to_ticks(tick, *now, {limits->hard_until, grant->until.unix_ms});
        out.visibility_deadline = to_ticks(tick, *now, {std::min(visible_until_, end->mono), end->unix_ms});
        out.consent_deadline = to_ticks(tick, *now, *end);
        out.stop_visible = out.consent_active = out.sharing_allowed = out.session_cutoff.valid()
            && out.visibility_deadline.valid() && out.consent_deadline.valid() && out.grant_deadline.valid();
        out.painted = paint_;
        return out;
    }

    bool arm_desktop() {
        const auto owner = owner_snapshot();
        if (!owner.sharing_allowed || !owner.grant_sequence || !observe().consent_authenticated) return false;
        const desk::Grant grant{owner.grant_sequence, owner.grant_deadline};
        if (!desktop_) {
            desktop_ = std::make_unique<desk::StaffDesktopAdapter>(backend_.desktop(
                [this] { return owner_snapshot(); }, std::make_unique<Sink>(*this)));
            return desktop_->start({config_.generation, grant, config_.session, ui_.panel, capture_message})
                == desk::StartResult::started;
        }
        return desktop_->grant_sequence() == grant.sequence
            ? desktop_->refresh_visibility(grant.sequence, owner.visibility_deadline)
            : desktop_->renew(grant);
    }

    bool copy_allowed() {
        return live() && request_ && state_.can_copy_frame(request_, observe());
    }

    bool frame_matches(const desk::FrameMetadata& meta) const {
        const auto frame = state_.pending_frame_info();
        return frame && request_ == frame->frame_id && meta.generation == config_.generation &&
            meta.grant_sequence == static_cast<std::uint64_t>(frame->grant_sequence);
    }

    desk::CommitResult post_pixels(const desk::FrameMetadata& meta,
                                   const std::shared_ptr<std::vector<std::uint8_t>>& bytes) {
        milestones_ |= 4u;
        if (pixel_ || posting_ || !frame_matches(meta) || !copy_allowed()) return desk::CommitResult::failed;
        const auto wire = state_.begin_pixels_post(request_, meta.width, meta.height, bytes->size(), observe());
        if (!wire) return desk::CommitResult::failed;
        posting_ = state_.active_post_token();
        const auto result = surface_->post_pixels(*wire, bytes);
        posting_.reset();
        const bool ok = state_.finish_pixels_post(request_, result, observe());
        if (result == h2::PixelPost::not_posted && !close_notice_) state_.complete_buffer_close(true, observe());
        if (!ok || result != h2::PixelPost::posted ||
            !frames_.issue(static_cast<Time>(meta.grant_sequence), request_, meta.frame_id)) {
            stop(true);
            return desk::CommitResult::failed;
        }
        pixel_ = meta.frame_id;
        if (const auto now = local_clocks()) last_pixels_ = now->mono;
        milestones_ |= 8u;
        return desk::CommitResult::committed_retained;
    }

    bool post_idle(const desk::FrameMetadata& meta) {
        milestones_ |= 64u;
        if (!live() || !frame_matches(meta)) return false;
        const bool ok = post(media::OutgoingPost::idle, state_.begin_idle_post(request_, observe()));
        request_ = 0;
        return ok;
    }

    void initialize_surface() {
        const auto weak = this->weak_from_this();
        surface_ = backend_.surface(ui_.panel, ui_.viewport, config_.generation, config_.attempt, {
            [weak](web::Action action, web::Page page, std::string_view wire) {
                const auto self = weak.lock();
                return self && self->authorize(action, page, wire);
            },
            [weak](web::Page page, std::string_view wire) {
                if (const auto self = weak.lock()) self->received(page, wire);
            },
            [weak](const web::BufferClosed& notice) {
                if (const auto self = weak.lock()) self->buffer_closed(notice);
            }});
        if (!surface_ || !surface_->start()) stop(true);
    }

    void event(const ConnectedEvent& e) {
        if (connected_ || host_) { stop(true); return; }
        connected_ = e;
    }

    void bind_visible() {
        if (!connected_ || !ui_.show()) return;
        peer_ = connected_->peer;
        connected_.reset();
        const auto peer = link_->make_peer(peer_, true, true);
        const auto now = local_clocks();
        if (!peer || !now || !live()) { stop(true); return; }
        fg::Launch launch(config_.attempt, config_.process, config_.session, config_.dispatched_at,
                          config_.dispatched_at + tunnel_panel::offer_ms);
        host_ = fg::Host::bind(launch, *peer, now->mono);
        if (!host_ || !link_->send_panel_visible()) stop(true);
    }

    void event(const ForegroundCommandEvent& e) {
        if (!host_ || reply_ || !ui_.visible() || !live()) { stop(true); return; }
        const auto peer = link_->make_peer(e.peer, true, true);
        const auto now = local_clocks();
        if (!peer || !now || now->mono >= e.arrived_at.mono + fg::visibility_ms) { stop(true); return; }
        if (e.kind == fg::Kind::begin && !state_.confirm_foreground_begin(e.wire, observe())) { stop(true); return; }
        auto wire = host_->receive(e.wire, *peer, now->mono, now->unix_ms);
        // Only a verified service command accepted for this visible panel can
        // supply advance approval. Do not start until PREPARE_ACK commits.
        if (e.kind == fg::Kind::prepare && !wire.empty()) {
            if (service_prepare_received_) { stop(true); return; }
            service_prepare_received_ = e.arrived_at.mono;
            const auto frame = fg::decode(e.wire);
            if (!frame) { stop(true); return; }
            const auto& fields = frame->fields;
            if (!fields[0].empty()) {
                const auto expiry = *fg::positive_number(fields[5]);
                const auto left = expiry - now->unix_ms;
                if (!ui_.show_approved_staff || approved_ || left <= 0 ||
                    now->mono > std::numeric_limits<Time>::max() - left) { stop(true); return; }
                approved_ = ApprovedStaff{*fg::positive_number(fields[2]), std::string(fields[3]), {now->mono + left, expiry}};
            }
        }
        const auto visible_at = e.kind == fg::Kind::check ? std::optional<Time>{now->mono} : std::nullopt;
        reply_ = link_->send_foreground_reply(std::move(wire), e.kind, e.nonce, visible_at);
        if (!reply_) stop(true);
    }

    void event(const WriteCompletedEvent& e) {
        if (e.outcome != WriteOutcome::completed || e.indeterminate) {
            if (is_cleanup_outbound(e.kind) || !stopping_) stop(true);
            return;
        }
        if (e.cookie == last_evidence_) last_evidence_ = 0;
        if (e.cookie == settled_) settled_written_ = true;
        if (e.kind != OutboundKind::foreground_reply || stopping_) return;
        if (!reply_ || e.cookie != reply_ || !e.foreground_command || !host_ || !ui_.visible() || !live()) {
            stop(true);
            return;
        }
        reply_ = 0;
        const auto peer = link_->make_peer(e.peer, true, true);
        const auto now = local_clocks();
        if (!peer || !now || !host_->commit_reply(e.nonce, *peer, now->mono, e.visible_at)) {
            stop(true);
            return;
        }
        if (*e.foreground_command == fg::Kind::check && e.visible_at) {
            visible_until_ = *e.visible_at + fg::visibility_ms;
            link_->set_live_deadline(visible_until_);
        } else if (*e.foreground_command == fg::Kind::prepare) {
            if (approved_ && (!ui_.show_approved_staff(approved_->id, approved_->role)
                || !live() || !ui_.visible() || !ui_.allowed())) { stop(true); return; }
            if (!approved_ && (!ui_.prompt_attended || !ui_.prompt_attended()
                || !live() || !ui_.visible() || ui_.allowed())) { stop(true); return; }
            run_ = e.nonce;
        } else if (*e.foreground_command == fg::Kind::begin && !state_.commit_begun(true, observe())) {
            stop(true);
        }
    }

    void event(const MediaStageEvent& e) {
        if (!prepared_ || !state_.accept_service(e.stage, observe())) stop(true);
    }
    void event(const MediaActiveEvent& e) {
        const auto deadline = state_.accept_service(e.active, observe());
        if (!deadline) { stop(true); return; }
        last_active_ = deadline->receipt.mono;
        const auto limit = deadline->effective_mono_cutoff();
        cutoff_kind_ = limit == deadline->visible_until ? 1u
            : deadline->transport && limit == deadline->transport->until.mono ? 2u
            : limit == deadline->native_until ? 3u : limit == deadline->poll_until ? 4u
            : limit == deadline->offer_until ? 5u : 6u;
        // Publish the verified cutoff to the independent pipe thread before
        // the desktop or window APIs can block. The previous grant may be
        // nearly spent. The link still rejects any renewal after expiry.
        const auto now = local_clocks();
        const auto cutoff = now ? state_.effective_cutoff(*now) : std::nullopt;
        if (!cutoff) { stop(true); return; }
        link_->set_live_deadline(std::min(visible_until_, cutoff->mono));
        if (!live()) { stop(); return; }
        if (!state_.begin_post_succeeded()) {
            if (e.active.transport || !post(media::OutgoingPost::begin, state_.begin_begin_post(observe()))) {
                stop(!state_.revoked());
                return;
            }
            if (const auto grant = state_.take_deferred_grant(); grant && !forward_grant(*grant)) stop(true);
        }
        if (e.active.transport && live()) {
            if (!arm_desktop()) stop(true);
            else milestones_ |= 1u;
        }
    }
    void event(const ServiceRevokeEvent& e) {
        service_stop_ = true;
        if (state_.scope()) state_.accept_service(e.revoke, observe());
        stop();
    }
    void event(const StopAckEvent& e) {
        const auto peer = link_->make_peer(e.peer, false, false);
        if (peer && host_) (void)host_->accept_stop_ack(e.wire, *peer, e.arrived_at.mono);
    }
    void event(const LinkClosedEvent& e) {
        closed_ = true;
        close_reason_ = static_cast<unsigned>(e.transport_reason);
        stop(e.cleanup_overflow || !stopping_);
    }

    void drive() {
        if (!host_) { bind_visible(); return; }
        if (!ui_.visible() || !live()) { stop(); return; }
        const auto now = local_clocks();
        const auto peer = link_->make_peer(peer_, true, true);
        if (!peer || !now || !host_->observe(*peer, now->mono)) { stop(); return; }
        if (!ui_.allowed() || run_.empty()) return;
        if (!surface_) initialize_surface();
        if (!live()) return;
        if (surface_->failure()) { stop(true); return; }
        if (!ready_) return;
        if (!prepared_) {
            prepared_ = true;
            prepare_anchor_ = observe().now.mono;
            if (!surface_->post("H2 PREPARE " + run_ + " " + surface_->socket_origin())) stop(true);
            return;
        }
        if (!state_.poll(observe())) { stop(); return; }
        if (state_.latest_deadlines()) {
            const auto cutoff = state_.effective_cutoff(observe().now);
            if (!cutoff) { stop(); return; }
            link_->set_live_deadline(std::min(visible_until_, cutoff->mono));
        }
        if (!desktop_ || !live()) return;
        if (std::exchange(capture_ready_, false)) {
            const auto result = desktop_->handle_capture();
            if (result != desk::CaptureHandleResult::issued_pixels &&
                result != desk::CaptureHandleResult::forwarded_idle && result != desk::CaptureHandleResult::none) {
                // An idle capture worker can reach its grant cutoff before the
                // link watchdog. Revoke immediately in either order. An expiry
                // without lost work still permits the normal drain handshake.
                const auto status = desktop_->settlement();
                idle_capture_expiry_ = result == desk::CaptureHandleResult::worker_failed &&
                    status.reason == desk::StopReason::grant_expired && status.worker_end == CaptureEnd::deadline &&
                    !request_ && !state_.buffer_open() && !status.missing_frame && !status.missing_buffer &&
                    !status.buffer_outstanding && !status.worker_blocked;
                stop(!idle_capture_expiry_);
                return;
            }
            complete_close();
        }
        const auto frame = state_.pending_frame_info();
        if (renewal_ && live() && (!frame || frame->is_early || frame->post_succeeded)) {
            if (!state_.poll(observe()) || !live() || !forward_grant(*renewal_)) {
                stop(true);
                return;
            }
            renewal_.reset();
        }
        if (!live() || !frame || frame->is_early || frame->stage != media::FrameStage::requested || request_) return;
        request_ = frame->frame_id;
        milestones_ |= 2u;
        if (!state_.begin_frame_capture(request_, observe()) ||
            desktop_->request_frame() != desk::FrameRequestResult::requested) stop(true);
    }

    bool cleanup() {
        desk::Settlement settlement{};
        if (desktop_) {
            settlement = desktop_stopped_ ? desktop_->settle() : desktop_->stop();
            desktop_stopped_ = true;
            if (settlement.release_settled()) state_.mark_all_held_input_released();
            if (request_ && settlement.worker_joined && !state_.buffer_open()) {
                state_.cancel_frame_capture(request_, observe());
                request_ = 0;
            }
        }
        if (surface_ && state_.can_begin_stop_post(observe())) {
            if (!post(media::OutgoingPost::stop, state_.begin_stop_post(observe()))) bad_ = true;
        }
        complete_close();
        // Stop may cancel a requested frame before its worker returns. Once
        // joined, a lost frame still precludes DRAINED, but the independently
        // verified input and buffer facts must reach the service before its
        // 2.5 s deadline (also the link's own cleanup cutoff).
        const bool released = !desktop_ || (settlement.drained() && !settlement.missing_buffer);
        cleanup_steps_ = (released ? 1u : 0u) | (settlement.missing_frame ? 2u : 0u)
            | (settlement.missing_buffer ? 4u : 0u) | (settlement.worker_blocked ? 8u : 0u);
        if (released && settlement.missing_frame) bad_ = true;
        const bool quiet = released && !settlement.missing_frame;
        if (quiet && !bad_ && surface_ && state_.can_begin_drained_post(observe())) {
            if (!post(media::OutgoingPost::drained, state_.begin_drained_post(observe()))) bad_ = true;
        }
        const auto now = GetTickCount64();
        const bool timed_out = now >= finish_by_;
        // A transport timeout can strand a healthy local teardown behind a
        // missing DRAIN. The Agent stops accepting local evidence at 2.5 s,
        // as does the link. Reserve the last second for the authenticated
        // write. Never report completed work without the peer handshake.
        const bool missing_drain = (idle_capture_expiry_ || stop_link_ == static_cast<unsigned>(StopReason::deadline_expired))
            && !state_.stop_facts().peer_drain_received && now + 1000 >= finish_by_;
        if (!settled_ && !closed_ && (timed_out || (released && !state_.buffer_open() &&
            (state_.stop_facts().drained_post_succeeded || state_.phase() == media::MediaPhase::ended
                || bad_ || missing_drain)))) {
            if (auto msg = state_.settled_message()) {
                msg->work_settled &= !bad_ && !timed_out && !missing_drain && quiet && state_.stop_facts().drained_post_succeeded;
                msg->held_released &= !desktop_ || settlement.release_settled();
                msg->buffers_returned &= !desktop_ || (!settlement.buffer_outstanding && !settlement.missing_buffer);
                settled_ = link_->send_media_settled(*msg);
                if (!settled_) bad_ = true;
            }
        }
        // ENDED evidence may arrive after SETTLED has already been written.
        // Preserve the ordered cleanup stream until its final write completes.
        if (closed_ || timed_out) {
            bad_ |= last_evidence_ != 0 || (state_.scope() && (!settled_written_ || !state_.stop_facts().drained_post_succeeded));
            return true;
        }
        return settled_written_ && !last_evidence_ && state_.phase() == media::MediaPhase::ended;
    }

    void pump() {
        if (MsgWaitForMultipleObjectsEx(0, nullptr, 15, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_FAILED) stop(true);
        MSG message{};
        for (unsigned i = 0; i < 32 && PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE); ++i) {
            if (message.message == WM_QUIT) { stop(); break; }
            if (message.hwnd == ui_.panel && message.message == capture_message) { capture_ready_ = true; continue; }
            if (message.hwnd == ui_.panel && message.message == link_message) continue;
            TranslateMessage(&message);
            DispatchMessageW(&message);
            if (ui_.stopped() && !stopping_) { stop(); break; }
        }
    }

public:
    Session(Backend& backend, LinkConfig config, Controls ui) : backend_(backend), config_(std::move(config)), ui_(std::move(ui)),
        state_({config_.generation, config_.rendezvous, config_.attempt}) {}

    int run() {
        link_ = backend_.link(config_, [window = ui_.panel](std::uint64_t, WakeKind) {
            PostMessageW(window, link_message, 0, 0);
        });
        if (!link_ || !link_->start()) return 22;
        for (;;) {
            backend_.pump([this] { pump(); }, capture_ready_);
            if (ui_.stopped()) stop();
            if (link_->stopped() && !stopping_) {
                const auto info = link_->stop_info();
                service_stop_ = info && info->reason == StopReason::service_revoked;
                stop();
            }
            link_->dispatch_events([&](const LinkEvent& ev) {
                if (ev.generation() != config_.generation || (ev.is_live() && !live())) return;
                std::visit([this](const auto& value) { event(value); }, ev.payload);
            });
            complete_close();
            if (live()) drive();
            if (live() && last_grant_ && surface_ && !posting_) surface_->pulse();
            if (!live()) stop();
            if (stopping_ && cleanup()) break;
        }
        link_->shutdown();
        const auto& facts = state_.stop_facts();
        cleanup_steps_ |= (facts.stop_post_succeeded ? 16u : 0u) | (facts.peer_drain_received ? 32u : 0u)
            | (facts.drained_post_succeeded ? 64u : 0u) | (settled_written_ ? 128u : 0u)
            | (facts.bridge_ended ? 256u : 0u) | (facts.cleanup_failed ? 512u : 0u);
        backend_.report_stop(stop_site_, stop_media_, stop_link_, stop_desktop_, stop_worker_,
                             milestones_, cleanup_steps_, surface_failed_, bad_,
                             link_site_, cutoff_kind_, check_age_, active_age_, frame_age_, pixel_age_, close_reason_,
                             static_cast<unsigned>(panel_loss_), paint_age_, grant_age_, grant_ttl_, pulse_sample_);
        if (surface_) {
            surface_->close();
            const auto limit = GetTickCount64() + 10000;
            auto result = surface_->poll_cleanup();
            while (result == web::Cleanup::pending && GetTickCount64() < limit) {
                pump();
                result = surface_->poll_cleanup();
            }
            bad_ |= result != web::Cleanup::removed;
        }
        return bad_ ? 23 : 0;
    }
};
} // namespace

} // namespace frontera::staff_panel
