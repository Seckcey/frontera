#include "staff_media_state.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>

namespace {

using frontera::PacketType;
using frontera::staff_media::Action;
using frontera::staff_media::ActiveMessage;
using frontera::staff_media::ActivePostMeta;
using frontera::staff_media::Binding;
using frontera::staff_media::Clocks;
using frontera::staff_media::DeadlineDurations;
using frontera::staff_media::Decision;
using frontera::staff_media::FrameStage;
using frontera::staff_media::LocalObservation;
using frontera::staff_media::MediaPhase;
using frontera::staff_media::MediaState;
using frontera::staff_media::OutgoingPost;
using frontera::staff_media::Page;
using frontera::staff_media::PendingScope;
using frontera::staff_media::RevokeMessage;
using frontera::staff_media::Scope;
using frontera::staff_media::ServiceMessage;
using frontera::staff_media::StageMessage;
using frontera::staff_media::StopReason;
using frontera::staff_media::Time;
using frontera::staff_media::WireTransportGrant;
using frontera::staff_media::decode_idle;
using frontera::staff_media::decode_production_h2;
using frontera::staff_media::encode_grant;
using frontera::staff_media::encode_idle;
using frontera::staff_media::encode_settled;
using frontera::staff_media::make_receipt_clocks;
using frontera::tunnel_web::PixelPost;
using frontera::tunnel_web::Sender;

constexpr std::string_view kConnection = "11111111111111111111111111111111";
constexpr std::string_view kOtherConnection = "11111111111111111111111111111112";
constexpr std::string_view kAttempt = "22222222222222222222222222222222";
constexpr std::string_view kOtherAttempt = "22222222222222222222222222222223";
constexpr std::string_view kRun = "33333333333333333333333333333333";
constexpr std::string_view kOtherRun = "33333333333333333333333333333334";
constexpr std::string_view kBeginNonce = "44444444444444444444444444444444";
constexpr std::string_view kOtherBeginNonce = "44444444444444444444444444444445";
constexpr std::string_view kDrainNonce = "55555555555555555555555555555555";
constexpr std::string_view kToken16 = "BBBBBBBBBBBBBBBBBBBBBA";
constexpr std::string_view kKxKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
constexpr std::string_view kSignKey = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA";
constexpr std::uint64_t kGeneration = 7;

int g_failures = 0;

void expect(bool condition, const char* expr, int line) {
    if (!condition) {
        std::cerr << "FAIL line " << line << ": " << expr << '\n';
        ++g_failures;
    }
}

#define EXPECT(expr) expect(static_cast<bool>(expr), #expr, __LINE__)

Scope default_scope() {
    return Scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
}

Binding default_binding() {
    return Binding{kGeneration, std::string(kConnection), std::string(kAttempt)};
}

LocalObservation make_obs(
    Time mono,
    Time unix_ms,
    bool completed = true,
    bool consent = true,
    bool desktop = true,
    bool stop_visible = true,
    std::uint64_t generation = kGeneration,
    std::string_view connection = kConnection,
    std::string_view attempt = kAttempt) {
    return LocalObservation{
        Clocks{mono, unix_ms},
        Page{generation, completed},
        connection,
        attempt,
        consent,
        desktop,
        stop_visible,
    };
}

DeadlineDurations make_durations(
    Time visible_ms = 2'000,
    Time join_ms = 12'000,
    Time hard_ms = 60'000,
    Time native_ms = 30'000,
    Time poll_ms = 45'000,
    Time offer_ms = 90'000) {
    return DeadlineDurations{native_ms, poll_ms, offer_ms, hard_ms, visible_ms, join_ms};
}

StageMessage make_stage(
    Time snapshot,
    Clocks observed,
    Time visible_ms = 2'000,
    Time join_ms = 12'000,
    Time begin_ms = 2'000,
    Time hard_ms = 60'000,
    Scope scope = default_scope()) {
    return StageMessage{
        std::move(scope),
        snapshot,
        observed,
        make_durations(visible_ms, join_ms, hard_ms),
        begin_ms,
    };
}

ActiveMessage make_active_pregrant(
    Time snapshot,
    Clocks observed,
    Time visible_ms = 2'000,
    Time join_ms = 12'000,
    Time hard_ms = 60'000,
    Scope scope = default_scope()) {
    return ActiveMessage{
        std::move(scope),
        snapshot,
        observed,
        make_durations(visible_ms, join_ms, hard_ms),
        std::nullopt,
    };
}

ActiveMessage make_active_granted(
    Time snapshot,
    Clocks observed,
    Time grant_seq,
    Time transport_ms,
    Time transport_unix,
    Time visible_ms = 2'000,
    Time hard_ms = 60'000,
    Scope scope = default_scope()) {
    return ActiveMessage{
        std::move(scope),
        snapshot,
        observed,
        make_durations(visible_ms, 0, hard_ms),
        WireTransportGrant{grant_seq, transport_ms, transport_unix},
    };
}

std::string h2_prepared(std::string_view run = kRun) {
    return "H2 PREPARED " + std::string(run) + " " + std::string(kKxKey) + " " + std::string(kSignKey);
}

std::string h2_grant(Time seq, Time elapsed, Time until_unix, Time ttl, std::string_view run = kRun) {
    return "H2 GRANT " + std::string(run) + " " + std::to_string(seq) + " " + std::to_string(elapsed)
        + " " + std::to_string(until_unix) + " " + std::to_string(ttl);
}

std::string h2_frame(Time grant_seq, Time frame_id, std::string_view run = kRun) {
    return "H2 FRAME " + std::string(run) + " " + std::to_string(grant_seq) + " " + std::to_string(frame_id);
}

std::string h2_released(Time frame_id, std::string_view run = kRun) {
    return "H2 RELEASED " + std::string(run) + " " + std::to_string(frame_id);
}

std::string h2_input(Time grant_seq, std::string_view packet, std::string_view run = kRun) {
    return "H2 INPUT " + std::string(run) + " " + std::to_string(grant_seq) + " " + std::string(packet);
}

std::string h2_drain(std::string_view nonce = kDrainNonce, std::string_view run = kRun) {
    return "H2 DRAIN " + std::string(run) + " " + std::string(nonce);
}

std::string h2_ended(bool confirmed, std::string_view run = kRun) {
    return "H2 ENDED " + std::string(run) + (confirmed ? " 1" : " 0");
}

std::string service_stage_wire(
    Time snapshot,
    Clocks observed,
    Time visible_ms = 2'000,
    Time join_ms = 12'000,
    Time begin_ms = 2'000,
    Time hard_ms = 60'000,
    Scope scope = default_scope()) {
    return "FRONTERA-MEDIA-2 STAGE " + scope.attempt + " " + scope.run + " " + scope.begin_nonce
        + " " + std::to_string(snapshot)
        + " " + std::to_string(observed.mono)
        + " " + std::to_string(observed.unix_ms)
        + " 30000 45000 90000"
        + " " + std::to_string(hard_ms)
        + " " + std::to_string(visible_ms)
        + " " + std::to_string(join_ms)
        + " " + std::to_string(begin_ms) + "\n";
}

std::string service_active_pregrant_wire(
    Time snapshot,
    Clocks observed,
    Time visible_ms = 2'000,
    Time join_ms = 12'000,
    Time hard_ms = 60'000,
    Scope scope = default_scope()) {
    return "FRONTERA-MEDIA-2 ACTIVE " + scope.attempt + " " + scope.run + " " + scope.begin_nonce
        + " " + std::to_string(snapshot)
        + " " + std::to_string(observed.mono)
        + " " + std::to_string(observed.unix_ms)
        + " 30000 45000 90000"
        + " " + std::to_string(hard_ms)
        + " " + std::to_string(visible_ms)
        + " " + std::to_string(join_ms)
        + " 0 0 0\n";
}

std::string service_active_granted_wire(
    Time snapshot,
    Clocks observed,
    Time grant_seq,
    Time transport_ms,
    Time transport_unix,
    Time visible_ms = 2'000,
    Time hard_ms = 60'000,
    Scope scope = default_scope(),
    Time join_ms = 0) {
    return "FRONTERA-MEDIA-2 ACTIVE " + scope.attempt + " " + scope.run + " " + scope.begin_nonce
        + " " + std::to_string(snapshot)
        + " " + std::to_string(observed.mono)
        + " " + std::to_string(observed.unix_ms)
        + " 30000 45000 90000"
        + " " + std::to_string(hard_ms)
        + " " + std::to_string(visible_ms)
        + " " + std::to_string(join_ms)
        + " " + std::to_string(grant_seq)
        + " " + std::to_string(transport_ms)
        + " " + std::to_string(transport_unix) + "\n";
}

std::string service_revoke_wire(Scope scope = default_scope()) {
    return "FRONTERA-MEDIA-2 REVOKE " + scope.attempt + " " + scope.run + " " + scope.begin_nonce + "\n";
}

std::string foreground_begin_wire(
    Time expires_unix,
    std::string_view begin_nonce = kBeginNonce,
    std::string_view attempt = kAttempt,
    std::string_view viewer_url = "https://viewer.example.com",
    std::string_view socket_url = "wss://media.example.com",
    std::string_view token16 = kToken16,
    std::string_view kx1 = kKxKey,
    std::string_view sign1 = kSignKey,
    std::string_view kx2 = kKxKey,
    std::string_view sign2 = kSignKey) {
    return "FRONTERA-TUNNEL-2 BEGIN " + std::string(begin_nonce)
        + " HOST " + std::string(attempt)
        + " " + std::string(token16)
        + " " + std::string(kx1) + " " + std::string(sign1)
        + " " + std::to_string(expires_unix)
        + " " + std::string(viewer_url) + " " + std::string(socket_url) + " "
        + std::string(kx2) + " " + std::string(sign2) + "\n";
}

std::string expected_h2_begin(
    Time expires_unix,
    std::string_view run = kRun,
    std::string_view attempt = kAttempt,
    std::string_view viewer_url = "https://viewer.example.com",
    std::string_view socket_url = "wss://media.example.com",
    std::string_view token16 = kToken16,
    std::string_view kx1 = kKxKey,
    std::string_view sign1 = kSignKey,
    std::string_view kx2 = kKxKey,
    std::string_view sign2 = kSignKey) {
    return "H2 BEGIN " + std::string(run)
        + " HOST " + std::string(attempt)
        + " " + std::string(token16)
        + " " + std::string(kx1) + " " + std::string(sign1)
        + " " + std::to_string(expires_unix)
        + " " + std::string(viewer_url) + " " + std::string(socket_url) + " "
        + std::string(kx2) + " " + std::string(sign2);
}

// Brings a fresh MediaState to active_pending via the strict positive path:
// PREPARED -> provisional STAGE -> authenticated N2 BEGIN -> explicit BEGUN commit
// -> exact paired H2 BEGIN post -> ACTIVE pregrant at mono=1200, unix=100200, prepare_anchor=1000.
void advance_to_active_pending(MediaState& state) {
    EXPECT(state.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
    EXPECT(state.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
    EXPECT(state.provisional_stage() && !state.begin_confirmed());
    EXPECT(state.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
    EXPECT(state.foreground_begin_authenticated() && !state.begun_committed());
    EXPECT(state.commit_begun(true, make_obs(1'140, 100'140)));
    EXPECT(state.phase() == MediaPhase::begun_committed);
    const auto begin_wire = state.begin_begin_post(make_obs(1'150, 100'150));
    EXPECT(begin_wire.has_value() && *begin_wire == expected_h2_begin(160'050));
    EXPECT(state.finish_begin_post(true, make_obs(1'160, 100'160)));
    EXPECT(state.begin_post_succeeded());
    EXPECT(state.accept_service(make_active_pregrant(2, Clocks{1'180, 100'180}), make_obs(1'200, 100'200)).has_value());
    EXPECT(state.phase() == MediaPhase::active_pending);
}

// Brings a fresh MediaState to active_granted (grant 1) at mono=1300, unix=100300.
void advance_to_active_granted(MediaState& state) {
    advance_to_active_pending(state);
    const auto grant = state.accept_grant(h2_grant(1, 250, 103'250, 3'000), make_obs(1'250, 100'250));
    EXPECT(grant.has_value());
    EXPECT(encode_grant(*grant).has_value());
    const auto echoed = state.accept_service(
        make_active_granted(3, Clocks{1'280, 100'280}, 1, 2'970, 103'250),
        make_obs(1'300, 100'300));
    EXPECT(echoed.has_value());
    EXPECT(state.phase() == MediaPhase::active_granted);
    EXPECT(state.approved_grant_sequence() == std::optional<Time>{1});
}

void test_lifecycle_and_production_h2_helpers() {
    // Production H2 helper rejects loopback endpoints and accepts production hostnames.
    const std::string prod_prepare = "H2 PREPARE " + std::string(kRun) + " wss://media.example.com";
    const std::string loop_prepare = "H2 PREPARE " + std::string(kRun) + " wss://127.0.0.1:8443";
    EXPECT(decode_production_h2(prod_prepare, Sender::native).has_value());
    EXPECT(!decode_production_h2(loop_prepare, Sender::native).has_value());

    const std::string prod_begin = "H2 BEGIN " + std::string(kRun)
        + " HOST " + std::string(kAttempt)
        + " " + std::string(kToken16)
        + " " + std::string(kKxKey) + " " + std::string(kSignKey)
        + " 105000 https://viewer.example.com wss://media.example.com "
        + std::string(kKxKey) + " " + std::string(kSignKey);
    const std::string loop_begin = "H2 BEGIN " + std::string(kRun)
        + " HOST " + std::string(kAttempt)
        + " " + std::string(kToken16)
        + " " + std::string(kKxKey) + " " + std::string(kSignKey)
        + " 105000 https://127.0.0.1:8443 wss://127.0.0.1:8444 "
        + std::string(kKxKey) + " " + std::string(kSignKey);
    EXPECT(decode_production_h2(prod_begin, Sender::native).has_value());
    EXPECT(!decode_production_h2(loop_begin, Sender::native).has_value());

    // Canonical IDLE helper round-trip and rejection of malformed inputs.
    const auto idle_wire = encode_idle(kRun, 1, 1);
    EXPECT(idle_wire.has_value());
    EXPECT(*idle_wire == "H2 IDLE " + std::string(kRun) + " 1 1");
    const auto decoded_idle = decode_idle(*idle_wire);
    EXPECT(decoded_idle.has_value());
    EXPECT(decoded_idle->run == kRun && decoded_idle->grant_sequence == 1 && decoded_idle->frame_id == 1);
    EXPECT(!decode_idle("H2 IDLE " + std::string(kRun) + " 0 1").has_value());
    EXPECT(!decode_idle("H2 IDLE " + std::string(kRun) + " 1 1 ").has_value());
    EXPECT(!decode_idle("H2 IDLE " + std::string(kRun) + " 1 1\n").has_value());
    EXPECT(!encode_idle("not-a-nonce", 1, 1).has_value());
    EXPECT(!encode_idle(kRun, 0, 1).has_value());

    // Full happy path from WAIT -> PREPARED -> STAGE -> BEGUN-committed -> ACTIVE pending
    // -> exact grant-approved -> FRAME -> PIXELS -> RELEASED -> Close -> Paint -> Input -> Stop -> DRAINED -> ENDED.
    MediaState state(default_binding());
    EXPECT(state.phase() == MediaPhase::waiting);
    EXPECT(!state.revoked());

    // QPC tick conversion from staff_media_protocol.hpp feeds directly into LocalObservation.
    const auto clocks0 = make_receipt_clocks(10'000'000, 10'000'000, 100'000);
    EXPECT(clocks0.has_value() && clocks0->mono == 1'000 && clocks0->unix_ms == 100'000);
    const LocalObservation startup_obs{*clocks0, Page{kGeneration, false}, kConnection, kAttempt, true, true, true};
    EXPECT(state.authorize(Action::startup, startup_obs));
    EXPECT(!state.sockets_allowed(make_obs(1'000, 100'000)));
    EXPECT(state.authorize(Action::prepare, make_obs(1'000, 100'000)));

    // WAIT -> PREPARED via H2 PREPARED wire.
    EXPECT(state.accept_prepared_wire(h2_prepared(), 1'000, make_obs(1'000, 100'000)));
    EXPECT(state.phase() == MediaPhase::prepared);
    EXPECT(state.run() == kRun);
    EXPECT(state.prepare_anchor_mono() == 1'000);

    // PREPARED -> provisional STAGE.
    const auto stage_proj = state.accept_service(
        ServiceMessage{make_stage(1, Clocks{1'050, 100'050})},
        make_obs(1'100, 100'100));
    EXPECT(stage_proj.has_value());
    EXPECT(state.phase() == MediaPhase::staged && state.provisional_stage() && !state.begin_confirmed());
    EXPECT(state.begin_nonce() == kBeginNonce);
    EXPECT(!state.authorize(Action::begin, make_obs(1'110, 100'110)));

    // Provisional STAGE -> authenticated canonical N2 BEGIN -> explicit local BEGUN commit -> exact H2 BEGIN post.
    EXPECT(state.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
    EXPECT(state.phase() == MediaPhase::staged && !state.provisional_stage()
        && state.foreground_begin_authenticated() && !state.begun_committed());
    EXPECT(!state.authorize(Action::begin, make_obs(1'130, 100'130)));
    EXPECT(state.commit_begun(true, make_obs(1'140, 100'140)));
    EXPECT(state.phase() == MediaPhase::begun_committed && state.begin_confirmed());
    EXPECT(state.authorize(Action::begin, make_obs(1'145, 100'145)));
    EXPECT(!state.sockets_allowed(make_obs(1'145, 100'145)));

    const auto begin_wire = state.begin_begin_post(make_obs(1'150, 100'150));
    EXPECT(begin_wire.has_value() && *begin_wire == expected_h2_begin(160'050));
    EXPECT(state.active_post() == std::optional<OutgoingPost>{OutgoingPost::begin});
    const auto begin_tok = state.active_post_token();
    EXPECT(begin_tok.has_value() && *begin_tok != 0);
    EXPECT(!state.authorize(Action::begin, make_obs(1'152, 100'152)));
    EXPECT(state.authorize_active_post(*begin_tok, Action::begin, *begin_wire, make_obs(1'155, 100'155)));
    EXPECT(state.sockets_allowed(make_obs(1'155, 100'155)));
    EXPECT(state.finish_begin_post(true, make_obs(1'160, 100'160)));
    EXPECT(state.begin_post_succeeded());
    EXPECT(!state.has_active_post());
    EXPECT(!state.authorize(Action::begin, make_obs(1'165, 100'165)));

    // BEGUN-committed -> ACTIVE pending.
    const auto active_pre = state.accept_service(
        ServiceMessage{make_active_pregrant(2, Clocks{1'180, 100'180})},
        make_obs(1'200, 100'200));
    EXPECT(active_pre.has_value());
    EXPECT(state.phase() == MediaPhase::active_pending);
    EXPECT(state.sockets_allowed(make_obs(1'210, 100'210)));
    EXPECT(state.authorize(Action::control_socket, make_obs(1'210, 100'210)));
    EXPECT(state.authorize(Action::media_socket, make_obs(1'210, 100'210)));

    // Verified H2 GRANT -> pending -> exact service echo -> active_granted.
    const auto grant1 = state.accept_grant(h2_grant(1, 250, 103'250, 3'000), make_obs(1'250, 100'250));
    EXPECT(grant1.has_value());
    EXPECT(state.pending_grant_sequence() == std::optional<Time>{1});
    EXPECT(!state.approved_grant_sequence().has_value());
    EXPECT(state.phase() == MediaPhase::active_pending);

    const auto encoded_grant = encode_grant(*grant1);
    EXPECT(encoded_grant.has_value());

    const auto active_granted = state.accept_service(
        ServiceMessage{make_active_granted(3, Clocks{1'280, 100'280}, 1, 2'970, 103'250)},
        make_obs(1'300, 100'300));
    EXPECT(active_granted.has_value());
    EXPECT(state.phase() == MediaPhase::active_granted);
    EXPECT(state.approved_grant_sequence() == std::optional<Time>{1});
    EXPECT(!state.pending_grant_sequence().has_value());

    // Frame -> capture -> copy -> PIXELS -> RELEASED -> Close -> Paint -> Input.
    EXPECT(state.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
    EXPECT(state.begin_frame_capture(1, make_obs(1'320, 100'320)));
    EXPECT(state.can_copy_frame(1, make_obs(1'330, 100'330)));
    EXPECT(state.authorize(Action::pixels, make_obs(1'330, 100'330)));

    const auto pixels_wire = state.begin_pixels_post(1, 64, 32, 64u * 32u * 4u, make_obs(1'340, 100'340));
    EXPECT(pixels_wire.has_value());
    EXPECT(state.buffer_open());
    const auto pixels_tok = state.active_post_token();
    EXPECT(pixels_tok.has_value());
    EXPECT(!state.authorize(Action::pixels, make_obs(1'342, 100'342)));
    EXPECT(state.authorize_active_pixels_post(
        *pixels_tok, 1, 64, 32, 64u * 32u * 4u, *pixels_wire, make_obs(1'345, 100'345)));
    EXPECT(state.finish_pixels_post(1, PixelPost::posted, make_obs(1'350, 100'350)));
    EXPECT(!state.buffer_ready_to_close());
    EXPECT(state.accept_released(h2_released(1), make_obs(1'360, 100'360)));
    EXPECT(state.buffer_ready_to_close());
    EXPECT(state.complete_buffer_close(true, make_obs(1'370, 100'370)));
    EXPECT(!state.buffer_open());
    EXPECT(state.frame_metadata_count() == 1);

    EXPECT(state.acknowledge_paint(1, 1, true, make_obs(1'380, 100'380)));
    EXPECT(state.first_paint_accepted());
    EXPECT(state.last_painted_grant() == 1 && state.last_painted_frame() == 1);

    const auto move_in = state.begin_input(h2_input(1, "move 120 240"), make_obs(1'390, 100'390));
    EXPECT(move_in.has_value() && move_in->packet.type == PacketType::move);
    EXPECT(state.finish_input_injection(move_in->token, true, make_obs(1'395, 100'395)));

    // Clean stop -> DRAIN -> DRAINED -> ENDED -> SETTLED.
    state.request_stop(make_obs(1'400, 100'400));
    EXPECT(state.phase() == MediaPhase::draining);
    EXPECT(state.revoked());
    EXPECT(!state.sockets_allowed(make_obs(1'405, 100'405)));

    const auto stop_wire = state.begin_stop_post(make_obs(1'410, 100'410));
    EXPECT(stop_wire.has_value() && *stop_wire == "H2 STOP " + std::string(kRun));
    const auto stop_tok = state.active_post_token();
    EXPECT(stop_tok.has_value());
    EXPECT(!state.authorize(Action::stop, make_obs(1'412, 100'412)));
    EXPECT(state.authorize_active_post(*stop_tok, Action::stop, *stop_wire, make_obs(1'415, 100'415)));
    EXPECT(state.finish_stop_post(true, make_obs(1'420, 100'420)));
    EXPECT(state.accept_drain(h2_drain(), make_obs(1'430, 100'430)));

    const auto settled = state.settled_message();
    EXPECT(settled.has_value() && settled->work_settled && settled->held_released && settled->buffers_returned);
    EXPECT(encode_settled(*settled).has_value());

    const auto drained_wire = state.begin_drained_post(make_obs(1'440, 100'440));
    EXPECT(drained_wire.has_value() && *drained_wire == "H2 DRAINED " + std::string(kRun) + " " + std::string(kDrainNonce));
    const auto drained_tok = state.active_post_token();
    EXPECT(drained_tok.has_value());
    EXPECT(!state.authorize(Action::drained, make_obs(1'442, 100'442)));
    EXPECT(state.authorize_active_post(*drained_tok, Action::drained, *drained_wire, make_obs(1'445, 100'445)));
    EXPECT(state.finish_drained_post(true, make_obs(1'450, 100'450)));
    EXPECT(state.phase() == MediaPhase::drained);
    EXPECT(state.accept_ended(h2_ended(true), make_obs(1'460, 100'460)));
    EXPECT(state.phase() == MediaPhase::ended);
    EXPECT(state.stop_facts().peer_reported_end_clean && !state.stop_facts().end_uncertain);
}

void test_invalid_phase_shortcuts() {
    // STAGE before PREPARED.
    {
        MediaState s(default_binding());
        EXPECT(!s.accept_service(make_stage(1, Clocks{1'000, 100'000}), make_obs(1'050, 100'050)).has_value());
        EXPECT(s.revoked());
        EXPECT(!s.scope().has_value());
    }
    // ACTIVE before BEGUN-committed.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
        EXPECT(!s.accept_service(make_active_pregrant(2, Clocks{1'120, 100'120}), make_obs(1'150, 100'150)).has_value());
        EXPECT(s.revoked());
    }
    // STAGE after BEGUN-committed.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'150, 100'150)));
        EXPECT(!s.accept_service(make_stage(2, Clocks{1'160, 100'160}), make_obs(1'200, 100'200)).has_value());
        EXPECT(s.revoked());
    }
    // Granted ACTIVE directly from BEGUN-committed without ACTIVE pending + H2 GRANT.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'150, 100'150)));
        EXPECT(s.begin_begin_post(make_obs(1'160, 100'160)).has_value());
        EXPECT(s.finish_begin_post(true, make_obs(1'170, 100'170)));
        EXPECT(!s.accept_service(
            make_active_granted(2, Clocks{1'180, 100'180}, 1, 2'900, 103'080),
            make_obs(1'200, 100'200)).has_value());
        EXPECT(s.revoked());
    }
    // H2 GRANT before ACTIVE.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.begin_begin_post(make_obs(1'145, 100'145)).has_value());
        EXPECT(s.finish_begin_post(true, make_obs(1'150, 100'150)));
        EXPECT(!s.accept_grant(h2_grant(1, 150, 103'150, 3'000), make_obs(1'160, 100'160)).has_value());
        EXPECT(s.revoked());
    }
}

void test_bindings_and_local_conditions() {
    // Fail-closed on invalid initial bindings.
    {
        MediaState bad_gen(Binding{0, std::string(kConnection), std::string(kAttempt)});
        EXPECT(bad_gen.revoked() && bad_gen.cleanup_failed() && !bad_gen.browser_usable());
        MediaState bad_conn(Binding{kGeneration, "bad", std::string(kAttempt)});
        EXPECT(bad_conn.revoked() && bad_conn.cleanup_failed());
        MediaState bad_att(Binding{kGeneration, std::string(kConnection), "00000000000000000000000000000000"});
        EXPECT(bad_att.revoked() && bad_att.cleanup_failed());
    }
    // Generation mismatch revokes and fails cleanup.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.poll(make_obs(1'310, 100'310, true, true, true, true, kGeneration + 1)));
        EXPECT(s.revoked() && s.cleanup_failed() && s.stop_facts().first_reason == StopReason::binding_mismatch);
    }
    // Connection mismatch revokes and fails cleanup.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.poll(make_obs(1'310, 100'310, true, true, true, true, kGeneration, kOtherConnection, kAttempt)));
        EXPECT(s.revoked() && s.cleanup_failed() && s.stop_facts().first_reason == StopReason::binding_mismatch);
    }
    // Attempt mismatch revokes and fails cleanup.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.poll(make_obs(1'310, 100'310, true, true, true, true, kGeneration, kConnection, kOtherAttempt)));
        EXPECT(s.revoked() && s.cleanup_failed() && s.stop_facts().first_reason == StopReason::binding_mismatch);
    }
    // Page completion regression after page was completed faults browser usability.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.poll(make_obs(1'310, 100'310, false, true, true, true)));
        EXPECT(s.revoked() && s.cleanup_failed() && !s.browser_usable());
    }
    // Scope binding: mismatched run on STAGE / H2 GRANT / H2 FRAME / H2 DRAIN rejected.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        const Scope wrong_run{std::string(kAttempt), std::string(kOtherRun), std::string(kBeginNonce)};
        EXPECT(!s.accept_service(
            make_stage(1, Clocks{1'050, 100'050}, 2'000, 12'000, 2'000, 60'000, wrong_run),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::binding_mismatch);
    }
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(!s.accept_grant(h2_grant(1, 250, 103'250, 3'000, kOtherRun), make_obs(1'250, 100'250)).has_value());
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1, kOtherRun), make_obs(1'310, 100'310)) == Decision::fail);
        EXPECT(s.revoked());
        EXPECT(!s.accept_drain(h2_drain(kDrainNonce, kOtherRun), make_obs(1'320, 100'320)));
        EXPECT(s.cleanup_failed());
    }
    // Scope binding: mismatched begin_nonce on second STAGE rejected; mismatched REVOKE ignored; matching REVOKE revokes.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
        const Scope wrong_begin{std::string(kAttempt), std::string(kRun), std::string(kOtherBeginNonce)};
        EXPECT(!s.accept_service(RevokeMessage{wrong_begin}, make_obs(1'110, 100'110)));
        EXPECT(!s.revoked());
        EXPECT(!s.accept_service(make_stage(2, Clocks{1'110, 100'110}, 2'000, 12'000, 2'000, 60'000, wrong_begin),
            make_obs(1'120, 100'120)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::binding_mismatch);
    }
    // Matching REVOKE sets independent service_revoked fact.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_service(RevokeMessage{default_scope()}, make_obs(1'320, 100'320)));
        EXPECT(s.revoked() && s.stop_facts().service_revoked);
        EXPECT(s.stop_facts().first_reason == StopReason::service_revoke);
        // Irrevocable: subsequent valid ACTIVE cannot revive.
        EXPECT(!s.accept_service(
            make_active_granted(4, Clocks{1'330, 100'330}, 1, 2'900, 103'250),
            make_obs(1'340, 100'340)).has_value());
    }
    // Consent, desktop, and visible Stop enforced at each use and non-reviving.
    {
        MediaState s1(default_binding());
        advance_to_active_granted(s1);
        EXPECT(!s1.poll(make_obs(1'310, 100'310, true, false, true, true)));
        EXPECT(s1.revoked() && s1.stop_facts().first_reason == StopReason::consent_lost);
        EXPECT(!s1.poll(make_obs(1'320, 100'320, true, true, true, true)));

        MediaState s2(default_binding());
        advance_to_active_granted(s2);
        EXPECT(s2.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s2.begin_frame_capture(1, make_obs(1'320, 100'320)));
        // Desktop lost at copy boundary blocks copy and revokes.
        EXPECT(!s2.can_copy_frame(1, make_obs(1'330, 100'330, true, true, false, true)));
        EXPECT(s2.revoked() && s2.stop_facts().first_reason == StopReason::desktop_lost);

        MediaState s3(default_binding());
        advance_to_active_granted(s3);
        EXPECT(s3.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s3.begin_frame_capture(1, make_obs(1'320, 100'320)));
        // Visible Stop lost at pixels boundary blocks pixels and revokes.
        EXPECT(!s3.begin_pixels_post(1, 32, 32, 32u * 32u * 4u, make_obs(1'330, 100'330, true, true, true, false)).has_value());
        EXPECT(s3.revoked() && s3.stop_facts().first_reason == StopReason::stop_not_visible);
        EXPECT(!s3.buffer_open());
    }
}

void test_deadlines_caps_transit_and_nonreviving() {
    // 2s visibility, 2s begin, 12s join, 30m hard, 3s transport caps enforced.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        // visible_ms > 2000 rejected without binding scope.
        EXPECT(!s.accept_service(make_stage(1, Clocks{1'050, 100'050}, 2'001), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.revoked() && !s.scope().has_value());
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        // begin_ms > 2000 rejected.
        EXPECT(!s.accept_service(make_stage(1, Clocks{1'050, 100'050}, 2'000, 12'000, 2'001), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        // join_ms > 12000 rejected.
        EXPECT(!s.accept_service(make_stage(1, Clocks{1'050, 100'050}, 2'000, 12'001, 2'000), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        // hard_ms > 1'800'000 rejected.
        EXPECT(!s.accept_service(make_stage(1, Clocks{1'050, 100'050}, 2'000, 12'000, 2'000, 1'800'001),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        // H2 GRANT ttl > 3000 rejected.
        EXPECT(!s.accept_grant(h2_grant(1, 250, 103'500, 3'001), make_obs(1'250, 100'250)).has_value());
        EXPECT(s.revoked());
    }

    // Transit deduction + clipping of begin_until, join_until, hard_until + nonreviving prior minimum.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        // observed at 1000, receipt at 1200 => transit = 200ms => visible_until = 1200 + (2000 - 200) = 3000,
        // begin_until = 1200 + (1500 - 200) = 2500, join_until = 1200 + (5000 - 200) = 6000, hard_until = 1200 + (8000 - 200) = 9000.
        const auto p1 = s.accept_service(
            make_stage(1, Clocks{1'000, 100'000}, 2'000, 5'000, 1'500, 8'000),
            make_obs(1'200, 100'200));
        EXPECT(p1.has_value());
        EXPECT(p1->visible_until == 3'000);
        EXPECT(p1->begin_until == 2'500);
        EXPECT(p1->join_until == 6'000);
        EXPECT(p1->hard_until == 9'000);

        // Second STAGE tries to extend begin_until, join_until, hard_until => all three stay clipped.
        const auto p2 = s.accept_service(
            make_stage(2, Clocks{1'400, 100'400}, 2'000, 12'000, 2'000, 60'000),
            make_obs(1'400, 100'400));
        EXPECT(p2.has_value());
        EXPECT(p2->begin_until == 2'500);
        EXPECT(p2->join_until == 6'000);
        EXPECT(p2->hard_until == 9'000);

        // Authenticate canonical N2 BEGIN and commit BEGUN at 2400 (< 2500), then let begin_until
        // expire at 2500 before ACTIVE arrives: nonreviving prior minimum blocks late ACTIVE at 2500.
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'000), make_obs(2'350, 101'350)));
        EXPECT(s.commit_begun(true, make_obs(2'400, 101'400)));
        EXPECT(!s.accept_service(
            make_active_pregrant(3, Clocks{2'500, 101'500}),
            make_obs(2'500, 101'500)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::deadline_expired);
    }

    // Nonreviving prior visibility cutoff in active_granted.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        // Snapshot 3 observed at 1280 with visible_ms=2000 => visible_until = 3280.
        EXPECT(s.poll(make_obs(3'279, 102'279)));
        // At 3280 prior visibility cutoff expired; fresh service ACTIVE at 3280 must NOT revive.
        EXPECT(!s.accept_service(
            make_active_granted(4, Clocks{3'280, 102'280}, 1, 100, 103'250),
            make_obs(3'280, 102'280)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::deadline_expired);
    }

    // Authenticated N2 BEGIN UTC hard expiry cap enforced.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(101'000), make_obs(1'140, 100'140)));
        EXPECT(s.commit_begun(true, make_obs(1'150, 100'150)));
        EXPECT(s.accept_service(make_active_pregrant(2, Clocks{1'180, 100'180}), make_obs(1'200, 100'200)).has_value());
        EXPECT(s.poll(make_obs(1'999, 100'999)));
        EXPECT(!s.poll(make_obs(2'000, 101'000)));
        EXPECT(s.revoked());
    }
}

void test_clock_rollback_and_stalled_utc() {
    // QPC rollback in PREPARED (before first STAGE).
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(!s.poll(make_obs(999, 100'001)));
        EXPECT(s.revoked() && s.cleanup_failed() && s.stop_facts().first_reason == StopReason::clock_fault);
    }
    // UTC rollback in active_granted.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.poll(make_obs(1'350, 100'299)));
        EXPECT(s.revoked() && s.cleanup_failed() && s.stop_facts().first_reason == StopReason::clock_fault);
    }
    // Clock rollback during draining blocks DRAINED.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        s.request_stop(make_obs(1'400, 100'400));
        const auto stop_wire = s.begin_stop_post(make_obs(1'410, 100'410));
        EXPECT(stop_wire.has_value());
        EXPECT(s.finish_stop_post(true, make_obs(1'420, 100'420)));
        EXPECT(s.accept_drain(h2_drain(), make_obs(1'430, 100'430)));
        EXPECT(!s.begin_drained_post(make_obs(1'429, 100'431)).has_value());
        EXPECT(s.cleanup_failed() && !s.browser_usable());
        EXPECT(!s.begin_drained_post(make_obs(1'440, 100'440)).has_value());
    }
    // Service observed clock rollback and receipt.mono < observed.mono rejected.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        // Snapshot 3 had observed={1280, 100280}; observed={1279, 100290} rolls back mono.
        EXPECT(!s.accept_service(
            make_active_granted(4, Clocks{1'279, 100'290}, 1, 2'900, 103'250),
            make_obs(1'350, 100'350)).has_value());
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        // receipt.mono (1350) < observed.mono (1360).
        EXPECT(!s.accept_service(
            make_active_granted(4, Clocks{1'360, 100'360}, 1, 2'900, 103'250),
            make_obs(1'350, 100'350)).has_value());
        EXPECT(s.revoked());
    }
    // UTC stalled while QPC advances: effective UTC floor still advances and expires grant + FrameMetadata.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        // Grant 1 with until_unix = 101'000 (750ms remaining on UTC), ttl = 3000.
        const auto grant = s.accept_grant(h2_grant(1, 250, 101'000, 3'000), make_obs(1'250, 100'250));
        EXPECT(grant.has_value());
        EXPECT(s.accept_service(
            make_active_granted(3, Clocks{1'280, 100'280}, 1, 720, 101'000),
            make_obs(1'300, 100'300)).has_value());
        // Post, release, and close a frame whose not_after_unix = 101'000.
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
        EXPECT(s.accept_released(h2_released(1), make_obs(1'350, 100'350)));
        EXPECT(s.complete_buffer_close(true, make_obs(1'360, 100'360)));
        EXPECT(s.frame_metadata_count() == 1);

        // Local UTC stalls at 100'360 while QPC advances to 2'000 => effective_unix = 101'000 => EXPIRED!
        EXPECT(!s.acknowledge_paint(1, 1, true, make_obs(2'000, 100'360)));
        EXPECT(s.revoked() && s.frame_metadata_count() == 0);
    }
    // QPC stalled while UTC jumps past transport_unix => immediately expires!
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.poll(make_obs(1'300, 103'250)));
        EXPECT(s.revoked());
    }
    // UTC stalled during draining: drain_ms (2500ms) still expires on monotonic QPC.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        s.request_stop(make_obs(1'400, 100'400));
        EXPECT(s.begin_stop_post(make_obs(1'410, 100'410)).has_value());
        EXPECT(s.finish_stop_post(true, make_obs(1'420, 100'420)));
        EXPECT(s.accept_drain(h2_drain(), make_obs(1'430, 100'430)));
        // UTC frozen at 100'430, QPC advances by 2500ms from revoked_at (1400 -> 3900).
        EXPECT(!s.begin_drained_post(make_obs(3'900, 100'430)).has_value());
        EXPECT(s.cleanup_failed());
    }
}

void test_stale_echo_and_grant_flow() {
    // Unsolicited grant echo in active_pending (before H2 GRANT) rejected.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(!s.accept_service(
            make_active_granted(3, Clocks{1'250, 100'250}, 1, 2'900, 103'150),
            make_obs(1'260, 100'260)).has_value());
        EXPECT(s.revoked());
    }
    // Wrong grant sequence echo (pending=1, service echoes 2) rejected.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(s.accept_grant(h2_grant(1, 250, 103'250, 3'000), make_obs(1'250, 100'250)).has_value());
        EXPECT(!s.accept_service(
            make_active_granted(3, Clocks{1'280, 100'280}, 2, 2'970, 103'250),
            make_obs(1'300, 100'300)).has_value());
        EXPECT(s.revoked());
    }
    // Extended transport_unix or transport_ms beyond H2 GRANT rejected.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(s.accept_grant(h2_grant(1, 250, 102'250, 2'000), make_obs(1'250, 100'250)).has_value());
        EXPECT(!s.accept_service(
            make_active_granted(3, Clocks{1'280, 100'280}, 1, 2'000, 102'251),
            make_obs(1'300, 100'300)).has_value());
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(s.accept_grant(h2_grant(1, 250, 102'250, 2'000), make_obs(1'250, 100'250)).has_value());
        EXPECT(!s.accept_service(
            make_active_granted(3, Clocks{1'280, 100'280}, 1, 2'001, 102'250),
            make_obs(1'300, 100'300)).has_value());
        EXPECT(s.revoked());
    }
    // Stale snapshot (<= last_snapshot) rejected.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.accept_service(
            make_active_granted(3, Clocks{1'310, 100'310}, 1, 2'900, 103'250),
            make_obs(1'320, 100'320)).has_value());
        EXPECT(s.revoked());
    }
    // Future H2 GRANT elapsed (prepare_anchor + elapsed > now.mono) rejected.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(!s.accept_grant(h2_grant(1, 251, 103'250, 3'000), make_obs(1'250, 100'250)).has_value());
        EXPECT(s.revoked());
    }
    // Grant delivery drift clipped by prepare_anchor + elapsed + ttl even if service echo looks longer.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        // Emitted at 1000 + 50 = 1050 with ttl=3000 => helper mono cap = 4050, helper unix cap at 1250 = 100250 + 2800 = 103050.
        const auto g = s.accept_grant(h2_grant(1, 50, 103'250, 3'000), make_obs(1'250, 100'250));
        EXPECT(g.has_value());
        const auto echoed = s.accept_service(
            make_active_granted(3, Clocks{1'280, 100'280}, 1, 2'970, 103'250),
            make_obs(1'300, 100'300));
        EXPECT(echoed.has_value() && echoed->transport.has_value());
        EXPECT(echoed->transport->until.mono == 4'050);
        EXPECT(echoed->transport->until.unix_ms == 103'050);
    }
    // Grant renewal 1 -> 2, in-flight grant 1 heartbeat preserves pending grant 2, then stale grant 1 echo rejected.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        // At 2500, web sends H2 GRANT 2 (elapsed=1500, until=104500, ttl=3000).
        const auto g2 = s.accept_grant(h2_grant(2, 1'500, 104'500, 3'000), make_obs(2'500, 101'500));
        EXPECT(g2.has_value());
        EXPECT(s.approved_grant_sequence() == std::optional<Time>{1});
        EXPECT(s.pending_grant_sequence() == std::optional<Time>{2});

        // In-flight visibility heartbeat from service still echoing grant 1: refreshes visibility & clips grant 1,
        // does NOT prematurely approve grant 2.
        const auto hb = s.accept_service(
            make_active_granted(4, Clocks{2'550, 101'550}, 1, 1'700, 103'250),
            make_obs(2'600, 101'600));
        EXPECT(hb.has_value());
        EXPECT(s.approved_grant_sequence() == std::optional<Time>{1});
        EXPECT(s.pending_grant_sequence() == std::optional<Time>{2});

        // Exact service echo for grant 2 promotes grant 2.
        const auto e2 = s.accept_service(
            make_active_granted(5, Clocks{2'650, 101'650}, 2, 2'850, 104'500),
            make_obs(2'700, 101'700));
        EXPECT(e2.has_value());
        EXPECT(s.approved_grant_sequence() == std::optional<Time>{2});
        EXPECT(!s.pending_grant_sequence().has_value());

        // Stale echo of grant 1 AFTER grant 2 was approved is rejected & revokes.
        EXPECT(!s.accept_service(
            make_active_granted(6, Clocks{2'750, 101'750}, 1, 1'500, 103'250),
            make_obs(2'800, 101'800)).has_value());
        EXPECT(s.revoked());
    }
    // Regressing from granted ACTIVE back to pre-grant ACTIVE rejected.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.accept_service(
            make_active_pregrant(4, Clocks{1'350, 100'350}),
            make_obs(1'400, 100'400)).has_value());
        EXPECT(s.revoked());
    }
}

void test_bounded_early_frame_drift_and_no_cross_grant_pixels() {
    // Bounded early FRAME + frozen original dual cutoff surviving visibility refresh without drift.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        // Active pregrant snapshot 2 observed at 1180 => visible_until = 3180.
        // FRAME before any H2 GRANT is rejected.
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'210, 100'210)) == Decision::reject);

        // H2 GRANT 1 creates pending grant 1 (until {4250, 103250}).
        EXPECT(s.accept_grant(h2_grant(1, 250, 103'250, 3'000), make_obs(1'250, 100'250)).has_value());

        // Early FRAME 1 1 accepted as deferred and freezes original dual cutoff {3180, 102180}.
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'260, 100'260)) == Decision::defer);
        EXPECT(s.has_early_frame() && !s.has_active_frame());
        const auto early_info = s.pending_frame_info();
        EXPECT(early_info.has_value() && early_info->is_early
            && early_info->stage == FrameStage::requested
            && early_info->original_cutoff.mono == 3'180
            && early_info->original_cutoff.unix_ms == 102'180);

        // Bounded early FRAME: second early FRAME rejected while first is pending.
        EXPECT(s.accept_frame_request(h2_frame(1, 2), make_obs(1'270, 100'270)) == Decision::reject);
        // Cannot capture or post IDLE for unapproved early frame.
        EXPECT(!s.begin_frame_capture(1, make_obs(1'275, 100'275)));
        EXPECT(!s.begin_idle_post(1, make_obs(1'275, 100'275)).has_value());

        // At 2200, service echoes grant 1 with refreshed visible_ms=2000 (new visible_until = 4200).
        // Early frame promotes with FROZEN original cutoff {3180, 102180}, NOT drifted to 4200!
        EXPECT(s.accept_service(
            make_active_granted(3, Clocks{2'200, 101'200}, 1, 2'050, 103'250),
            make_obs(2'200, 101'200)).has_value());
        EXPECT(!s.has_early_frame() && s.has_active_frame());
        const auto active_info = s.pending_frame_info();
        EXPECT(active_info.has_value() && !active_info->is_early
            && active_info->stage == FrameStage::requested
            && active_info->original_cutoff.mono == 3'180
            && active_info->original_cutoff.unix_ms == 102'180);

        // Begin capture at 2300, post pixels at 3100 => not_after_unix MUST be capped at 102'180 (not 103'200!).
        EXPECT(s.begin_frame_capture(1, make_obs(2'300, 101'300)));
        const auto wire = s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(3'100, 102'100));
        EXPECT(wire.has_value());
        const auto parsed = decode_production_h2(*wire, Sender::native);
        EXPECT(parsed.has_value() && parsed->numbers[4] == 102'180);
    }

    // Active frame drift prevented: visibility refresh does NOT extend an already-received frame past its original cutoff.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        // visible_until = 3280. Frame 1 freezes original_cutoff = {3280, 102280}.
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));

        // Refresh visibility at 2500 -> new visible_until = 4500 (and grant 1 valid until 4250).
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{2'500, 101'500}, 1, 1'750, 103'250),
            make_obs(2'500, 101'500)).has_value());
        // At 3280, session is still alive, yet frame 1's frozen original cutoff expired!
        EXPECT(s.poll(make_obs(3'280, 102'280)));
        EXPECT(!s.can_copy_frame(1, make_obs(3'280, 102'280)));
        EXPECT(!s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(3'280, 102'280)).has_value());
        EXPECT(!s.begin_idle_post(1, make_obs(3'280, 102'280)).has_value());
    }

    // Expired early FRAME is NOT promoted when grant echo arrives past its frozen original cutoff.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        // visible_until = 3180.
        EXPECT(s.accept_grant(h2_grant(1, 250, 103'250, 3'000), make_obs(1'250, 100'250)).has_value());
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'260, 100'260)) == Decision::defer);
        // Intermediate pre-grant visibility refresh at 2200 -> visible_until = 4200.
        EXPECT(s.accept_service(
            make_active_pregrant(3, Clocks{2'200, 101'200}),
            make_obs(2'200, 101'200)).has_value());
        // Grant 1 echo arrives at 3200 (> early frame original_cutoff 3180): early frame must drop, not promote.
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{3'200, 102'200}, 1, 1'050, 103'250),
            make_obs(3'200, 102'200)).has_value());
        EXPECT(!s.has_early_frame() && !s.has_active_frame());
        EXPECT(!s.begin_frame_capture(1, make_obs(3'210, 102'210)));
    }

    // No cross-grant pixels: frame requested/capturing under grant 1 cannot copy, post pixels, or post IDLE after grant 2 approves.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        // One pending frame: frame 2 rejected while frame 1 is pending.
        EXPECT(s.accept_frame_request(h2_frame(1, 2), make_obs(1'315, 100'315)) == Decision::reject);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));

        // Rotate grant 1 -> 2 while frame 1 is capturing.
        EXPECT(s.accept_grant(h2_grant(2, 1'400, 104'400, 3'000), make_obs(2'400, 101'400)).has_value());
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{2'450, 101'450}, 2, 2'950, 104'400),
            make_obs(2'500, 101'500)).has_value());
        EXPECT(s.approved_grant_sequence() == std::optional<Time>{2});

        // Cross-grant capture/pixels/idle MUST be refused!
        EXPECT(!s.can_copy_frame(1, make_obs(2'510, 101'510)));
        EXPECT(!s.authorize(Action::pixels, make_obs(2'510, 101'510)));
        EXPECT(!s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(2'510, 101'510)).has_value());
        EXPECT(!s.begin_idle_post(1, make_obs(2'510, 101'510)).has_value());
        EXPECT(s.cancel_frame_capture(1, make_obs(2'520, 101'520)));
        EXPECT(!s.has_pending_frame());
        EXPECT(s.revoked());
    }
}

void test_static_dxgi_idle() {
    MediaState s(default_binding());
    advance_to_active_granted(s);

    // Frame 1 resolved directly from requested stage via H2 IDLE (no fake pixels!).
    EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
    EXPECT(!s.begin_idle_post(2, make_obs(1'315, 100'315)).has_value()); // mismatched frame id
    EXPECT(s.authorize(Action::idle, make_obs(1'315, 100'315)));

    const auto idle1 = s.begin_idle_post(1, make_obs(1'320, 100'320));
    EXPECT(idle1.has_value() && *idle1 == "H2 IDLE " + std::string(kRun) + " 1 1");
    EXPECT(s.active_post() == std::optional<OutgoingPost>{OutgoingPost::idle});
    EXPECT(!s.buffer_open());

    // No crossed writes while IDLE post is in flight.
    EXPECT(!s.begin_idle_post(1, make_obs(1'325, 100'325)).has_value());
    EXPECT(!s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'325, 100'325)).has_value());

    EXPECT(s.finish_idle_post(1, true, make_obs(1'330, 100'330)));
    EXPECT(!s.has_pending_frame() && !s.has_active_post() && !s.buffer_open());
    EXPECT(s.frame_metadata_count() == 0 && !s.first_paint_accepted());

    // IDLE never satisfies paint or unlocks input.
    EXPECT(!s.acknowledge_paint(1, 1, true, make_obs(1'335, 100'335)));
    EXPECT(!s.begin_input(h2_input(1, "move 10 10"), make_obs(1'335, 100'335)).has_value());

    // Frame 2 can also resolve with H2 IDLE from capturing stage (e.g. DXGI AcquireNextFrame timeout).
    EXPECT(s.accept_frame_request(h2_frame(1, 2), make_obs(1'340, 100'340)) == Decision::accept);
    EXPECT(s.begin_frame_capture(2, make_obs(1'350, 100'350)));
    const auto idle2 = s.begin_idle_post(2, make_obs(1'360, 100'360));
    EXPECT(idle2.has_value() && *idle2 == "H2 IDLE " + std::string(kRun) + " 1 2");
    EXPECT(s.finish_idle_post(2, true, make_obs(1'370, 100'370)));
    EXPECT(!s.has_pending_frame() && !s.first_paint_accepted());

    // Failed IDLE post faults cleanly.
    EXPECT(s.accept_frame_request(h2_frame(1, 3), make_obs(1'380, 100'380)) == Decision::accept);
    EXPECT(s.begin_idle_post(3, make_obs(1'390, 100'390)).has_value());
    EXPECT(!s.finish_idle_post(3, false, make_obs(1'400, 100'400)));
    EXPECT(s.revoked() && s.uncertain_post() && s.cleanup_failed());
}

void test_early_release_paint_and_input_gating() {
    // Early RELEASED during PIXELS post + paint strictly after posted+RELEASED+Close-complete + current-grant input.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);

        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        const auto pixels = s.begin_pixels_post(1, 32, 32, 32u * 32u * 4u, make_obs(1'330, 100'330));
        EXPECT(pixels.has_value());
        EXPECT(s.buffer_open() && !s.buffer_ready_to_close());

        // Synchronous early H2 RELEASED arrives BEFORE finish_pixels_post returns.
        EXPECT(s.accept_released(h2_released(1), make_obs(1'335, 100'335)));
        // Cannot close or paint while PIXELS post is still in flight.
        EXPECT(!s.buffer_ready_to_close());
        EXPECT(!s.complete_buffer_close(true, make_obs(1'336, 100'336)));
        EXPECT(!s.acknowledge_paint(1, 1, true, make_obs(1'337, 100'337)));

        // PIXELS post returns posted => now ready to close, still NOT paint-eligible until Close completes.
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
        EXPECT(s.buffer_ready_to_close());
        EXPECT(s.frame_metadata_count() == 0);
        EXPECT(!s.acknowledge_paint(1, 1, true, make_obs(1'345, 100'345)));

        // Close completes => metadata recorded.
        EXPECT(s.complete_buffer_close(true, make_obs(1'350, 100'350)));
        EXPECT(!s.buffer_open() && s.frame_metadata_count() == 1);

        // Input before paint is rejected.
        EXPECT(!s.begin_input(h2_input(1, "move 10 20"), make_obs(1'355, 100'355)).has_value());
        // Unencrypted paint is rejected without consuming metadata.
        EXPECT(!s.acknowledge_paint(1, 1, false, make_obs(1'360, 100'360)));
        EXPECT(s.frame_metadata_count() == 1);
        // Mismatched grant or frame metadata rejected.
        EXPECT(!s.acknowledge_paint(2, 1, true, make_obs(1'362, 100'362)));
        EXPECT(!s.acknowledge_paint(1, 2, true, make_obs(1'364, 100'364)));
        // Real encrypted paint with exact matching metadata accepted!
        EXPECT(s.acknowledge_paint(1, 1, true, make_obs(1'365, 100'365)));
        EXPECT(s.first_paint_accepted() && s.frame_metadata_count() == 0);
        // Replay of already-consumed metadata rejected.
        EXPECT(!s.acknowledge_paint(1, 1, true, make_obs(1'366, 100'366)));

        // Current grant (1) input accepted; key & button presses tracked.
        const auto kdown = s.begin_input(h2_input(1, "key 65 1"), make_obs(1'370, 100'370));
        EXPECT(kdown.has_value() && s.held_keys().test(65));
        EXPECT(s.finish_input_injection(kdown->token, true, make_obs(1'375, 100'375)));
        EXPECT(s.held_keys().test(65));

        const auto bdown = s.begin_input(h2_input(1, "button 0 1"), make_obs(1'380, 100'380));
        EXPECT(bdown.has_value() && s.held_buttons().test(0));
        EXPECT(s.finish_input_injection(bdown->token, true, make_obs(1'385, 100'385)));
        EXPECT(s.held_buttons().test(0));

        // Rotate to grant 2: input with stale grant 1 MUST be rejected; input with current grant 2 accepted.
        EXPECT(s.accept_grant(h2_grant(2, 1'400, 104'400, 3'000), make_obs(2'400, 101'400)).has_value());
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{2'450, 101'450}, 2, 2'950, 104'400),
            make_obs(2'500, 101'500)).has_value());
        EXPECT(!s.begin_input(h2_input(1, "move 50 50"), make_obs(2'510, 101'510)).has_value());
        const auto rel = s.begin_input(h2_input(2, "release"), make_obs(2'520, 101'520));
        EXPECT(rel.has_value() && rel->grant_sequence == 2);
        EXPECT(s.finish_input_injection(rel->token, true, make_obs(2'525, 101'525)));
        EXPECT(!s.has_held_input());
    }

    // Premature RELEASED before PIXELS post faults cleanup.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(!s.accept_released(h2_released(1), make_obs(1'325, 100'325)));
        EXPECT(s.revoked() && s.cleanup_failed());
    }

    // Contradictory early RELEASED + PixelPost::not_posted permanently faults buffers_returned and DRAINED.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(s.accept_released(h2_released(1), make_obs(1'335, 100'335)));
        EXPECT(!s.finish_pixels_post(1, PixelPost::not_posted, make_obs(1'340, 100'340)));
        EXPECT(s.revoked() && s.uncertain_post() && s.cleanup_failed());
        EXPECT(s.buffer_ready_to_close());
        EXPECT(s.complete_buffer_close(true, make_obs(1'345, 100'345)));
        EXPECT(s.frame_metadata_count() == 0);
        EXPECT(!s.settlement_facts().buffers_returned);
    }

    // Buffer close failure blocks paint metadata and buffers_returned.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
        EXPECT(s.accept_released(h2_released(1), make_obs(1'345, 100'345)));
        EXPECT(!s.complete_buffer_close(false, make_obs(1'350, 100'350)));
        EXPECT(s.revoked() && s.cleanup_failed() && s.frame_metadata_count() == 0);
        EXPECT(!s.settlement_facts().buffers_returned);
    }

    // PixelPost::unknown + browser exit abandonment permanently prevents clean buffers_returned.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(!s.finish_pixels_post(1, PixelPost::unknown, make_obs(1'340, 100'340)));
        EXPECT(s.revoked() && s.uncertain_post() && s.cleanup_failed() && s.buffer_open());
        s.abandon_unreleased_buffer_after_browser_exit();
        EXPECT(!s.buffer_open() && !s.browser_usable() && !s.settlement_facts().buffers_returned);
    }
}

void test_crossed_writes_stop_reentry_and_drained_settlement() {
    // Crossed writes during BEGIN post + reentrant Stop during BEGIN post.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_service(make_stage(1, Clocks{1'050, 100'050}), make_obs(1'100, 100'100)).has_value());
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        const auto begin_wire = s.begin_begin_post(make_obs(1'150, 100'150));
        EXPECT(begin_wire.has_value() && *begin_wire == expected_h2_begin(160'050));
        EXPECT(!s.begin_begin_post(make_obs(1'155, 100'155)).has_value());

        // Reentrant Stop while BEGIN post is in flight: revokes immediately, STOP post waits for BEGIN post to return.
        s.request_stop(make_obs(1'160, 100'160));
        EXPECT(s.revoked() && s.needs_stop_post());
        EXPECT(!s.begin_stop_post(make_obs(1'165, 100'165)).has_value());

        // BEGIN post finishes; now one-shot STOP post succeeds once.
        EXPECT(!s.finish_begin_post(true, make_obs(1'170, 100'170))); // returns false because revoked during post
        EXPECT(!s.has_active_post());
        const auto stop_wire = s.begin_stop_post(make_obs(1'175, 100'175));
        EXPECT(stop_wire.has_value());
        EXPECT(!s.begin_stop_post(make_obs(1'176, 100'176)).has_value()); // one-shot
        EXPECT(s.finish_stop_post(true, make_obs(1'180, 100'180)));
    }

    // Full Stop reentry during PIXELS post with active work, in-flight input injection, held key & button,
    // reentrant RELEASED, reentrant DRAIN during STOP post, and reentrant ENDED during DRAINED post.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);

        // First frame completes paint so input is enabled.
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
        EXPECT(s.accept_released(h2_released(1), make_obs(1'345, 100'345)));
        EXPECT(s.complete_buffer_close(true, make_obs(1'350, 100'350)));
        EXPECT(s.acknowledge_paint(1, 1, true, make_obs(1'355, 100'355)));

        // Start native work, key-down injection, button-down injection, and frame 2 PIXELS post concurrently.
        const auto work_tok = s.begin_work(make_obs(1'360, 100'360));
        EXPECT(work_tok.has_value());
        const auto key_in = s.begin_input(h2_input(1, "key 65 1"), make_obs(1'365, 100'365));
        const auto btn_in = s.begin_input(h2_input(1, "button 0 1"), make_obs(1'366, 100'366));
        EXPECT(key_in.has_value() && btn_in.has_value());

        EXPECT(s.accept_frame_request(h2_frame(1, 2), make_obs(1'370, 100'370)) == Decision::accept);
        EXPECT(s.begin_frame_capture(2, make_obs(1'375, 100'375)));
        EXPECT(s.begin_pixels_post(2, 16, 16, 16u * 16u * 4u, make_obs(1'380, 100'380)).has_value());

        // Reenter Stop multiple times + service REVOKE while PIXELS post is in flight.
        s.request_stop(make_obs(1'385, 100'385));
        s.request_stop(make_obs(1'386, 100'386));
        EXPECT(s.accept_service(RevokeMessage{default_scope()}, make_obs(1'387, 100'387)));
        EXPECT(s.stop_facts().revoked);
        EXPECT(s.stop_facts().local_stop_requested);
        EXPECT(s.stop_facts().service_revoked);
        EXPECT(s.stop_facts().first_reason == StopReason::local_stop);

        // Crossed write blocked: cannot post STOP while PIXELS post is still active.
        EXPECT(!s.begin_stop_post(make_obs(1'388, 100'388)).has_value());
        // Early RELEASED arrives during PIXELS post.
        EXPECT(s.accept_released(h2_released(2), make_obs(1'389, 100'389)));
        EXPECT(s.finish_pixels_post(2, PixelPost::posted, make_obs(1'390, 100'390)));
        EXPECT(!s.has_active_post());

        // Now one-shot STOP post begins.
        const auto stop_wire = s.begin_stop_post(make_obs(1'395, 100'395));
        EXPECT(stop_wire.has_value());
        EXPECT(!s.begin_stop_post(make_obs(1'396, 100'396)).has_value());

        // Reentrant DRAIN arrives DURING STOP post.
        EXPECT(s.accept_drain(h2_drain(), make_obs(1'400, 100'400)));
        EXPECT(s.stop_facts().peer_drain_received && !s.stop_facts().peer_drain_initiated);
        // DRAINED blocked while STOP post is in flight AND other facts unsettled.
        EXPECT(!s.begin_drained_post(make_obs(1'405, 100'405)).has_value());

        EXPECT(s.finish_stop_post(true, make_obs(1'410, 100'410)));
        EXPECT(s.stop_facts().stop_post_succeeded);
        EXPECT(s.settlement_facts().posts_settled);

        // Verify each independent settlement gate blocks DRAINED until settled:
        // 1. Buffer still open.
        EXPECT(!s.settlement_facts().buffers_returned);
        EXPECT(!s.can_begin_drained_post(make_obs(1'415, 100'415)));
        EXPECT(s.complete_buffer_close(true, make_obs(1'420, 100'420)));
        EXPECT(s.settlement_facts().buffers_returned);
        EXPECT(s.frame_metadata_count() == 0); // revoked, so no paint metadata recorded

        // 2. Native work still pending.
        EXPECT(!s.settlement_facts().work_settled);
        EXPECT(!s.can_begin_drained_post(make_obs(1'425, 100'425)));
        EXPECT(s.finish_work(*work_tok));
        EXPECT(s.settlement_facts().work_settled);

        // 3. Injections still in flight.
        EXPECT(!s.settlement_facts().injection_settled);
        EXPECT(!s.can_begin_drained_post(make_obs(1'430, 100'430)));
        EXPECT(s.finish_input_injection(key_in->token, true, make_obs(1'435, 100'435)));
        EXPECT(!s.settlement_facts().injection_settled);
        EXPECT(s.finish_input_injection(btn_in->token, true, make_obs(1'440, 100'440)));
        EXPECT(s.settlement_facts().injection_settled);

        // 4. Held key & button still held (revoke MUST NOT silently clear held OS input!).
        EXPECT(s.has_held_input() && !s.settlement_facts().held_released);
        const auto partial_settled = s.settled_message();
        EXPECT(partial_settled.has_value() && partial_settled->work_settled
            && !partial_settled->held_released && partial_settled->buffers_returned);
        EXPECT(!s.can_begin_drained_post(make_obs(1'445, 100'445)));

        EXPECT(s.mark_held_key_released(65));
        EXPECT(s.has_held_input() && !s.settlement_facts().held_released);
        EXPECT(!s.can_begin_drained_post(make_obs(1'450, 100'450)));

        EXPECT(s.mark_held_button_released(0));
        EXPECT(!s.has_held_input() && s.settlement_facts().all_settled());

        const auto full_settled = s.settled_message();
        EXPECT(full_settled.has_value() && full_settled->work_settled
            && full_settled->held_released && full_settled->buffers_returned);
        const auto settled_wire = encode_settled(*full_settled);
        EXPECT(settled_wire.has_value());

        // All settled -> one-shot DRAINED succeeds!
        const auto drained = s.begin_drained_post(make_obs(1'455, 100'455));
        EXPECT(drained.has_value());
        EXPECT(!s.begin_drained_post(make_obs(1'456, 100'456)).has_value()); // one-shot

        // Reentrant ENDED arrives DURING DRAINED post; finalizes on finish_drained_post(true).
        EXPECT(s.accept_ended(h2_ended(true), make_obs(1'460, 100'460)));
        EXPECT(s.phase() == MediaPhase::draining); // not finalized until DRAINED post returns!
        EXPECT(s.finish_drained_post(true, make_obs(1'465, 100'465)));
        EXPECT(s.phase() == MediaPhase::ended);
        EXPECT(s.stop_facts().drained_post_succeeded && s.stop_facts().bridge_ended
            && s.stop_facts().peer_reported_end_clean && !s.stop_facts().end_uncertain);
    }

    // Peer-initiated DRAIN suppresses H2 STOP and allows DRAINED after capturing work is canceled.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));

        // Non-fresh drain nonces (== run, == attempt, == begin_nonce) rejected.
        {
            MediaState bad1(default_binding());
            advance_to_active_granted(bad1);
            EXPECT(!bad1.accept_drain(h2_drain(kRun), make_obs(1'330, 100'330)));
            EXPECT(bad1.cleanup_failed());

            MediaState bad2(default_binding());
            advance_to_active_granted(bad2);
            EXPECT(!bad2.accept_drain(h2_drain(kAttempt), make_obs(1'330, 100'330)));
            EXPECT(bad2.cleanup_failed());

            MediaState bad3(default_binding());
            advance_to_active_granted(bad3);
            EXPECT(!bad3.accept_drain(h2_drain(kBeginNonce), make_obs(1'330, 100'330)));
            EXPECT(bad3.cleanup_failed());
        }

        EXPECT(s.accept_drain(h2_drain(), make_obs(1'330, 100'330)));
        EXPECT(s.revoked() && s.stop_facts().peer_drain_initiated && !s.needs_stop_post());
        EXPECT(!s.begin_stop_post(make_obs(1'335, 100'335)).has_value());
        // Capturing frame work still blocks DRAINED until canceled.
        EXPECT(!s.settlement_facts().work_settled);
        EXPECT(!s.begin_drained_post(make_obs(1'340, 100'340)).has_value());

        EXPECT(s.cancel_frame_capture(1, make_obs(1'345, 100'345)));
        EXPECT(s.settlement_facts().all_settled());
        EXPECT(s.begin_drained_post(make_obs(1'350, 100'350)).has_value());
        EXPECT(s.finish_drained_post(true, make_obs(1'355, 100'355)));
        EXPECT(s.phase() == MediaPhase::drained);
        EXPECT(!s.accept_ended(h2_ended(false), make_obs(1'360, 100'360)));
        EXPECT(s.phase() == MediaPhase::ended && s.stop_facts().bridge_ended
            && !s.stop_facts().peer_reported_end_clean && s.stop_facts().end_uncertain);
    }

    // Mismatched finish_*_post triggers protocol/cleanup fault.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(!s.finish_stop_post(true, make_obs(1'335, 100'335)));
        EXPECT(s.revoked() && s.uncertain_post() && s.cleanup_failed());
    }
}

void test_cutoff_expiry_and_rollback_latch_regression() {
    // Live effective_cutoff and frame_effective_cutoff return tightened dual cutoffs.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        const auto c1 = s.effective_cutoff(Clocks{1'310, 100'310});
        EXPECT(c1.has_value() && c1->mono == 3'280 && c1->unix_ms == 102'280);
        EXPECT(!s.revoked());

        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'320, 100'320)) == Decision::accept);
        const auto fc1 = s.frame_effective_cutoff(Clocks{1'330, 100'330});
        EXPECT(fc1.has_value() && fc1->mono == 3'280 && fc1->unix_ms == 102'280);
        EXPECT(!s.revoked());
    }

    // effective_cutoff at expired deadline latches expiration on real validator + state;
    // neither clock rollback nor a subsequent ACTIVE can revive.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.latest_deadlines().has_value());
        EXPECT(!s.effective_cutoff(Clocks{3'280, 102'280}).has_value());
        EXPECT(s.revoked() && s.phase() == MediaPhase::draining);
        EXPECT(s.stop_facts().first_reason == StopReason::deadline_expired);
        EXPECT(!s.latest_deadlines().has_value());

        EXPECT(!s.effective_cutoff(Clocks{1'350, 100'350}).has_value());
        EXPECT(!s.poll(make_obs(1'350, 100'350)));
        EXPECT(!s.poll(make_obs(3'281, 102'281)));
        EXPECT(!s.accept_service(
            make_active_granted(4, Clocks{3'281, 102'281}, 1, 900, 103'250),
            make_obs(3'282, 102'282)).has_value());
        EXPECT(s.revoked());
    }

    // effective_cutoff UTC jump tightens real validator; subsequent UTC rollback faults cleanly.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        const auto tightened = s.effective_cutoff(Clocks{1'300, 101'500});
        EXPECT(tightened.has_value() && tightened->mono == 2'080 && tightened->unix_ms == 102'280);
        EXPECT(!s.revoked());

        // Rolling UTC back after effective_cutoff raised it latches clock_fault and prevents revival.
        EXPECT(!s.poll(make_obs(1'350, 100'350)));
        EXPECT(s.revoked() && s.cleanup_failed() && !s.browser_usable());
        EXPECT(s.stop_facts().first_reason == StopReason::clock_fault);
        EXPECT(!s.poll(make_obs(1'360, 101'560)));
    }

    // effective_cutoff UTC jump tightens mono cutoff and expires under stalled UTC without revival.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        const auto tightened = s.effective_cutoff(Clocks{1'300, 101'500});
        EXPECT(tightened.has_value() && tightened->mono == 2'080 && tightened->unix_ms == 102'280);
        EXPECT(s.poll(make_obs(2'079, 101'500)));
        EXPECT(!s.effective_cutoff(Clocks{2'080, 101'500}).has_value());
        EXPECT(s.revoked() && !s.latest_deadlines().has_value());
        EXPECT(s.stop_facts().first_reason == StopReason::deadline_expired);
        EXPECT(!s.poll(make_obs(1'400, 100'400)));
    }

    // effective_cutoff UTC jump directly past cutoff latches expiration without revival.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.effective_cutoff(Clocks{1'300, 102'280}).has_value());
        EXPECT(s.revoked() && !s.latest_deadlines().has_value());
        EXPECT(s.stop_facts().first_reason == StopReason::deadline_expired);
        EXPECT(!s.effective_cutoff(Clocks{1'300, 100'310}).has_value());
        EXPECT(!s.poll(make_obs(1'310, 100'310)));
    }

    // effective_cutoff QPC rollback and UTC rollback latch clock_fault on real validator + state.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.effective_cutoff(Clocks{1'299, 100'310}).has_value());
        EXPECT(s.revoked() && s.cleanup_failed() && !s.browser_usable() && !s.latest_deadlines().has_value());
        EXPECT(s.stop_facts().first_reason == StopReason::clock_fault);
        EXPECT(!s.effective_cutoff(Clocks{1'310, 100'310}).has_value());
        EXPECT(!s.poll(make_obs(1'310, 100'310)));
        EXPECT(!s.accept_service(
            make_active_granted(4, Clocks{1'310, 100'310}, 1, 2'900, 103'250),
            make_obs(1'320, 100'320)).has_value());
    }
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.effective_cutoff(Clocks{1'310, 100'299}).has_value());
        EXPECT(s.revoked() && s.cleanup_failed() && !s.browser_usable() && !s.latest_deadlines().has_value());
        EXPECT(s.stop_facts().first_reason == StopReason::clock_fault);
        EXPECT(!s.poll(make_obs(1'320, 100'320)));
    }

    // frame_effective_cutoff keeps session live on frame-only expiry, but latches rollback and session expiry.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{2'500, 101'500}, 1, 1'750, 103'250),
            make_obs(2'500, 101'500)).has_value());

        // Frame 1 original cutoff (3280) expired while session remains live until 4250.
        EXPECT(!s.frame_effective_cutoff(Clocks{3'280, 102'280}).has_value());
        EXPECT(!s.revoked());
        const auto sess = s.effective_cutoff(Clocks{3'281, 102'281});
        EXPECT(sess.has_value() && sess->mono == 4'250 && sess->unix_ms == 103'250);

        // Attempting to roll back clock via frame_effective_cutoff latches clock_fault and prevents revival.
        EXPECT(!s.frame_effective_cutoff(Clocks{3'200, 102'200}).has_value());
        EXPECT(s.revoked() && s.cleanup_failed() && !s.browser_usable());
        EXPECT(s.stop_facts().first_reason == StopReason::clock_fault);
        EXPECT(!s.poll(make_obs(3'300, 102'300)));
    }
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(!s.frame_effective_cutoff(Clocks{3'280, 102'280}).has_value());
        EXPECT(s.revoked() && !s.latest_deadlines().has_value());
        EXPECT(s.stop_facts().first_reason == StopReason::deadline_expired);
        EXPECT(!s.frame_effective_cutoff(Clocks{1'400, 100'400}).has_value());
        EXPECT(!s.poll(make_obs(1'400, 100'400)));
    }

    // Expired pending_grant checked via effective_cutoff latches expiration on real validator + state.
    {
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(s.accept_grant(h2_grant(1, 250, 100'750, 500), make_obs(1'250, 100'250)).has_value());
        const auto live_cut = s.effective_cutoff(Clocks{1'749, 100'749});
        EXPECT(live_cut.has_value() && live_cut->mono == 1'750 && live_cut->unix_ms == 100'750);
        EXPECT(!s.effective_cutoff(Clocks{1'750, 100'750}).has_value());
        EXPECT(s.revoked() && !s.latest_deadlines().has_value());
        EXPECT(s.stop_facts().first_reason == StopReason::deadline_expired);
        EXPECT(!s.accept_service(
            make_active_granted(3, Clocks{1'750, 100'750}, 1, 500, 100'750),
            make_obs(1'755, 100'755)).has_value());
    }
}

void test_provisional_stage_wire_and_grant_alignment() {
    // Full wire lifecycle: PREPARED -> provisional STAGE -> clipped STAGE refresh -> confirm_foreground_begin
    // -> ungranted ACTIVE -> H2 GRANT 1 -> granted ACTIVE -> same-grant clip -> grant 2 renewal -> BEGIN hard expiry.
    {
        MediaState s(default_binding());
        EXPECT(!s.pending_scope().has_value() && !s.has_provisional_begin_nonce()
            && !s.begin_confirmed() && !s.provisional_stage());
        EXPECT(s.accept_prepared_wire(h2_prepared(), 1'000, make_obs(1'000, 100'000)));
        EXPECT((s.pending_scope() == std::optional<PendingScope>{PendingScope{std::string(kAttempt), std::string(kRun)}}));

        const auto s1 = s.accept_service_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}, 2'000, 5'000, 1'500, 8'000),
            make_obs(1'100, 100'100));
        EXPECT(s1.has_value() && s1->visible_until == 3'050 && s1->begin_until == 2'550
            && s1->join_until == 6'050 && s1->hard_until == 9'050);
        EXPECT(s.phase() == MediaPhase::staged && s.provisional_stage()
            && s.has_provisional_begin_nonce() && !s.begin_confirmed());
        EXPECT(s.scope() == std::optional<Scope>{default_scope()});

        // Provisional STAGE refresh clips begin/join/hard and remains provisional until foreground BEGIN confirms.
        const auto s2 = s.accept_service_wire(
            service_stage_wire(2, Clocks{1'200, 100'200}, 2'000, 12'000, 2'000, 60'000),
            make_obs(1'200, 100'200));
        EXPECT(s2.has_value() && s2->begin_until == 2'550 && s2->join_until == 6'050 && s2->hard_until == 9'050);
        EXPECT(s.provisional_stage() && !s.begin_confirmed());

        // Foreground N2 BEGIN with expires_unix=104'500 clips hard_until to 1250 + 4250 = 5500 on real validator,
        // and still requires explicit successful local BEGUN commit + paired H2 BEGIN post.
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(104'500), make_obs(1'250, 100'250)));
        EXPECT(s.phase() == MediaPhase::staged && !s.provisional_stage()
            && s.foreground_begin_authenticated() && !s.begun_committed() && !s.begin_confirmed());
        EXPECT(s.commit_begun(true, make_obs(1'260, 100'260)));
        EXPECT(s.phase() == MediaPhase::begun_committed && s.begin_confirmed());
        const auto begin_wire = s.begin_begin_post(make_obs(1'265, 100'265));
        EXPECT(begin_wire.has_value() && *begin_wire == expected_h2_begin(104'500));
        EXPECT(s.finish_begin_post(true, make_obs(1'270, 100'270)));

        // Ungranted ACTIVE preserves clipped hard_until (5500) from foreground BEGIN.
        const auto a1 = s.accept_service_wire(
            service_active_pregrant_wire(3, Clocks{1'280, 100'280}, 2'000, 12'000, 60'000),
            make_obs(1'300, 100'300));
        EXPECT(a1.has_value() && a1->hard_until == 5'500 && s.phase() == MediaPhase::active_pending);

        // Verified H2 GRANT 1 -> exact granted ACTIVE wire (join_ms == 0).
        const auto g1 = s.accept_grant(h2_grant(1, 350, 104'350, 3'000), make_obs(1'350, 100'350));
        EXPECT(g1.has_value() && encode_grant(*g1).has_value());
        const auto a2 = s.accept_service_wire(
            service_active_granted_wire(4, Clocks{1'380, 100'380}, 1, 2'970, 104'350),
            make_obs(1'400, 100'400));
        EXPECT(a2.has_value() && a2->hard_until == 5'500 && s.phase() == MediaPhase::active_granted);
        EXPECT(s.approved_grant_sequence() == std::optional<Time>{1});

        // Same-grant refresh clips and never extends grant 1 past 4350 / 103350.
        const auto a3 = s.accept_service_wire(
            service_active_granted_wire(5, Clocks{2'500, 101'500}, 1, 3'000, 104'350),
            make_obs(2'500, 101'500));
        EXPECT(a3.has_value() && a3->transport.has_value()
            && a3->transport->until.mono == 4'350 && a3->transport->until.unix_ms == 103'350);

        // Renewal grant 1 -> 2 stays capped by foreground BEGIN hard expiry (5500 / 104500) and latches expiry.
        const auto g2 = s.accept_grant(h2_grant(2, 2'600, 106'000, 3'000), make_obs(3'600, 102'600));
        EXPECT(g2.has_value());
        const auto a4 = s.accept_service_wire(
            service_active_granted_wire(6, Clocks{3'650, 102'650}, 2, 2'950, 106'000, 2'000, 60'000),
            make_obs(3'700, 102'700));
        EXPECT(a4.has_value() && a4->hard_until == 5'500 && s.approved_grant_sequence() == std::optional<Time>{2});

        const auto cut = s.effective_cutoff(Clocks{5'499, 104'499});
        EXPECT(cut.has_value() && cut->mono == 5'500 && cut->unix_ms == 104'500);
        EXPECT(!s.effective_cutoff(Clocks{5'500, 104'500}).has_value());
        EXPECT(s.revoked() && !s.latest_deadlines().has_value());
        EXPECT(s.stop_facts().first_reason == StopReason::deadline_expired);
    }

    // In PREPARED, non-STAGE or mismatched-run wire fails without binding scope and cannot revive.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(!s.accept_service_wire(
            service_active_pregrant_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(s.revoked() && !s.scope().has_value());
        EXPECT(!s.accept_service_wire(
            service_stage_wire(1, Clocks{1'100, 100'100}),
            make_obs(1'120, 100'120)).has_value());
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        const Scope wrong_run{std::string(kAttempt), std::string(kOtherRun), std::string(kBeginNonce)};
        EXPECT(!s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}, 2'000, 12'000, 2'000, 60'000, wrong_run),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(s.revoked() && !s.scope().has_value());
    }

    // Provisional stage cannot bypass confirm_foreground_begin via plain commit_begun or direct ACTIVE.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(!s.commit_begun(make_obs(1'150, 100'150)));
        EXPECT(s.revoked() && !s.begin_confirmed());
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(105'000), make_obs(1'160, 100'160)));
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(!s.accept_service_wire(
            service_active_pregrant_wire(2, Clocks{1'120, 100'120}),
            make_obs(1'150, 100'150)).has_value());
        EXPECT(s.revoked());
    }

    // Second STAGE with different provisional begin_nonce rejected and revokes.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        const Scope other_begin{std::string(kAttempt), std::string(kRun), std::string(kOtherBeginNonce)};
        EXPECT(!s.accept_service_wire(
            service_stage_wire(2, Clocks{1'120, 100'120}, 2'000, 12'000, 2'000, 60'000, other_begin),
            make_obs(1'150, 100'150)).has_value());
        EXPECT(s.revoked());
    }

    // confirm_foreground_begin rejects mismatched nonce/attempt, non-BEGIN, non-canonical, expired, >30m, duplicate; no revival.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(105'000, kOtherBeginNonce), make_obs(1'150, 100'150)));
        EXPECT(s.revoked() && !s.latest_deadlines().has_value());
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(105'000), make_obs(1'160, 100'160)));
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(!s.confirm_foreground_begin(
            foreground_begin_wire(105'000, kBeginNonce, kOtherAttempt), make_obs(1'150, 100'150)));
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        const std::string non_begin = "FRONTERA-TUNNEL-2 CHECK " + std::string(kBeginNonce) + "\n";
        EXPECT(!s.confirm_foreground_begin(non_begin, make_obs(1'150, 100'150)));
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        std::string no_newline = foreground_begin_wire(105'000);
        no_newline.pop_back();
        EXPECT(!s.confirm_foreground_begin(no_newline, make_obs(1'150, 100'150)));
        EXPECT(s.revoked());
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        // Already expired at 100'150.
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(100'150), make_obs(1'150, 100'150)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::deadline_expired);
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        // Exceeds 30m hard cap.
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(100'150 + 1'800'001), make_obs(1'150, 100'150)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::deadline_expired);
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(105'000), make_obs(1'150, 100'150)));
        // Duplicate confirm_foreground_begin latches revocation.
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(105'000), make_obs(1'160, 100'160)));
        EXPECT(s.revoked());
    }

    // Provisional STAGE + matching REVOKE wire revokes cleanly; provisional expiry via effective_cutoff latches.
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(!s.accept_service_wire(service_revoke_wire(), make_obs(1'120, 100'120)).has_value());
        EXPECT(s.revoked() && s.stop_facts().service_revoked
            && s.stop_facts().first_reason == StopReason::service_revoke);
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(105'000), make_obs(1'150, 100'150)));
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        // begin_until = 3050.
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(!s.effective_cutoff(Clocks{3'050, 102'050}).has_value());
        EXPECT(s.revoked() && !s.latest_deadlines().has_value()
            && s.stop_facts().first_reason == StopReason::deadline_expired);
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(105'000), make_obs(3'051, 102'051)));
    }

    // Wire-header grant approval guards: ungranted ACTIVE before first grant 1, join_ms == 0 when granted,
    // no regression to ungranted ACTIVE, no grant sequence skip.
    {
        // Granted ACTIVE wire directly after confirm_foreground_begin + commit_begun (skipping ungranted ACTIVE).
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(s.accept_pending_stage_wire(
            service_stage_wire(1, Clocks{1'050, 100'050}),
            make_obs(1'100, 100'100)).has_value());
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(105'000), make_obs(1'150, 100'150)));
        EXPECT(s.commit_begun(true, make_obs(1'160, 100'160)));
        EXPECT(s.begin_begin_post(make_obs(1'165, 100'165)).has_value());
        EXPECT(s.finish_begin_post(true, make_obs(1'170, 100'170)));
        EXPECT(!s.accept_service_wire(
            service_active_granted_wire(2, Clocks{1'180, 100'180}, 1, 2'900, 103'080),
            make_obs(1'200, 100'200)).has_value());
        EXPECT(s.revoked());
    }
    {
        // Granted ACTIVE wire with non-zero join_ms rejected.
        MediaState s(default_binding());
        advance_to_active_pending(s);
        EXPECT(s.accept_grant(h2_grant(1, 250, 103'250, 3'000), make_obs(1'250, 100'250)).has_value());
        EXPECT(!s.accept_service_wire(
            service_active_granted_wire(3, Clocks{1'280, 100'280}, 1, 2'970, 103'250, 2'000, 60'000, default_scope(), 1'000),
            make_obs(1'300, 100'300)).has_value());
        EXPECT(s.revoked());
    }
    {
        // Ungranted ACTIVE wire after active_granted rejected.
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.accept_service_wire(
            service_active_pregrant_wire(4, Clocks{1'350, 100'350}),
            make_obs(1'400, 100'400)).has_value());
        EXPECT(s.revoked());
    }
    {
        // Skipping grant sequence 1 -> 2 before 1, or 1 -> 3 after 1 rejected.
        MediaState s1(default_binding());
        advance_to_active_pending(s1);
        EXPECT(!s1.accept_grant(h2_grant(2, 250, 103'250, 3'000), make_obs(1'250, 100'250)).has_value());
        EXPECT(s1.revoked());

        MediaState s2(default_binding());
        advance_to_active_granted(s2);
        EXPECT(!s2.accept_grant(h2_grant(3, 1'400, 104'400, 3'000), make_obs(2'400, 101'400)).has_value());
        EXPECT(s2.revoked());
    }
}

void advance_to_painted_grant1(MediaState& state) {
    advance_to_active_granted(state);
    EXPECT(state.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
    EXPECT(state.begin_frame_capture(1, make_obs(1'320, 100'320)));
    EXPECT(state.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
    EXPECT(state.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
    EXPECT(state.accept_released(h2_released(1), make_obs(1'350, 100'350)));
    EXPECT(state.complete_buffer_close(true, make_obs(1'360, 100'360)));
    EXPECT(state.acknowledge_paint(1, 1, true, make_obs(1'370, 100'370)));
    EXPECT(state.first_paint_accepted());
}

void enter_first_stage_via_entry_point(MediaState& state, int mode) {
    EXPECT(state.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
    const auto obs = make_obs(1'100, 100'100);
    switch (mode) {
        case 0:
            EXPECT(state.accept_service(make_stage(1, Clocks{1'050, 100'050}), obs).has_value());
            break;
        case 1:
            EXPECT(state.accept_service(ServiceMessage{make_stage(1, Clocks{1'050, 100'050})}, obs).has_value());
            break;
        case 2:
            EXPECT(state.accept_pending_stage(make_stage(1, Clocks{1'050, 100'050}), obs).has_value());
            break;
        case 3:
            EXPECT(state.accept_pending_stage_wire(service_stage_wire(1, Clocks{1'050, 100'050}), obs).has_value());
            break;
        case 4:
            EXPECT(state.accept_service_wire(service_stage_wire(1, Clocks{1'050, 100'050}), obs).has_value());
            break;
        default:
            EXPECT(false);
            break;
    }
}

void test_strict_stage_begin_begun_all_entry_points() {
    // Every first STAGE entry point (typed, variant, pending typed, pending wire, service wire)
    // must create PendingScope, deny premature BEGIN/sockets, and reject no-wire commit_begun / ACTIVE / GRANT / FRAME.
    for (int mode = 0; mode < 5; ++mode) {
        {
            MediaState s(default_binding());
            enter_first_stage_via_entry_point(s, mode);
            EXPECT(s.phase() == MediaPhase::staged && s.provisional_stage()
                && s.has_provisional_begin_nonce()
                && !s.foreground_begin_authenticated()
                && !s.begun_committed()
                && !s.begin_confirmed()
                && !s.paired_begin_wire().has_value());
            EXPECT(!s.authorize(Action::begin, make_obs(1'110, 100'110)));
            EXPECT(!s.begin_begin_post(make_obs(1'115, 100'115)).has_value());
            EXPECT(!s.sockets_allowed(make_obs(1'120, 100'120)));
            EXPECT(!s.authorize(Action::control_socket, make_obs(1'120, 100'120)));
            EXPECT(!s.authorize(Action::media_socket, make_obs(1'120, 100'120)));

            // No-wire commit_begun must fail and revoke cleanly without revival.
            EXPECT(!s.commit_begun(make_obs(1'130, 100'130)));
            EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
            EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'140, 100'140)));
            EXPECT(!s.accept_service(make_active_pregrant(2, Clocks{1'145, 100'145}), make_obs(1'150, 100'150)).has_value());
        }
        {
            MediaState s(default_binding());
            enter_first_stage_via_entry_point(s, mode);
            EXPECT(!s.accept_service(make_active_pregrant(2, Clocks{1'120, 100'120}), make_obs(1'130, 100'130)).has_value());
            EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
        }
        {
            MediaState s(default_binding());
            enter_first_stage_via_entry_point(s, mode);
            EXPECT(!s.accept_service(
                ServiceMessage{make_active_pregrant(2, Clocks{1'120, 100'120})},
                make_obs(1'130, 100'130)).has_value());
            EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
        }
        {
            MediaState s(default_binding());
            enter_first_stage_via_entry_point(s, mode);
            EXPECT(!s.accept_service_wire(
                service_active_pregrant_wire(2, Clocks{1'120, 100'120}),
                make_obs(1'130, 100'130)).has_value());
            EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
        }
        {
            MediaState s(default_binding());
            enter_first_stage_via_entry_point(s, mode);
            EXPECT(!s.accept_grant(h2_grant(1, 130, 103'130, 3'000), make_obs(1'130, 100'130)).has_value());
            EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
        }
        {
            MediaState s(default_binding());
            enter_first_stage_via_entry_point(s, mode);
            EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'130, 100'130)) == Decision::fail);
            EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
        }
    }

    // Wrong N2 BEGIN wires: loopback endpoints, wrong phase (waiting / prepared).
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        const std::string loopback_begin = foreground_begin_wire(
            160'050, kBeginNonce, kAttempt, "https://127.0.0.1:8443", "wss://127.0.0.1:8444");
        EXPECT(!s.confirm_foreground_begin(loopback_begin, make_obs(1'120, 100'120)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
        EXPECT(!s.paired_begin_wire().has_value());
    }
    {
        MediaState s(default_binding());
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'000, 100'000)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }
    {
        MediaState s(default_binding());
        EXPECT(s.accept_prepared(kRun, 1'000, make_obs(1'000, 100'000)));
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'050, 100'050)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }

    // Interleaved operations between confirm_foreground_begin and explicit commit_begun:
    // premature Action::begin / begin_begin_post / sockets refused; interleaved STAGE or ACTIVE revokes;
    // failed local BEGUN commit revokes and prevents revival.
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.phase() == MediaPhase::staged && !s.provisional_stage()
            && s.foreground_begin_authenticated() && !s.begun_committed() && !s.begin_confirmed());
        EXPECT(!s.authorize(Action::begin, make_obs(1'125, 100'125)));
        EXPECT(!s.begin_begin_post(make_obs(1'125, 100'125)).has_value());
        EXPECT(!s.sockets_allowed(make_obs(1'125, 100'125)));
        // Interleaved STAGE refresh after N2 BEGIN is rejected and revokes.
        EXPECT(!s.accept_service(make_stage(2, Clocks{1'125, 100'125}), make_obs(1'130, 100'130)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
        EXPECT(!s.commit_begun(true, make_obs(1'135, 100'135)));
    }
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 1);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        // Interleaved ACTIVE before local BEGUN commit is rejected and revokes.
        EXPECT(!s.accept_service(make_active_pregrant(2, Clocks{1'125, 100'125}), make_obs(1'130, 100'130)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 4);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(!s.accept_service_wire(
            service_active_pregrant_wire(2, Clocks{1'125, 100'125}),
            make_obs(1'130, 100'130)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }
    {
        // Failed local BEGUN write revokes irrevocably.
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(!s.commit_begun(false, make_obs(1'130, 100'130)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::post_failed);
        EXPECT(!s.commit_begun(true, make_obs(1'135, 100'135)));
        EXPECT(!s.begin_begin_post(make_obs(1'140, 100'140)).has_value());
        EXPECT(!s.accept_service(make_active_pregrant(2, Clocks{1'140, 100'140}), make_obs(1'145, 100'145)).has_value());
    }
    {
        // Expiry between confirm_foreground_begin and commit_begun blocks local BEGUN commit.
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(101'500), make_obs(1'120, 100'120)));
        EXPECT(!s.commit_begun(true, make_obs(2'500, 101'500)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::deadline_expired);
    }

    // Duplicate BEGIN / duplicate commit_begun / repeated H2 BEGIN post rejected.
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'130, 100'130)));
        EXPECT(!s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'135, 100'135)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'130, 100'130)));
        EXPECT(!s.commit_begun(true, make_obs(1'135, 100'135)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }

    // Exact paired H2 BEGIN payload binding (custom endpoints & expiry) and no repeated BEGIN.
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        const std::string custom_viewer = "https://custom-viewer.example.net:8443";
        const std::string custom_socket = "wss://custom-media.example.org:9443";
        const Time custom_expiry = 109'876;
        const std::string n2_begin = foreground_begin_wire(
            custom_expiry, kBeginNonce, kAttempt, custom_viewer, custom_socket);
        const std::string paired = expected_h2_begin(
            custom_expiry, kRun, kAttempt, custom_viewer, custom_socket);
        EXPECT(s.confirm_foreground_begin(n2_begin, make_obs(1'120, 100'120)));
        EXPECT(s.paired_begin_wire() == std::optional<std::string_view>{paired});
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.authorize(Action::begin, make_obs(1'145, 100'145)));
        const auto h2_begin = s.begin_begin_post(make_obs(1'150, 100'150));
        EXPECT(h2_begin.has_value() && *h2_begin == paired);
        EXPECT(!s.authorize(Action::begin, make_obs(1'152, 100'152)));
        EXPECT(!s.begin_begin_post(make_obs(1'152, 100'152)).has_value());
        EXPECT(s.finish_begin_post(true, make_obs(1'160, 100'160)));
        EXPECT(!s.authorize(Action::begin, make_obs(1'165, 100'165)));
        EXPECT(!s.begin_begin_post(make_obs(1'165, 100'165)).has_value());
    }

    // Skipped H2 BEGIN: ACTIVE pregrant without H2 BEGIN post blocks sockets and revokes on H2 GRANT / H2 FRAME.
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.accept_service(make_active_pregrant(2, Clocks{1'180, 100'180}), make_obs(1'200, 100'200)).has_value());
        EXPECT(s.phase() == MediaPhase::active_pending && !s.begin_post_succeeded());
        EXPECT(!s.sockets_allowed(make_obs(1'210, 100'210)));
        EXPECT(!s.authorize(Action::control_socket, make_obs(1'210, 100'210)));
        EXPECT(!s.authorize(Action::media_socket, make_obs(1'210, 100'210)));
        EXPECT(!s.accept_grant(h2_grant(1, 220, 103'220, 3'000), make_obs(1'220, 100'220)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.accept_service(make_active_pregrant(2, Clocks{1'180, 100'180}), make_obs(1'200, 100'200)).has_value());
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'220, 100'220)) == Decision::fail);
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }
}

void test_input_injection_races_and_reordering() {
    // Stop -> release-all -> late successful DOWN must keep DOWN held until a fresh post-completion release.
    {
        MediaState s(default_binding());
        advance_to_painted_grant1(s);

        // Already-completed held key 66 + in-flight key 65 DOWN + in-flight button 0 DOWN.
        const auto k66 = s.begin_input(h2_input(1, "key 66 1"), make_obs(1'380, 100'380));
        EXPECT(k66.has_value());
        EXPECT(s.finish_input_injection(k66->token, true, make_obs(1'382, 100'382)));
        EXPECT(s.held_keys().test(66));

        const auto k65 = s.begin_input(h2_input(1, "key 65 1"), make_obs(1'385, 100'385));
        const auto b0 = s.begin_input(h2_input(1, "button 0 1"), make_obs(1'386, 100'386));
        EXPECT(k65.has_value() && b0.has_value());
        EXPECT(s.held_keys().test(65) && s.held_buttons().test(0));

        // Stop + STOP post + DRAIN while k65 and b0 DOWN are still in flight.
        s.request_stop(make_obs(1'390, 100'390));
        const auto stop_wire = s.begin_stop_post(make_obs(1'395, 100'395));
        EXPECT(stop_wire.has_value());
        EXPECT(s.finish_stop_post(true, make_obs(1'400, 100'400)));
        EXPECT(s.accept_drain(h2_drain(), make_obs(1'405, 100'405)));

        // Stop attempts release-all and per-item release while DOWN injections are still in flight.
        s.mark_all_held_input_released();
        EXPECT(!s.held_keys().test(66)); // completed key 66 was released
        EXPECT(s.held_keys().test(65) && s.held_buttons().test(0)); // in-flight DOWNs stay conservatively held!
        EXPECT(!s.mark_held_key_released(65));
        EXPECT(!s.mark_held_button_released(0));
        EXPECT(s.held_keys().test(65) && s.held_buttons().test(0));
        EXPECT(!s.settlement_facts().held_released && !s.can_begin_drained_post(make_obs(1'410, 100'410)));

        // Late successful DOWN completions must restore/keep confirmed held state; DRAINED/SETTLED must NOT claim released.
        EXPECT(s.finish_input_injection(k65->token, true, make_obs(1'415, 100'415)));
        EXPECT(s.finish_input_injection(b0->token, true, make_obs(1'420, 100'420)));
        EXPECT(s.settlement_facts().injection_settled);
        EXPECT(s.held_keys().test(65) && s.held_buttons().test(0) && s.has_held_input());
        EXPECT(!s.settlement_facts().held_released);
        const auto unsettled = s.settled_message();
        EXPECT(unsettled.has_value() && !unsettled->held_released);
        EXPECT(!s.can_begin_drained_post(make_obs(1'425, 100'425)));
        EXPECT(!s.begin_drained_post(make_obs(1'425, 100'425)).has_value());

        // Fresh confirmed releases AFTER in-flight DOWN completions unlock SETTLED and DRAINED.
        EXPECT(s.mark_held_key_released(65));
        EXPECT(!s.held_keys().test(65) && s.held_buttons().test(0) && !s.settlement_facts().held_released);
        EXPECT(!s.can_begin_drained_post(make_obs(1'430, 100'430)));

        EXPECT(s.mark_held_button_released(0));
        EXPECT(!s.has_held_input() && s.settlement_facts().all_settled());
        const auto settled = s.settled_message();
        EXPECT(settled.has_value() && settled->work_settled && settled->held_released && settled->buffers_returned);
        EXPECT(s.begin_drained_post(make_obs(1'435, 100'435)).has_value());
        EXPECT(s.finish_drained_post(true, make_obs(1'440, 100'440)));
    }

    // Same-key UP/DOWN reordering, same-button UP/DOWN reordering, and release overlap disallowed.
    {
        MediaState s(default_binding());
        advance_to_painted_grant1(s);

        const auto k65_down = s.begin_input(h2_input(1, "key 65 1"), make_obs(1'380, 100'380));
        EXPECT(k65_down.has_value() && s.held_keys().test(65));
        // Conflicting same-key UP/DOWN or release refused while k65_down is in flight.
        EXPECT(!s.begin_input(h2_input(1, "key 65 0"), make_obs(1'381, 100'381)).has_value());
        EXPECT(!s.begin_input(h2_input(1, "key 65 1"), make_obs(1'382, 100'382)).has_value());
        EXPECT(!s.begin_input(h2_input(1, "release"), make_obs(1'383, 100'383)).has_value());
        // Disjoint key / button / move permitted concurrently.
        const auto k66_down = s.begin_input(h2_input(1, "key 66 1"), make_obs(1'384, 100'384));
        const auto mv = s.begin_input(h2_input(1, "move 10 20"), make_obs(1'385, 100'385));
        EXPECT(k66_down.has_value() && mv.has_value());
        EXPECT(s.finish_input_injection(mv->token, true, make_obs(1'386, 100'386)));
        EXPECT(s.finish_input_injection(k65_down->token, true, make_obs(1'387, 100'387)));
        EXPECT(s.held_keys().test(65));

        // Now key 65 UP can start, and blocks same-key DOWN/UP/release until it finishes.
        const auto k65_up_fail = s.begin_input(h2_input(1, "key 65 0"), make_obs(1'388, 100'388));
        EXPECT(k65_up_fail.has_value() && s.held_keys().test(65));
        EXPECT(!s.begin_input(h2_input(1, "key 65 1"), make_obs(1'389, 100'389)).has_value());
        EXPECT(!s.begin_input(h2_input(1, "release"), make_obs(1'390, 100'390)).has_value());
        // Failed UP injection preserves held state.
        EXPECT(s.finish_input_injection(k65_up_fail->token, false, make_obs(1'391, 100'391)));
        EXPECT(s.held_keys().test(65));

        const auto k65_up_ok = s.begin_input(h2_input(1, "key 65 0"), make_obs(1'392, 100'392));
        EXPECT(k65_up_ok.has_value());
        EXPECT(s.finish_input_injection(k65_up_ok->token, true, make_obs(1'393, 100'393)));
        EXPECT(!s.held_keys().test(65));

        // Failed DOWN on an unheld key releases conservative hold once finished.
        const auto k67_down_fail = s.begin_input(h2_input(1, "key 67 1"), make_obs(1'394, 100'394));
        EXPECT(k67_down_fail.has_value() && s.held_keys().test(67));
        EXPECT(s.finish_input_injection(k67_down_fail->token, false, make_obs(1'395, 100'395)));
        EXPECT(!s.held_keys().test(67));

        // Same-button overlap disallowed, and release in flight blocks key/button/release.
        EXPECT(s.finish_input_injection(k66_down->token, true, make_obs(1'396, 100'396)));
        const auto b0_down = s.begin_input(h2_input(1, "button 0 1"), make_obs(1'397, 100'397));
        EXPECT(b0_down.has_value() && s.held_buttons().test(0));
        EXPECT(!s.begin_input(h2_input(1, "button 0 0"), make_obs(1'398, 100'398)).has_value());
        EXPECT(!s.begin_input(h2_input(1, "release"), make_obs(1'399, 100'399)).has_value());
        EXPECT(s.finish_input_injection(b0_down->token, true, make_obs(1'400, 100'400)));

        const auto rel = s.begin_input(h2_input(1, "release"), make_obs(1'401, 100'401));
        EXPECT(rel.has_value());
        EXPECT(!s.begin_input(h2_input(1, "key 65 1"), make_obs(1'402, 100'402)).has_value());
        EXPECT(!s.begin_input(h2_input(1, "button 1 1"), make_obs(1'403, 100'403)).has_value());
        EXPECT(!s.begin_input(h2_input(1, "release"), make_obs(1'404, 100'404)).has_value());
        EXPECT(s.finish_input_injection(rel->token, true, make_obs(1'405, 100'405)));
        EXPECT(!s.has_held_input());
    }
}

void test_live_local_loss_browser_exit_and_peer_ended_invalidation() {
    // Live RELEASED with lost consent / unready desktop / hidden Stop must latch revocation
    // while still permitting release/close accounting, and restoration must never revive.
    const auto check_loss_on_released = [](bool consent, bool desktop, bool stop_visible, StopReason expected) {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));

        EXPECT(s.accept_released(h2_released(1), make_obs(1'350, 100'350, true, consent, desktop, stop_visible)));
        EXPECT(s.revoked() && s.phase() == MediaPhase::draining && s.stop_facts().first_reason == expected);
        EXPECT(s.buffer_ready_to_close());

        // Close accounting succeeds even with restored observation, without recording paint metadata or reviving.
        const auto restored = make_obs(1'360, 100'360, true, true, true, true);
        EXPECT(s.complete_buffer_close(true, restored));
        EXPECT(!s.buffer_open() && s.settlement_facts().buffers_returned && s.frame_metadata_count() == 0);
        EXPECT(!s.poll(make_obs(1'370, 100'370)));
        EXPECT(!s.authorize(Action::message, make_obs(1'375, 100'375)));
        EXPECT(!s.acknowledge_paint(1, 1, true, make_obs(1'380, 100'380)));
    };
    check_loss_on_released(false, true, true, StopReason::consent_lost);
    check_loss_on_released(true, false, true, StopReason::desktop_lost);
    check_loss_on_released(true, true, false, StopReason::stop_not_visible);

    // Live finish_input_injection with lost consent / unready desktop / hidden Stop must latch revocation
    // while still completing injection accounting, and restoration must never revive.
    const auto check_loss_on_injection = [](bool consent, bool desktop, bool stop_visible, StopReason expected) {
        MediaState s(default_binding());
        advance_to_painted_grant1(s);
        const auto kdown = s.begin_input(h2_input(1, "key 65 1"), make_obs(1'380, 100'380));
        EXPECT(kdown.has_value());

        EXPECT(s.finish_input_injection(
            kdown->token, true, make_obs(1'390, 100'390, true, consent, desktop, stop_visible)));
        EXPECT(s.revoked() && s.phase() == MediaPhase::draining && s.stop_facts().first_reason == expected);
        EXPECT(s.in_flight_injection_count() == 0 && s.held_keys().test(65));

        // Restoring consent/desktop/Stop never revives sharing.
        EXPECT(!s.poll(make_obs(1'400, 100'400)));
        EXPECT(!s.begin_input(h2_input(1, "move 10 10"), make_obs(1'405, 100'405)).has_value());
    };
    check_loss_on_injection(false, true, true, StopReason::consent_lost);
    check_loss_on_injection(true, false, true, StopReason::desktop_lost);
    check_loss_on_injection(true, true, false, StopReason::stop_not_visible);

    // Actual browser exit with NO open frame/slot must still revoke and never revive on valid observations.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(!s.buffer_open() && !s.has_pending_frame());
        s.abandon_unreleased_buffer_after_browser_exit();
        EXPECT(!s.browser_usable() && s.revoked() && s.cleanup_failed());
        EXPECT(s.phase() == MediaPhase::draining && s.stop_facts().first_reason == StopReason::cleanup_failed);
        EXPECT(!s.latest_deadlines().has_value());
        EXPECT(!s.poll(make_obs(1'310, 100'310)));
        EXPECT(!s.effective_cutoff(Clocks{1'315, 100'315}).has_value());
        EXPECT(!s.authorize(Action::message, make_obs(1'320, 100'320)));
        EXPECT(!s.authorize(Action::cleanup, make_obs(1'325, 100'325)));
        EXPECT(!s.sockets_allowed(make_obs(1'330, 100'330)));
        EXPECT(!s.accept_grant(h2_grant(2, 340, 103'340, 3'000), make_obs(1'340, 100'340)).has_value());
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'345, 100'345)) == Decision::reject);
    }
    {
        MediaState s(default_binding());
        s.abandon_unreleased_buffer_after_browser_exit();
        EXPECT(!s.browser_usable() && s.revoked() && s.cleanup_failed());
        EXPECT(!s.authorize(Action::startup, make_obs(1'000, 100'000, false)));
    }

    // Peer-reported H2 ENDED 1 is strictly peer-reported and invalidated by any later cleanup fault.
    const auto reach_clean_peer_ended = [](MediaState& s) {
        advance_to_active_granted(s);
        s.request_stop(make_obs(1'400, 100'400));
        EXPECT(s.begin_stop_post(make_obs(1'410, 100'410)).has_value());
        EXPECT(s.finish_stop_post(true, make_obs(1'420, 100'420)));
        EXPECT(s.accept_drain(h2_drain(), make_obs(1'430, 100'430)));
        EXPECT(s.begin_drained_post(make_obs(1'440, 100'440)).has_value());
        EXPECT(s.finish_drained_post(true, make_obs(1'450, 100'450)));
        EXPECT(s.accept_ended(h2_ended(true), make_obs(1'460, 100'460)));
        EXPECT(s.phase() == MediaPhase::ended && s.stop_facts().bridge_ended
            && s.stop_facts().peer_reported_end_clean && !s.stop_facts().end_uncertain
            && !s.cleanup_failed());
    };
    {
        MediaState s(default_binding());
        reach_clean_peer_ended(s);
        s.mark_cleanup_failure(make_obs(1'470, 100'470));
        EXPECT(s.cleanup_failed() && !s.stop_facts().peer_reported_end_clean && s.stop_facts().end_uncertain);
        const auto settled = s.settled_message();
        EXPECT(settled.has_value() && !settled->work_settled);
    }
    {
        MediaState s(default_binding());
        reach_clean_peer_ended(s);
        // Duplicate ENDED after ended triggers cleanup fault and invalidates positive peer-reported end state.
        EXPECT(!s.accept_ended(h2_ended(true), make_obs(1'470, 100'470)));
        EXPECT(s.cleanup_failed() && !s.stop_facts().peer_reported_end_clean && s.stop_facts().end_uncertain);
    }
    {
        MediaState s(default_binding());
        reach_clean_peer_ended(s);
        // Late binding/clock fault after ended invalidates positive peer-reported end state.
        EXPECT(!s.authorize(Action::cleanup, make_obs(1'470, 100'470, true, true, true, true, kGeneration + 1)));
        EXPECT(s.cleanup_failed() && !s.stop_facts().peer_reported_end_clean && s.stop_facts().end_uncertain);
    }
}

void test_active_post_authorization_reentrant_begin_and_close_settlement() {
    // Active pixels post: substitution (token, Action, wire, frame_id, dimensions, rgba_bytes, grant, cutoff)
    // and fresh observation checks (connection, attempt, generation, page, consent, desktop, visible Stop).
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        const auto wire = s.begin_pixels_post(1, 64, 32, 64u * 32u * 4u, make_obs(1'330, 100'330));
        EXPECT(wire.has_value());
        const auto info = s.active_post_info();
        EXPECT(info.has_value() && info->token != 0 && info->action == Action::pixels
            && info->frame_id == std::optional<Time>{1}
            && info->grant_sequence == std::optional<Time>{1}
            && info->width == std::optional<Time>{64}
            && info->height == std::optional<Time>{32}
            && info->rgba_bytes == std::optional<std::size_t>{64u * 32u * 4u}
            && info->not_after_unix_ms == std::optional<Time>{102'280});

        // Preflight authorize rejects active_post_ and open buffer.
        EXPECT(!s.authorize(Action::pixels, make_obs(1'331, 100'331)));
        EXPECT(!s.authorize(Action::idle, make_obs(1'331, 100'331)));

        // Substitution checks (do not corrupt live session when observation is valid).
        EXPECT(!s.authorize_active_post(0, Action::pixels, *wire, make_obs(1'332, 100'332)));
        EXPECT(!s.authorize_active_post(info->token + 1, Action::pixels, *wire, make_obs(1'332, 100'332)));
        EXPECT(!s.authorize_active_post(info->token, Action::idle, *wire, make_obs(1'332, 100'332)));
        EXPECT(!s.authorize_active_post(info->token, Action::begin, *wire, make_obs(1'332, 100'332)));
        const std::string bad_dims_wire = "H2 PIXELS " + std::string(kRun) + " 1 1 32 64 102280";
        const std::string bad_cutoff_wire = "H2 PIXELS " + std::string(kRun) + " 1 1 64 32 102281";
        EXPECT(!s.authorize_active_post(info->token, Action::pixels, bad_dims_wire, make_obs(1'332, 100'332)));
        EXPECT(!s.authorize_active_post(info->token, Action::pixels, bad_cutoff_wire, make_obs(1'332, 100'332)));
        EXPECT(!s.authorize_active_pixels_post(info->token, 2, 64, 32, 64u * 32u * 4u, *wire, make_obs(1'333, 100'333)));
        EXPECT(!s.authorize_active_pixels_post(info->token, 1, 32, 64, 64u * 32u * 4u, *wire, make_obs(1'333, 100'333)));
        EXPECT(!s.authorize_active_pixels_post(info->token, 1, 64, 32, 64u * 32u * 4u - 4u, *wire, make_obs(1'333, 100'333)));

        ActivePostMeta bad_grant_meta{};
        bad_grant_meta.grant_sequence = 2;
        EXPECT(!s.authorize_active_post(info->token, Action::pixels, *wire, make_obs(1'333, 100'333), bad_grant_meta));

        ActivePostMeta bad_cutoff_meta{};
        bad_cutoff_meta.frozen_cutoff = Clocks{3'281, 102'281};
        EXPECT(!s.authorize_active_post(info->token, Action::pixels, *wire, make_obs(1'333, 100'333), bad_cutoff_meta));

        ActivePostMeta good_meta{};
        good_meta.grant_sequence = 1;
        good_meta.frame_id = 1;
        good_meta.width = 64;
        good_meta.height = 32;
        good_meta.rgba_bytes = 64u * 32u * 4u;
        good_meta.frozen_cutoff = Clocks{3'280, 102'280};
        good_meta.not_after_unix_ms = 102'280;
        EXPECT(s.authorize_active_post(info->token, Action::pixels, *wire, make_obs(1'335, 100'335), good_meta));
        EXPECT(s.authorize_active_pixels_post(info->token, 1, 64, 32, 64u * 32u * 4u, *wire, make_obs(1'336, 100'336)));

        // Stale token rejected after finish_pixels_post.
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
        EXPECT(!s.authorize_active_post(info->token, Action::pixels, *wire, make_obs(1'345, 100'345)));
    }

    // Active post fresh observation failures (connection, attempt, generation, unloaded page, consent).
    const auto check_bad_active_post_obs = [](const LocalObservation& bad_obs) {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        const auto wire = s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330));
        EXPECT(wire.has_value());
        const auto tok = s.active_post_token();
        EXPECT(tok.has_value());
        EXPECT(!s.authorize_active_pixels_post(*tok, 1, 16, 16, 16u * 16u * 4u, *wire, bad_obs));
        EXPECT(s.revoked());
    };
    check_bad_active_post_obs(make_obs(1'335, 100'335, true, true, true, true, kGeneration, kOtherConnection, kAttempt));
    check_bad_active_post_obs(make_obs(1'335, 100'335, true, true, true, true, kGeneration, kConnection, kOtherAttempt));
    check_bad_active_post_obs(make_obs(1'335, 100'335, true, true, true, true, kGeneration + 1));
    check_bad_active_post_obs(make_obs(1'335, 100'335, false, true, true, true));
    check_bad_active_post_obs(make_obs(1'335, 100'335, true, false, true, true));

    // Active BEGIN wire substitution & interleaved Stop.
    {
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        const auto wire = s.begin_begin_post(make_obs(1'150, 100'150));
        EXPECT(wire.has_value());
        const auto tok = s.active_post_token();
        EXPECT(tok.has_value());
        const std::string sub_begin = expected_h2_begin(160'051);
        EXPECT(!s.authorize_active_post(*tok, Action::begin, sub_begin, make_obs(1'152, 100'152)));
        EXPECT(s.authorize_active_post(*tok, Action::begin, *wire, make_obs(1'153, 100'153)));
        s.request_stop(make_obs(1'155, 100'155));
        EXPECT(!s.authorize_active_post(*tok, Action::begin, *wire, make_obs(1'156, 100'156)));
    }

    // Interleaved Stop during staged pixels post and staged IDLE post.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        const auto wire = s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330));
        const auto tok = s.active_post_token();
        EXPECT(wire.has_value() && tok.has_value());
        s.request_stop(make_obs(1'335, 100'335));
        EXPECT(!s.authorize_active_pixels_post(*tok, 1, 16, 16, 16u * 16u * 4u, *wire, make_obs(1'336, 100'336)));
    }
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        const auto wire = s.begin_idle_post(1, make_obs(1'320, 100'320));
        const auto tok = s.active_post_token();
        EXPECT(wire.has_value() && tok.has_value());
        EXPECT(!s.authorize(Action::idle, make_obs(1'322, 100'322)));
        EXPECT(s.authorize_active_post(*tok, Action::idle, *wire, make_obs(1'323, 100'323)));
        EXPECT(!s.authorize_active_post(*tok, Action::idle, "H2 IDLE " + std::string(kRun) + " 1 2", make_obs(1'324, 100'324)));
        s.request_stop(make_obs(1'325, 100'325));
        EXPECT(!s.authorize_active_post(*tok, Action::idle, *wire, make_obs(1'326, 100'326)));
    }

    // Interleaved grant renewal (1 -> 2) invalidates staged grant-1 pixels and IDLE posts.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        const auto wire = s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330));
        const auto tok = s.active_post_token();
        EXPECT(wire.has_value() && tok.has_value());
        EXPECT(s.accept_grant(h2_grant(2, 400, 103'400, 3'000), make_obs(1'400, 100'400)).has_value());
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{1'420, 100'420}, 2, 2'980, 103'400),
            make_obs(1'430, 100'430)).has_value());
        EXPECT(s.approved_grant_sequence() == std::optional<Time>{2});
        EXPECT(!s.authorize_active_pixels_post(*tok, 1, 16, 16, 16u * 16u * 4u, *wire, make_obs(1'435, 100'435)));
    }
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        const auto wire = s.begin_idle_post(1, make_obs(1'320, 100'320));
        const auto tok = s.active_post_token();
        EXPECT(wire.has_value() && tok.has_value());
        EXPECT(s.accept_grant(h2_grant(2, 400, 103'400, 3'000), make_obs(1'400, 100'400)).has_value());
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{1'420, 100'420}, 2, 2'980, 103'400),
            make_obs(1'430, 100'430)).has_value());
        EXPECT(!s.authorize_active_post(*tok, Action::idle, *wire, make_obs(1'435, 100'435)));
    }

    // Deadline tightening & expiry reject staged pixels post when tightened cutoff falls below frozen wire not_after_unix.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        const auto wire = s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330));
        const auto tok = s.active_post_token();
        EXPECT(wire.has_value() && tok.has_value());

        // Service heartbeat tightens visibility to visible_ms=500 (cutoff -> 1840 / 100840 < frozen 102280).
        EXPECT(s.accept_service(
            make_active_granted(4, Clocks{1'340, 100'340}, 1, 2'910, 103'250, 500),
            make_obs(1'340, 100'340)).has_value());
        EXPECT(!s.revoked());
        EXPECT(!s.authorize_active_pixels_post(*tok, 1, 16, 16, 16u * 16u * 4u, *wire, make_obs(1'345, 100'345)));
    }
    {
        // UTC jump tightens monotonic deadline on staged pixels post; stalled UTC expires at tightened mono.
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        const auto wire = s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330));
        const auto tok = s.active_post_token();
        EXPECT(wire.has_value() && tok.has_value());
        // UTC jumps +780ms at mono=1340 -> tightened mono cutoff = 1340 + (102280 - 101120) = 2500.
        EXPECT(s.authorize_active_pixels_post(*tok, 1, 16, 16, 16u * 16u * 4u, *wire, make_obs(1'340, 101'120)));
        EXPECT(!s.authorize_active_pixels_post(*tok, 1, 16, 16, 16u * 16u * 4u, *wire, make_obs(2'500, 101'120)));
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::deadline_expired);
    }

    // STOP and DRAINED active post checks: original cleanup budget, exact run/drain binding,
    // ignoring only own active marker (while preflight rejects), and rejecting expiry / substitution / cleanup fault.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        s.request_stop(make_obs(1'400, 100'400));
        const auto stop_wire = s.begin_stop_post(make_obs(1'410, 100'410));
        const auto stop_tok = s.active_post_token();
        EXPECT(stop_wire.has_value() && stop_tok.has_value());
        EXPECT(!s.authorize(Action::stop, make_obs(1'415, 100'415)));
        EXPECT(!s.authorize_active_post(*stop_tok, Action::stop, "H2 STOP " + std::string(kOtherRun), make_obs(1'415, 100'415)));
        // Valid even with consent/desktop/Stop lost (already revoked/draining).
        EXPECT(s.authorize_active_post(*stop_tok, Action::stop, *stop_wire, make_obs(1'420, 100'420, true, false, false, false)));
        EXPECT(s.finish_stop_post(true, make_obs(1'425, 100'425, true, false, false, false)));
        EXPECT(!s.authorize_active_post(*stop_tok, Action::stop, *stop_wire, make_obs(1'426, 100'426, true, false, false, false)));

        EXPECT(s.accept_drain(h2_drain(), make_obs(1'430, 100'430, true, false, false, false)));
        const auto drained_wire = s.begin_drained_post(make_obs(1'440, 100'440, true, false, false, false));
        const auto drained_tok = s.active_post_token();
        EXPECT(drained_wire.has_value() && drained_tok.has_value());
        EXPECT(!s.authorize(Action::drained, make_obs(1'442, 100'442, true, false, false, false)));
        const std::string bad_drain_wire = "H2 DRAINED " + std::string(kRun) + " " + std::string(kOtherRun);
        EXPECT(!s.authorize_active_post(*drained_tok, Action::drained, bad_drain_wire, make_obs(1'442, 100'442, true, false, false, false)));
        EXPECT(s.authorize_active_post(*drained_tok, Action::drained, *drained_wire, make_obs(1'445, 100'445, true, false, false, false)));
        // Original cleanup budget expires at revoked_at (1400) + drain_ms (2500) = 3900.
        EXPECT(!s.authorize_active_post(*drained_tok, Action::drained, *drained_wire, make_obs(3'900, 100'445, true, false, false, false)));
        EXPECT(s.cleanup_failed());
    }
    {
        // STOP active post rejected once original cleanup budget expires on UTC.
        MediaState s(default_binding());
        advance_to_active_granted(s);
        s.request_stop(make_obs(1'400, 100'400));
        const auto stop_wire = s.begin_stop_post(make_obs(1'410, 100'410));
        const auto stop_tok = s.active_post_token();
        EXPECT(stop_wire.has_value() && stop_tok.has_value());
        EXPECT(!s.authorize_active_post(*stop_tok, Action::stop, *stop_wire, make_obs(1'420, 102'900)));
        EXPECT(s.cleanup_failed());
    }

    // Defer valid reentrant replies (H2 GRANT + early H2 FRAME) during H2 BEGIN post until post outcome;
    // restrict sockets to eligible BEGIN dispatch/completion.
    {
        // Success path in active_pending: reentrant grant + frame deferred until finish_begin_post(true).
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.accept_service(make_active_pregrant(2, Clocks{1'150, 100'150}), make_obs(1'160, 100'160)).has_value());
        EXPECT(!s.sockets_allowed(make_obs(1'165, 100'165)));

        const auto begin_wire = s.begin_begin_post(make_obs(1'170, 100'170));
        EXPECT(begin_wire.has_value());
        EXPECT(s.sockets_allowed(make_obs(1'172, 100'172))); // eligible BEGIN dispatch

        // Valid reentrant H2 GRANT 1 and H2 FRAME 1 1 deferred while H2 BEGIN post is still in flight.
        EXPECT(!s.accept_grant(h2_grant(1, 175, 103'175, 3'000), make_obs(1'175, 100'175)).has_value());
        EXPECT(!s.revoked() && s.has_deferred_begin_grant() && !s.pending_grant().has_value());
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'176, 100'176)) == Decision::defer);
        EXPECT(!s.revoked() && s.has_deferred_begin_frame() && !s.has_early_frame() && !s.has_active_frame());
        EXPECT(s.accept_frame_request(h2_frame(1, 2), make_obs(1'177, 100'177)) == Decision::reject);

        // finish_begin_post(true) promotes deferred grant + early frame!
        EXPECT(s.finish_begin_post(true, make_obs(1'180, 100'180)));
        EXPECT(s.begin_post_succeeded() && !s.has_deferred_begin_grant() && !s.has_deferred_begin_frame());
        EXPECT(s.pending_grant_sequence() == std::optional<Time>{1});
        EXPECT(s.has_early_frame());
        const auto deferred_grant = s.take_deferred_grant();
        EXPECT(deferred_grant.has_value() && deferred_grant->grant_sequence == 1 && encode_grant(*deferred_grant).has_value());
        EXPECT(!s.take_deferred_grant().has_value());

        EXPECT(s.accept_service(
            make_active_granted(3, Clocks{1'190, 100'190}, 1, 2'985, 103'175),
            make_obs(1'200, 100'200)).has_value());
        EXPECT(s.phase() == MediaPhase::active_granted && s.has_active_frame() && !s.has_early_frame());
    }
    {
        // Failure path: finish_begin_post(false) discards deferred reentrant grant + frame and blocks sockets.
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.accept_service(make_active_pregrant(2, Clocks{1'150, 100'150}), make_obs(1'160, 100'160)).has_value());
        EXPECT(s.begin_begin_post(make_obs(1'170, 100'170)).has_value());
        EXPECT(!s.accept_grant(h2_grant(1, 175, 103'175, 3'000), make_obs(1'175, 100'175)).has_value());
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'176, 100'176)) == Decision::defer);
        EXPECT(!s.finish_begin_post(false, make_obs(1'180, 100'180)));
        EXPECT(s.revoked() && !s.begin_post_succeeded() && !s.has_deferred_begin_grant()
            && !s.has_deferred_begin_frame() && !s.pending_grant().has_value()
            && !s.take_deferred_grant().has_value() && !s.has_pending_frame());
        EXPECT(!s.sockets_allowed(make_obs(1'185, 100'185)));
    }
    {
        // Reentrant grant during BEGIN post in begun_committed stays deferred until ACTIVE pregrant arrives.
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.begin_begin_post(make_obs(1'150, 100'150)).has_value());
        EXPECT(!s.accept_grant(h2_grant(1, 155, 103'155, 3'000), make_obs(1'155, 100'155)).has_value());
        EXPECT(!s.revoked() && s.has_deferred_begin_grant());
        EXPECT(s.finish_begin_post(true, make_obs(1'160, 100'160)));
        EXPECT(s.phase() == MediaPhase::begun_committed && !s.pending_grant().has_value() && s.has_deferred_begin_grant());
        EXPECT(s.accept_service(make_active_pregrant(2, Clocks{1'180, 100'180}), make_obs(1'200, 100'200)).has_value());
        EXPECT(s.phase() == MediaPhase::active_pending && s.pending_grant_sequence() == std::optional<Time>{1});
        const auto grant = s.take_deferred_grant();
        EXPECT(grant.has_value() && grant->grant_sequence == 1);
    }
    {
        // Invalid reentrant grant (wrong sequence) during H2 BEGIN post revokes immediately.
        MediaState s(default_binding());
        enter_first_stage_via_entry_point(s, 0);
        EXPECT(s.confirm_foreground_begin(foreground_begin_wire(160'050), make_obs(1'120, 100'120)));
        EXPECT(s.commit_begun(true, make_obs(1'140, 100'140)));
        EXPECT(s.accept_service(make_active_pregrant(2, Clocks{1'150, 100'150}), make_obs(1'160, 100'160)).has_value());
        EXPECT(s.begin_begin_post(make_obs(1'170, 100'170)).has_value());
        EXPECT(!s.accept_grant(h2_grant(2, 175, 103'175, 3'000), make_obs(1'175, 100'175)).has_value());
        EXPECT(s.revoked() && s.stop_facts().first_reason == StopReason::protocol_fault);
    }

    // RELEASED without Close must block paint, buffers_returned, SETTLED, and DRAINED until actual successful Close.
    {
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
        EXPECT(s.accept_released(h2_released(1), make_obs(1'350, 100'350)));
        EXPECT(s.buffer_open() && s.buffer_ready_to_close() && s.frame_metadata_count() == 0);
        EXPECT(!s.acknowledge_paint(1, 1, true, make_obs(1'355, 100'355)));

        // Stop -> STOP -> DRAIN without calling complete_buffer_close: settling MUST stay blocked.
        s.request_stop(make_obs(1'360, 100'360));
        EXPECT(s.begin_stop_post(make_obs(1'365, 100'365)).has_value());
        EXPECT(s.finish_stop_post(true, make_obs(1'370, 100'370)));
        EXPECT(s.accept_drain(h2_drain(), make_obs(1'375, 100'375)));
        EXPECT(!s.settlement_facts().buffers_returned && !s.settlement_facts().all_settled());
        const auto unsettled = s.settled_message();
        EXPECT(unsettled.has_value() && !unsettled->buffers_returned);
        EXPECT(!s.can_begin_drained_post(make_obs(1'380, 100'380)));
        EXPECT(!s.authorize(Action::drained, make_obs(1'380, 100'380)));
        EXPECT(!s.begin_drained_post(make_obs(1'380, 100'380)).has_value());

        // Actual successful Close unblocks buffers_returned, SETTLED, and DRAINED.
        EXPECT(s.complete_buffer_close(true, make_obs(1'385, 100'385)));
        EXPECT(!s.buffer_open() && s.settlement_facts().all_settled());
        const auto settled = s.settled_message();
        EXPECT(settled.has_value() && settled->work_settled && settled->held_released && settled->buffers_returned);
        EXPECT(s.begin_drained_post(make_obs(1'390, 100'390)).has_value());
        EXPECT(s.finish_drained_post(true, make_obs(1'395, 100'395)));
    }
    {
        // RELEASED followed by failed Close permanently blocks buffers_returned and DRAINED.
        MediaState s(default_binding());
        advance_to_active_granted(s);
        EXPECT(s.accept_frame_request(h2_frame(1, 1), make_obs(1'310, 100'310)) == Decision::accept);
        EXPECT(s.begin_frame_capture(1, make_obs(1'320, 100'320)));
        EXPECT(s.begin_pixels_post(1, 16, 16, 16u * 16u * 4u, make_obs(1'330, 100'330)).has_value());
        EXPECT(s.finish_pixels_post(1, PixelPost::posted, make_obs(1'340, 100'340)));
        EXPECT(s.accept_released(h2_released(1), make_obs(1'350, 100'350)));
        s.request_stop(make_obs(1'360, 100'360));
        EXPECT(s.begin_stop_post(make_obs(1'365, 100'365)).has_value());
        EXPECT(s.finish_stop_post(true, make_obs(1'370, 100'370)));
        EXPECT(s.accept_drain(h2_drain(), make_obs(1'375, 100'375)));
        EXPECT(!s.complete_buffer_close(false, make_obs(1'380, 100'380)));
        EXPECT(!s.settlement_facts().buffers_returned && s.cleanup_failed());
        EXPECT(!s.can_begin_drained_post(make_obs(1'385, 100'385)));
        EXPECT(!s.begin_drained_post(make_obs(1'385, 100'385)).has_value());
    }
}

} // namespace

int main() {
    test_lifecycle_and_production_h2_helpers();
    test_invalid_phase_shortcuts();
    test_bindings_and_local_conditions();
    test_deadlines_caps_transit_and_nonreviving();
    test_clock_rollback_and_stalled_utc();
    test_stale_echo_and_grant_flow();
    test_bounded_early_frame_drift_and_no_cross_grant_pixels();
    test_static_dxgi_idle();
    test_early_release_paint_and_input_gating();
    test_crossed_writes_stop_reentry_and_drained_settlement();
    test_cutoff_expiry_and_rollback_latch_regression();
    test_provisional_stage_wire_and_grant_alignment();
    test_strict_stage_begin_begun_all_entry_points();
    test_input_injection_races_and_reordering();
    test_live_local_loss_browser_exit_and_peer_ended_invalidation();
    test_active_post_authorization_reentrant_begin_and_close_settlement();

    if (g_failures != 0) {
        std::cerr << "staff_media_state_tests FAILED: " << g_failures << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "staff_media_state_tests PASSED\n";
    return EXIT_SUCCESS;
}
