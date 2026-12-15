#include "staff_media_protocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace frontera::staff_media;

constexpr std::string_view kAttempt = "11111111111111111111111111111111";
constexpr std::string_view kRun = "22222222222222222222222222222222";
constexpr std::string_view kBeginNonce = "33333333333333333333333333333333";
constexpr std::string_view kOtherId = "44444444444444444444444444444444";

constexpr std::string_view kGoldenStage =
    "FRONTERA-MEDIA-2 STAGE "
    "11111111111111111111111111111111 "
    "22222222222222222222222222222222 "
    "33333333333333333333333333333333 "
    "1 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400\n";

constexpr std::string_view kGoldenActive =
    "FRONTERA-MEDIA-2 ACTIVE "
    "11111111111111111111111111111111 "
    "22222222222222222222222222222222 "
    "33333333333333333333333333333333 "
    "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 2700 1800000002900\n";

constexpr std::string_view kGoldenRevoke =
    "FRONTERA-MEDIA-2 REVOKE "
    "11111111111111111111111111111111 "
    "22222222222222222222222222222222 "
    "33333333333333333333333333333333\n";

constexpr std::string_view kGoldenGrant =
    "FRONTERA-MEDIA-2 GRANT "
    "11111111111111111111111111111111 "
    "22222222222222222222222222222222 "
    "33333333333333333333333333333333 "
    "1 0 1800000002900 3000\n";

constexpr std::string_view kGoldenEvidence =
    "FRONTERA-MEDIA-2 EVIDENCE "
    "11111111111111111111111111111111 "
    "22222222222222222222222222222222 "
    "33333333333333333333333333333333 "
    "STOP AQI\n";

constexpr std::string_view kGoldenSettled =
    "FRONTERA-MEDIA-2 SETTLED "
    "11111111111111111111111111111111 "
    "22222222222222222222222222222222 "
    "33333333333333333333333333333333 "
    "1 1 0\n";

constexpr Time kBaseUnix = 1'800'000'000'000;
int checks = 0;

void check(bool condition, std::string_view name) {
    if (!condition) throw std::runtime_error(std::string(name));
    ++checks;
}

Scope golden_scope() {
    return Scope{std::string(kAttempt), std::string(kRun), std::string(kBeginNonce)};
}

std::string build_service_line(std::string_view verb, const Scope& scope, std::string_view tail = {}) {
    std::string line(protocol_prefix);
    line.push_back(' ');
    line.append(verb);
    line.push_back(' ');
    line.append(scope.attempt);
    line.push_back(' ');
    line.append(scope.run);
    line.push_back(' ');
    line.append(scope.begin_nonce);
    if (!tail.empty()) {
        line.push_back(' ');
        line.append(tail);
    }
    line.push_back('\n');
    return line;
}

StageMessage make_stage(
    Time snapshot,
    Clocks observed,
    Time native_ms = 25'000,
    Time poll_ms = 40'000,
    Time offer_ms = 80'000,
    Time hard_ms = 1'700'000,
    Time visible_ms = 1'700,
    Time join_ms = 9'000,
    Time begin_ms = 1'400) {
    return StageMessage{
        golden_scope(),
        snapshot,
        observed,
        DeadlineDurations{native_ms, poll_ms, offer_ms, hard_ms, visible_ms, join_ms},
        begin_ms,
    };
}

ActiveMessage make_pregrant_active(
    Time snapshot,
    Clocks observed,
    Time join_ms = 8'800,
    Time native_ms = 24'800,
    Time poll_ms = 39'800,
    Time offer_ms = 79'800,
    Time hard_ms = 1'699'800,
    Time visible_ms = 1'500) {
    return ActiveMessage{
        golden_scope(),
        snapshot,
        observed,
        DeadlineDurations{native_ms, poll_ms, offer_ms, hard_ms, visible_ms, join_ms},
        std::nullopt,
    };
}

ActiveMessage make_granted_active(
    Time snapshot,
    Clocks observed,
    Time grant_seq,
    Time transport_ms,
    Time transport_unix,
    Time native_ms = 24'800,
    Time poll_ms = 39'800,
    Time offer_ms = 79'800,
    Time hard_ms = 1'699'800,
    Time visible_ms = 1'500) {
    return ActiveMessage{
        golden_scope(),
        snapshot,
        observed,
        DeadlineDurations{native_ms, poll_ms, offer_ms, hard_ms, visible_ms, 0},
        WireTransportGrant{grant_seq, transport_ms, transport_unix},
    };
}

void test_golden_vectors() {
    const Scope scope = golden_scope();
    check(valid_scope(scope), "golden scope valid");

    // Verify owning decoded message survives destruction/overwrite of the source wire buffer.
    std::optional<ServiceMessage> stage_msg;
    {
        std::string transient(kGoldenStage);
        stage_msg = decode_service_message(transient, scope);
        transient.assign(transient.size(), 'x');
    }
    check(stage_msg.has_value() && stage_msg->kind() == ServiceKind::stage && stage_msg->as_stage() != nullptr,
        "decode golden STAGE");
    const StageMessage& stage = *stage_msg->as_stage();
    check(stage.scope == scope && stage.snapshot == 1
        && same_clocks(stage.observed, Clocks{15'000, kBaseUnix})
        && stage.durations.native_ms == 25'000 && stage.durations.poll_ms == 40'000
        && stage.durations.offer_ms == 80'000 && stage.durations.hard_ms == 1'700'000
        && stage.durations.visible_ms == 1'700 && stage.durations.join_ms == 9'000
        && stage.begin_ms == 1'400, "golden STAGE field values");

    const auto active_msg = decode_service_message(kGoldenActive, scope);
    check(active_msg.has_value() && active_msg->kind() == ServiceKind::active && active_msg->as_active() != nullptr,
        "decode golden ACTIVE");
    const ActiveMessage& active = *active_msg->as_active();
    check(active.scope == scope && active.snapshot == 2
        && same_clocks(active.observed, Clocks{15'200, kBaseUnix + 200})
        && active.durations.native_ms == 24'800 && active.durations.poll_ms == 39'800
        && active.durations.offer_ms == 79'800 && active.durations.hard_ms == 1'699'800
        && active.durations.visible_ms == 1'500 && active.durations.join_ms == 0
        && active.transport.has_value() && active.transport->grant_sequence == 1
        && active.transport->transport_ms == 2'700 && active.transport->transport_unix == kBaseUnix + 2'900,
        "golden ACTIVE field values");

    const auto revoke_msg = decode_service_message(kGoldenRevoke, scope);
    check(revoke_msg.has_value() && revoke_msg->is_revoke() && revoke_msg->kind() == ServiceKind::revoke
        && revoke_msg->scope() == scope, "decode golden REVOKE");

    const GrantMessage grant{scope, 1, 0, kBaseUnix + 2'900, 3'000};
    const auto grant_wire = encode_grant(grant);
    check(grant_wire.has_value() && *grant_wire == kGoldenGrant, "encode golden GRANT");
    const auto grant_via_notice = encode_grant(
        scope, frontera::tunnel_web::GrantNotice{scope.run, 1, 0, kBaseUnix + 2'900, 3'000});
    check(grant_via_notice.has_value() && *grant_via_notice == kGoldenGrant, "encode golden GRANT from GrantNotice");
    const auto grant_via_helper = encode_helper_message(HelperMessage{grant});
    check(grant_via_helper.has_value() && *grant_via_helper == kGoldenGrant, "encode golden GRANT via HelperMessage");

    const EvidenceMessage evidence{scope, EvidenceKind::stop, {0x01, 0x02}};
    const auto evidence_wire = encode_evidence(evidence);
    check(evidence_wire.has_value() && *evidence_wire == kGoldenEvidence, "encode golden EVIDENCE");
    const auto evidence_b64 = encode_evidence_base64url(scope, EvidenceKind::stop, "AQI");
    check(evidence_b64.has_value() && *evidence_b64 == kGoldenEvidence, "encode golden EVIDENCE from base64url");
    const auto evidence_via_helper = encode_helper_message(HelperMessage{evidence});
    check(evidence_via_helper.has_value() && *evidence_via_helper == kGoldenEvidence,
        "encode golden EVIDENCE via HelperMessage");
    const auto decoded_aqi = decode_base64url("AQI");
    check(decoded_aqi.has_value() && *decoded_aqi == std::vector<std::uint8_t>({0x01, 0x02}),
        "decode golden base64url AQI");

    const SettledMessage settled{scope, true, true, false};
    const auto settled_wire = encode_settled(settled);
    check(settled_wire.has_value() && *settled_wire == kGoldenSettled, "encode golden SETTLED");
    const auto settled_via_helper = encode_helper_message(HelperMessage{settled});
    check(settled_via_helper.has_value() && *settled_via_helper == kGoldenSettled,
        "encode golden SETTLED via HelperMessage");

    // End-to-end golden STAGE -> pregrant ACTIVE -> granted ACTIVE through stateful validator and ServiceUpdate adapter.
    ServiceDeadlineValidator validator(scope);
    check(!validator.revoked() && !validator.active() && !validator.has_grant(),
        "fresh validator starts unrevoked, inactive, and ungranted");
    const auto stage_proj = validator.accept(*stage_msg, Clocks{15'050, kBaseUnix + 50});
    check(stage_proj.has_value() && stage_proj->transit_ms == 50
        && stage_proj->native_until == 40'000 && stage_proj->poll_until == 55'000
        && stage_proj->offer_until == 95'000 && stage_proj->hard_until == 1'715'000
        && stage_proj->visible_until == 16'700 && stage_proj->join_until == 24'000
        && stage_proj->begin_until == 16'400 && !stage_proj->transport.has_value()
        && stage_proj->effective_mono_cutoff() == 16'400
        && !validator.active() && !validator.has_grant(), "stateful golden STAGE projection");
    const auto stage_update = stage_proj->to_service_update();
    check(stage_update.has_value() && stage_update->attempt == kAttempt && stage_update->run == kRun
        && stage_update->sequence == 1 && stage_update->begin_until == 16'400 && stage_update->join_until == 24'000,
        "golden STAGE ServiceUpdate interop");

    const auto pregrant_proj = validator.accept(
        make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}, 8'900, 24'900, 39'900, 79'900, 1'699'900, 1'600),
        Clocks{15'150, kBaseUnix + 150});
    check(pregrant_proj.has_value() && pregrant_proj->transit_ms == 50
        && pregrant_proj->join_until == 24'000 && pregrant_proj->begin_until == 0
        && !pregrant_proj->transport.has_value()
        && validator.active() && !validator.has_grant(), "stateful pregrant ACTIVE precedes first grant");

    ActiveMessage granted_golden = active;
    granted_golden.snapshot = 3;
    const auto active_proj = validator.accept(granted_golden, Clocks{15'250, kBaseUnix + 250});
    check(active_proj.has_value() && active_proj->transit_ms == 50
        && active_proj->native_until == 40'000 && active_proj->poll_until == 55'000
        && active_proj->offer_until == 95'000 && active_proj->hard_until == 1'715'000
        && active_proj->visible_until == 16'700 && active_proj->join_until == 24'000
        && active_proj->begin_until == 0 && active_proj->transport.has_value()
        && active_proj->transport->grant_sequence == 1
        && same_clocks(active_proj->transport->until, Clocks{17'900, kBaseUnix + 2'900})
        && active_proj->effective_mono_cutoff() == 16'700
        && validator.active() && validator.has_grant(), "stateful golden ACTIVE projection");
    const auto active_update = active_proj->to_service_update();
    check(active_update.has_value() && active_update->sequence == 3 && active_update->begin_until == 0
        && active_update->join_until == 24'000 && active_update->transport.has_value()
        && active_update->transport->grant_sequence == 1
        && same_clocks(active_update->transport->until, Clocks{17'900, kBaseUnix + 2'900}),
        "golden ACTIVE ServiceUpdate interop retains clipped join_until");
}

void test_counter_milliseconds() {
    constexpr Time kMaxInt64 = std::numeric_limits<Time>::max();
    constexpr Time kMaxWholeSeconds = kMaxInt64 / 1'000;

    check(counter_milliseconds(150'000'000, 10'000'000) == 15'000, "exact 10MHz QPC conversion");
    check(counter_milliseconds(152'009'999, 10'000'000) == 15'200, "floor QPC fractional millisecond");
    check(counter_milliseconds(1'234'567, 10'000) == 123'456, "floor QPC non-round frequency");
    check(counter_milliseconds(0, 10'000'000) == 0, "zero ticks yields zero ms");
    check(counter_milliseconds(999, 1'000'000) == 0, "sub-millisecond ticks floor to zero");

    check(!counter_milliseconds(-1, 10'000), "reject negative ticks");
    check(!counter_milliseconds(10, 0), "reject zero frequency");
    check(!counter_milliseconds(10, -10), "reject negative frequency");

    check(counter_milliseconds(kMaxWholeSeconds, 1) == kMaxWholeSeconds * 1'000, "max whole seconds succeeds");
    check(!counter_milliseconds(kMaxWholeSeconds + 1, 1), "whole seconds overflow rejected");
    check(!counter_milliseconds(kMaxInt64, 1), "INT64_MAX ticks at 1Hz rejected");
    check(counter_milliseconds(kMaxWholeSeconds * 500 + 403, 500) == kMaxInt64 - 1,
        "exact boundary 1ms below INT64_MAX succeeds");
    check(!counter_milliseconds(kMaxWholeSeconds * 500 + 404, 500),
        "exact boundary 1ms above INT64_MAX rejected");
    check(counter_milliseconds(kMaxInt64 - 1, kMaxInt64) == 999,
        "huge frequency remainder computes exact floor without overflow");
    check(counter_milliseconds(kMaxInt64, kMaxInt64) == 1'000, "INT64_MAX ticks == INT64_MAX frequency");

    const auto clocks = make_receipt_clocks(150'000'000, 10'000'000, kBaseUnix);
    check(clocks.has_value() && same_clocks(*clocks, Clocks{15'000, kBaseUnix}), "make_receipt_clocks valid");
    check(!make_receipt_clocks(0, 10'000'000, kBaseUnix), "make_receipt_clocks rejects zero QPC ms");
    check(!make_receipt_clocks(150'000'000, 10'000'000, 0), "make_receipt_clocks rejects zero UTC");
    check(!make_receipt_clocks(150'000'000, 10'000'000, max_wire_integer + 1),
        "make_receipt_clocks rejects UTC above max safe integer");
}

void test_malformed_framing_and_aliases() {
    const Scope scope = golden_scope();

    check(!decode_service_message("", scope), "reject empty line");
    check(!decode_service_message("\n", scope), "reject bare LF");

    std::string no_lf(kGoldenRevoke);
    no_lf.pop_back();
    check(!decode_service_message(no_lf, scope), "reject missing trailing LF");

    std::string crlf = no_lf + "\r\n";
    check(!decode_service_message(crlf, scope), "reject CRLF");

    std::string double_lf = std::string(kGoldenRevoke) + "\n";
    check(!decode_service_message(double_lf, scope), "reject extra trailing LF");

    std::string two_lines = std::string(kGoldenRevoke) + std::string(kGoldenRevoke);
    check(!decode_service_message(two_lines, scope), "reject embedded LF / multiple lines");

    check(!decode_service_message(" " + std::string(kGoldenRevoke), scope), "reject leading space");
    check(!decode_service_message(no_lf + " \n", scope), "reject trailing space before LF");

    std::string double_space(kGoldenRevoke);
    double_space.insert(double_space.find(' '), " ");
    check(!decode_service_message(double_space, scope), "reject double space");

    std::string tab_sep(kGoldenRevoke);
    tab_sep[tab_sep.find(' ')] = '\t';
    check(!decode_service_message(tab_sep, scope), "reject tab separator");

    std::string with_nul(kGoldenRevoke);
    with_nul.insert(with_nul.size() - 1, 1, '\0');
    check(!decode_service_message(with_nul, scope), "reject embedded NUL");

    std::string with_ctrl(kGoldenRevoke);
    with_ctrl[0] = '\x01';
    check(!decode_service_message(with_ctrl, scope), "reject control byte < 0x20");

    std::string with_del(kGoldenRevoke);
    with_del.insert(with_del.size() - 1, 1, '\x7F');
    check(!decode_service_message(with_del, scope), "reject DEL 0x7F");

    std::string with_high_bit(kGoldenRevoke);
    with_high_bit.insert(with_high_bit.size() - 1, 1, static_cast<char>(0x80));
    check(!decode_service_message(with_high_bit, scope), "reject non-ASCII >= 0x80");

    std::string overlong = no_lf + " " + std::string(maximum_line_bytes, 'a') + "\n";
    check(overlong.size() > maximum_line_bytes && !decode_service_message(overlong, scope),
        "reject line > 4096 bytes");

    std::string exact_4096 = no_lf + " " + std::string(maximum_line_bytes - no_lf.size() - 2, 'a') + "\n";
    check(exact_4096.size() == maximum_line_bytes && !decode_service_message(exact_4096, scope),
        "reject malformed 4096-byte line");

    // Prefix and verb aliases.
    for (const std::string_view bad_prefix : {
             "FRONTERA-MEDIA-1", "FRONTERA-MEDIA-3", "frontera-media-2", "FRONTERA-TUNNEL-2", "H2"}) {
        std::string line(bad_prefix);
        line.append(" REVOKE ").append(kAttempt).append(" ").append(kRun).append(" ").append(kBeginNonce).push_back('\n');
        check(!decode_service_message(line, scope), "reject prefix alias");
    }

    for (const std::string_view bad_verb : {
             "stage", "Stage", "active", "Active", "revoke", "Revoke", "STOP", "BEGIN", "PREPARE", "READY"}) {
        check(!decode_service_message(build_service_line(bad_verb, scope), scope), "reject verb alias");
    }

    // Wrong token counts on each service verb.
    check(!decode_service_message(build_service_line("REVOKE", scope, "1"), scope), "reject REVOKE with tail");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 25000 40000 80000 1700000 1700 9000"),
              scope),
        "reject STAGE missing beginMs");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400 1"),
              scope),
        "reject STAGE with extra token");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope,
                  "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 2700"),
              scope),
        "reject ACTIVE missing transportUnix");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope,
                  "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 2700 1800000002900 1"),
              scope),
        "reject ACTIVE with extra token");
}

void test_wrong_direction_and_scope() {
    const Scope scope = golden_scope();

    // Direction enforcement: helper->service lines MUST be rejected by the service decoder.
    check(!decode_service_message(kGoldenGrant, scope), "service decoder rejects GRANT");
    check(!decode_service_message(kGoldenEvidence, scope), "service decoder rejects EVIDENCE");
    check(!decode_service_message(kGoldenSettled, scope), "service decoder rejects SETTLED");

    // Wrong expected scope mismatches.
    check(!decode_service_message(kGoldenStage, Scope{std::string(kOtherId), std::string(kRun), std::string(kBeginNonce)}),
        "reject wrong attempt");
    check(!decode_service_message(kGoldenStage, Scope{std::string(kAttempt), std::string(kOtherId), std::string(kBeginNonce)}),
        "reject wrong run");
    check(!decode_service_message(kGoldenStage, Scope{std::string(kAttempt), std::string(kRun), std::string(kOtherId)}),
        "reject wrong beginNonce");
    check(!decode_service_message(kGoldenRevoke, Scope{std::string(kRun), std::string(kAttempt), std::string(kBeginNonce)}),
        "reject swapped attempt/run");
    check(!decode_service_message(kGoldenRevoke, Scope{std::string(kAttempt), std::string(kBeginNonce), std::string(kRun)}),
        "reject swapped run/beginNonce");

    // Invalid identities (uppercase, non-hex, short/long, all-zero, duplicate pairs).
    const std::array<Scope, 9> bad_scopes{{
        {"A1111111111111111111111111111111", std::string(kRun), std::string(kBeginNonce)},
        {"g1111111111111111111111111111111", std::string(kRun), std::string(kBeginNonce)},
        {"1111111111111111111111111111111", std::string(kRun), std::string(kBeginNonce)},
        {"111111111111111111111111111111111", std::string(kRun), std::string(kBeginNonce)},
        {"00000000000000000000000000000000", std::string(kRun), std::string(kBeginNonce)},
        {std::string(kAttempt), std::string(kAttempt), std::string(kBeginNonce)},
        {std::string(kAttempt), std::string(kRun), std::string(kAttempt)},
        {std::string(kAttempt), std::string(kRun), std::string(kRun)},
        {std::string(kAttempt), std::string(kAttempt), std::string(kAttempt)},
    }};
    for (const auto& bad : bad_scopes) {
        check(!valid_scope(bad), "invalid scope flagged");
        check(!decode_service_message(build_service_line("REVOKE", bad), bad),
            "decoder rejects invalid scope even when wire matches");
        check(!encode_grant(GrantMessage{bad, 1, 0, kBaseUnix + 2'900, 3'000}), "GRANT encoder rejects invalid scope");
        check(!encode_evidence(EvidenceMessage{bad, EvidenceKind::stop, {0x01}}),
            "EVIDENCE encoder rejects invalid scope");
        check(!encode_settled(SettledMessage{bad, true, false, false}), "SETTLED encoder rejects invalid scope");
    }

    check(!encode_grant(scope, frontera::tunnel_web::GrantNotice{std::string(kOtherId), 1, 0, kBaseUnix + 2'900, 3'000}),
        "GRANT GrantNotice overload rejects mismatched run");
}

void test_integer_caps_and_active_coupling() {
    const Scope scope = golden_scope();

    // Canonical integer syntax negatives.
    for (const std::string_view bad_num : {
             "", "00", "01", "+1", "-1", "-0", "+0", "9007199254740992", "99999999999999999999", "1_000", "1.0", "0x10"}) {
        check(!parse_wire_integer(bad_num, false), "reject non-canonical positive integer");
        check(!parse_wire_integer(bad_num, true), "reject non-canonical zero-allowed integer");
    }
    check(!parse_wire_integer("0", false) && parse_wire_integer("0", true) == 0, "zero only when explicitly allowed");
    check(parse_wire_integer("9007199254740991", false) == max_wire_integer, "exact max safe integer accepted");

    // Leading zeros rejected in wire messages even for zero-allowed fields.
    check(!decode_service_message(
              build_service_line("STAGE", scope, "01 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400"),
              scope),
        "reject leading zero snapshot");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 00 1 2700 1800000002900"),
              scope),
        "reject leading zero joinMs");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 8000 00 0 0"),
              scope),
        "reject leading zero grantSeq");

    // Zero forbidden on positive fields.
    check(!decode_service_message(
              build_service_line("STAGE", scope, "0 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400"),
              scope),
        "reject snapshot=0");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 0 1800000000000 25000 40000 80000 1700000 1700 9000 1400"),
              scope),
        "reject qpcMs=0");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 0 25000 40000 80000 1700000 1700 9000 1400"),
              scope),
        "reject observedUnix=0");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 0 40000 80000 1700000 1700 9000 1400"),
              scope),
        "reject nativeMs=0");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 25000 40000 80000 1700000 1700 0 1400"),
              scope),
        "reject STAGE joinMs=0");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 25000 40000 80000 1700000 1700 9000 0"),
              scope),
        "reject STAGE beginMs=0");

    // Exact duration caps accepted; cap + 1 rejected for every cap.
    check(decode_service_message(
              build_service_line("STAGE", scope,
                  "9007199254740991 9007199254740991 9007199254740991 30000 45000 90000 1800000 2000 12000 2000"),
              scope).has_value(),
        "accept exact STAGE duration caps and max safe integers");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 30001 45000 90000 1800000 2000 12000 2000"),
              scope),
        "reject nativeMs > 30000");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 30000 45001 90000 1800000 2000 12000 2000"),
              scope),
        "reject pollMs > 45000");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 30000 45000 90001 1800000 2000 12000 2000"),
              scope),
        "reject offerMs > 90000");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 30000 45000 90000 1800001 2000 12000 2000"),
              scope),
        "reject hardMs > 1800000");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 30000 45000 90000 1800000 2001 12000 2000"),
              scope),
        "reject visibleMs > 2000");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 30000 45000 90000 1800000 2000 12001 2000"),
              scope),
        "reject joinMs > 12000");
    check(!decode_service_message(
              build_service_line("STAGE", scope, "1 15000 1800000000000 30000 45000 90000 1800000 2000 12000 2001"),
              scope),
        "reject beginMs > 2000");

    // ACTIVE pregrant vs granted coupling and transport cap / inverted grant rejection.
    const auto pregrant = decode_service_message(
        build_service_line("ACTIVE", scope,
            "2 15200 1800000000200 30000 45000 90000 1800000 2000 12000 0 0 0"),
        scope);
    check(pregrant.has_value() && pregrant->as_active() != nullptr
        && pregrant->as_active()->durations.join_ms == 12'000
        && !pregrant->as_active()->transport.has_value(),
        "accept pregrant ACTIVE at exact caps");

    const auto granted_cap = decode_service_message(
        build_service_line("ACTIVE", scope,
            "2 15200 1800000000200 30000 45000 90000 1800000 2000 0 9007199254740991 3000 9007199254740991"),
        scope);
    check(granted_cap.has_value() && granted_cap->as_active() != nullptr
        && granted_cap->as_active()->durations.join_ms == 0
        && granted_cap->as_active()->transport.has_value()
        && granted_cap->as_active()->transport->transport_ms == 3'000,
        "accept granted ACTIVE at exact transport cap");

    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 3001 1800000003201"),
              scope),
        "reject transportMs > 3000");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 2700 1800000000200"),
              scope),
        "reject expired wire grant (transportUnix == observedUnix)");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 2700 1800000000199"),
              scope),
        "reject inverted wire grant (transportUnix < observedUnix)");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 1 1 2700 1800000002900"),
              scope),
        "reject ACTIVE with both joinMs > 0 and grant");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 1 1 0 0"),
              scope),
        "reject ACTIVE with joinMs > 0 and partial grant");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 0 0 0"),
              scope),
        "reject ACTIVE with joinMs == 0 and zero grant");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 0 1800000002900"),
              scope),
        "reject ACTIVE with joinMs == 0 and transportMs == 0");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 1 2700 0"),
              scope),
        "reject ACTIVE with joinMs == 0 and transportUnix == 0");
    check(!decode_service_message(
              build_service_line("ACTIVE", scope, "2 15200 1800000000200 24800 39800 79800 1699800 1500 0 0 2700 1800000002900"),
              scope),
        "reject ACTIVE with joinMs == 0 and grantSeq == 0");
}

void test_helper_encoders_and_base64url() {
    const Scope scope = golden_scope();

    // GRANT bounds.
    check(encode_grant(GrantMessage{scope, max_wire_integer, max_wire_integer, max_wire_integer, 1}).has_value(),
        "accept GRANT at exact safe integer limits and ttl=1");
    check(!encode_grant(GrantMessage{scope, 0, 0, kBaseUnix + 2'900, 3'000}), "reject GRANT grantSeq=0");
    check(!encode_grant(GrantMessage{scope, max_wire_integer + 1, 0, kBaseUnix + 2'900, 3'000}),
        "reject GRANT grantSeq overflow");
    check(!encode_grant(GrantMessage{scope, 1, -1, kBaseUnix + 2'900, 3'000}), "reject GRANT negative elapsed");
    check(!encode_grant(GrantMessage{scope, 1, max_wire_integer + 1, kBaseUnix + 2'900, 3'000}),
        "reject GRANT elapsed overflow");
    check(!encode_grant(GrantMessage{scope, 1, 0, 0, 3'000}), "reject GRANT untilUnix=0");
    check(!encode_grant(GrantMessage{scope, 1, 0, max_wire_integer + 1, 3'000}), "reject GRANT untilUnix overflow");
    check(!encode_grant(GrantMessage{scope, 1, 0, kBaseUnix + 2'900, 0}), "reject GRANT ttl=0");
    check(!encode_grant(GrantMessage{scope, 1, 0, kBaseUnix + 2'900, 3'001}), "reject GRANT ttl > 3000");

    // EVIDENCE kinds, alphabet, and 1..2048 decoded byte limits.
    const auto manifest_line = encode_evidence(EvidenceMessage{scope, EvidenceKind::manifest, {0x00}});
    check(manifest_line.has_value() && manifest_line->ends_with(" MANIFEST AA\n"), "encode MANIFEST 1-byte zero");
    const auto ended_line = encode_evidence(EvidenceMessage{scope, EvidenceKind::ended, {0xFB, 0xFF, 0xFE}});
    check(ended_line.has_value() && ended_line->ends_with(" ENDED -__-\n"), "encode ENDED base64url - and _");
    const auto single_ff = encode_base64url(std::array<std::uint8_t, 1>{0xFF});
    check(single_ff.has_value() && *single_ff == "_w"
        && decode_base64url("_w") == std::vector<std::uint8_t>{0xFF}, "base64url 1-byte 0xFF round-trip");

    std::vector<std::uint8_t> max_payload(max_evidence_bytes);
    for (std::size_t i = 0; i < max_payload.size(); ++i) {
        max_payload[i] = static_cast<std::uint8_t>((i * 37u + 13u) & 0xFFu);
    }
    const auto max_b64 = encode_base64url(max_payload);
    check(max_b64.has_value() && max_b64->size() == max_evidence_base64url_chars, "2048 bytes encodes to 2731 chars");
    const auto max_decoded = decode_base64url(*max_b64);
    check(max_decoded.has_value() && *max_decoded == max_payload, "2048-byte base64url exact round-trip");
    const auto max_ev_line = encode_evidence(scope, EvidenceKind::manifest, max_payload);
    check(max_ev_line.has_value() && max_ev_line->size() <= maximum_line_bytes, "2048-byte EVIDENCE fits within 4096");

    std::vector<std::uint8_t> too_large(max_evidence_bytes + 1, 0x42);
    check(!encode_evidence(scope, EvidenceKind::manifest, std::span<const std::uint8_t>{}), "reject 0-byte EVIDENCE");
    check(!encode_evidence(scope, EvidenceKind::manifest, too_large), "reject 2049-byte EVIDENCE");
    check(!encode_evidence(EvidenceMessage{scope, static_cast<EvidenceKind>(99), {0x01}}), "reject invalid EvidenceKind");

    // Non-canonical / padded / non-URL base64url rejection.
    for (const std::string_view bad_b64 : {
             "", "A", "AAAAA", "AQI=", "AA==", "A+I", "A/I", "AQJ", "AQK", "AQL", "AB", "_x", "AQ I"}) {
        check(!decode_base64url(bad_b64), "decode_base64url rejects malformed/non-canonical token");
        check(!encode_evidence_base64url(scope, EvidenceKind::stop, bad_b64),
            "encode_evidence_base64url rejects malformed/non-canonical token");
    }
    const std::string b64_2049_bytes(max_evidence_base64url_chars + 1, 'A'); // 2732 chars -> 2049 bytes
    check(!decode_base64url(b64_2049_bytes), "decode_base64url rejects 2049 decoded bytes");

    // SETTLED all 8 bit combinations.
    for (int mask = 0; mask < 8; ++mask) {
        const bool work = (mask & 4) != 0;
        const bool held = (mask & 2) != 0;
        const bool returned = (mask & 1) != 0;
        const auto line = encode_settled(SettledMessage{scope, work, held, returned});
        const std::string expected_tail = std::string(work ? "1 " : "0 ")
            + (held ? "1 " : "0 ") + (returned ? "1\n" : "0\n");
        check(line.has_value() && line->ends_with(expected_tail), "encode SETTLED bit combination");
    }
}

void test_pure_projection() {
    const Scope scope = golden_scope();
    const auto stage = *decode_service_message(kGoldenStage, scope)->as_stage();
    const auto active = *decode_service_message(kGoldenActive, scope)->as_active();

    // Equal monotonic and UTC age (transit = 100).
    const auto p1 = project_service_deadlines(stage, Clocks{15'100, kBaseUnix + 100});
    check(p1.has_value() && p1->transit_ms == 100
        && p1->native_until == 40'000 && p1->visible_until == 16'700
        && p1->join_until == 24'000 && p1->begin_until == 16'400,
        "pure STAGE projection with symmetric transit");

    // Local UTC lagging service UTC by 1ms: effective UTC advances by mono_age, never extends.
    const auto p_lag = project_service_deadlines(stage, Clocks{15'100, kBaseUnix + 99});
    check(p_lag.has_value() && p_lag->transit_ms == 100
        && same_clocks(p_lag->effective_receipt, Clocks{15'100, kBaseUnix + 100})
        && p_lag->begin_until == 16'400,
        "pure projection deducts mono transit when local UTC lags");

    // UTC age exceeds monotonic age: max(mono_age=100, utc_age=150) = 150 subtracted from every duration.
    const auto p_utc_lead = project_service_deadlines(stage, Clocks{15'100, kBaseUnix + 150});
    check(p_utc_lead.has_value() && p_utc_lead->transit_ms == 150
        && p_utc_lead->native_until == 39'950 && p_utc_lead->visible_until == 16'650
        && p_utc_lead->join_until == 23'950 && p_utc_lead->begin_until == 16'350,
        "pure projection subtracts max(mono age, UTC age)");

    // Exact expiry boundary on beginMs (1400): 1399ms transit lives 1ms; 1400ms transit expires.
    const auto p_last_ms = project_service_deadlines(stage, Clocks{16'399, kBaseUnix + 1'399});
    check(p_last_ms.has_value() && p_last_ms->begin_until == 16'400, "pure projection live at 1ms remaining");
    check(!project_service_deadlines(stage, Clocks{16'400, kBaseUnix + 1'400}),
        "pure projection rejects mono transit == beginMs");
    check(!project_service_deadlines(stage, Clocks{15'100, kBaseUnix + 1'400}),
        "pure projection rejects UTC transit == beginMs");

    // Repeated pure projection at later receipts NEVER extends deadlines.
    const auto p_later = project_service_deadlines(stage, Clocks{15'300, kBaseUnix + 300});
    check(p_later.has_value() && p_later->begin_until == p1->begin_until
        && p_later->hard_until == p1->hard_until && p_later->join_until == p1->join_until,
        "repeated pure projection never extends deadlines");

    // Earlier UTC grant deadline tightens mono transport deadline.
    const auto tight_utc_active = make_granted_active(
        2, Clocks{15'200, kBaseUnix + 200}, 1, 2'700, kBaseUnix + 1'000);
    const auto p_tight_utc = project_service_deadlines(tight_utc_active, Clocks{15'250, kBaseUnix + 250});
    check(p_tight_utc.has_value() && p_tight_utc->transport.has_value()
        && same_clocks(p_tight_utc->transport->until, Clocks{16'000, kBaseUnix + 1'000}),
        "pure projection projects earlier UTC grant deadline onto mono");

    // Earlier mono grant deadline tightens UTC transport deadline and avoids overflow even with max_wire_integer transportUnix.
    const auto tight_mono_active = make_granted_active(
        2, Clocks{15'200, kBaseUnix + 200}, 1, 1'000, max_wire_integer);
    const auto p_tight_mono = project_service_deadlines(tight_mono_active, Clocks{15'250, kBaseUnix + 250});
    check(p_tight_mono.has_value() && p_tight_mono->transport.has_value()
        && same_clocks(p_tight_mono->transport->until, Clocks{16'200, kBaseUnix + 1'200}),
        "pure projection projects earlier mono grant deadline without overflow");

    // Standalone pure granted ACTIVE has join_until == 0, so to_service_update() returns nullopt.
    const auto p_golden_active = project_service_deadlines(active, Clocks{15'250, kBaseUnix + 250});
    check(p_golden_active.has_value() && p_golden_active->join_until == 0
        && !p_golden_active->to_service_update().has_value()
        && p_golden_active->transport.has_value()
        && same_clocks(p_golden_active->transport->until, Clocks{17'900, kBaseUnix + 2'900}),
        "pure standalone granted ACTIVE projection");

    // Expired grant on UTC or mono rejected.
    const auto utc_expired_active = make_granted_active(
        2, Clocks{15'200, kBaseUnix + 200}, 1, 2'700, kBaseUnix + 250);
    check(!project_service_deadlines(utc_expired_active, Clocks{15'250, kBaseUnix + 250}),
        "pure projection rejects grant expired on UTC");
    check(!project_service_deadlines(active, Clocks{15'250, kBaseUnix + 2'900}),
        "pure projection rejects grant expired on UTC jump");

    // Rollback & overflow avoidance.
    check(!project_service_deadlines(stage, Clocks{14'999, kBaseUnix}), "pure projection rejects QPC rollback");
    check(!project_service_deadlines(stage, Clocks{15'000, 0}), "pure projection rejects zero receipt UTC");
    check(!project_service_deadlines(stage, Clocks{15'000, max_wire_integer + 1}),
        "pure projection rejects receipt UTC > max safe integer");
    check(!project_service_deadlines(stage, Clocks{std::numeric_limits<Time>::max() - 10, kBaseUnix}),
        "pure projection avoids mono addition overflow");

    const auto near_max_unix_stage = make_stage(1, Clocks{15'000, max_wire_integer - 5});
    check(!project_service_deadlines(near_max_unix_stage, Clocks{15'010, max_wire_integer}),
        "pure projection avoids effective UTC overflow past max safe integer");

    // REVOKE has no deadlines to project.
    const auto revoke_msg = decode_service_message(kGoldenRevoke, scope);
    check(revoke_msg.has_value() && !project_service_deadlines(*revoke_msg, Clocks{15'000, kBaseUnix}).has_value(),
        "pure projection returns nullopt for REVOKE");
}

void test_stateful_validation_and_revival() {
    const Scope scope = golden_scope();
    const auto golden_stage = *decode_service_message(kGoldenStage, scope)->as_stage();
    const auto golden_active = *decode_service_message(kGoldenActive, scope)->as_active();
    const auto golden_revoke = *decode_service_message(kGoldenRevoke, scope)->as_revoke();

    // 1. Pure parse separated from stateful validation: owner can consume REVOKE immediately.
    {
        ServiceDeadlineValidator bad_validator(Scope{std::string(kAttempt), std::string(kAttempt), std::string(kBeginNonce)});
        check(bad_validator.revoked() && !bad_validator.accept_revoke(golden_revoke),
            "validator constructed with invalid scope starts revoked");

        ServiceDeadlineValidator wrong_scope_validator(scope);
        StageMessage wrong_stage = golden_stage;
        wrong_stage.scope.begin_nonce = std::string(kOtherId);
        check(!wrong_scope_validator.accept(wrong_stage, Clocks{15'000, kBaseUnix}).has_value()
            && wrong_scope_validator.revoked(),
            "stateful validator rejects wrong-scope STAGE and latches revoked");

        ServiceDeadlineValidator validator(scope);
        check(!validator.revoked() && !validator.accept_revoke(
            RevokeMessage{Scope{std::string(kOtherId), std::string(kRun), std::string(kBeginNonce)}}),
            "wrong-scope REVOKE ignored");
        check(!validator.revoked(), "wrong-scope REVOKE leaves validator unrevoked");
        check(validator.accept_revoke(golden_revoke) && validator.revoked(),
            "matching REVOKE consumed immediately before STAGE");
        check(!validator.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(),
            "STAGE cannot revive revoked validator");
        // Pure decode STILL parses REVOKE even after validator is revoked.
        check(decode_service_message(kGoldenRevoke, scope).has_value(),
            "pure parse still decodes REVOKE independently of stateful revocation");
    }

    // 2. Phase order enforcement: ACTIVE before STAGE, STAGE after ACTIVE, pregrant after granted.
    {
        ServiceDeadlineValidator no_stage(scope);
        check(!no_stage.accept(golden_active, Clocks{15'200, kBaseUnix + 200}).has_value() && no_stage.revoked(),
            "ACTIVE before STAGE rejected and latches revoked");
        check(!no_stage.accept(golden_stage, Clocks{15'200, kBaseUnix + 200}).has_value(),
            "STAGE cannot revive after ACTIVE-before-STAGE fault");

        ServiceDeadlineValidator back_to_stage(scope);
        check(back_to_stage.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE accepted");
        check(back_to_stage.accept(make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}), Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE accepted");
        check(!back_to_stage.accept(make_stage(3, Clocks{15'300, kBaseUnix + 300}), Clocks{15'300, kBaseUnix + 300}).has_value()
            && back_to_stage.revoked() && !back_to_stage.active(), "STAGE after ACTIVE rejected");

        ServiceDeadlineValidator drop_grant(scope);
        check(drop_grant.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE accepted");
        check(drop_grant.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value(),
            "pregrant ACTIVE accepted");
        check(drop_grant.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 2'700, kBaseUnix + 2'900),
                  Clocks{15'200, kBaseUnix + 200}).has_value() && drop_grant.has_grant(),
            "granted ACTIVE accepted");
        check(!drop_grant.accept(make_pregrant_active(4, Clocks{15'300, kBaseUnix + 300}), Clocks{15'300, kBaseUnix + 300}).has_value()
            && drop_grant.revoked() && !drop_grant.active() && !drop_grant.has_grant(),
            "pregrant ACTIVE after granted ACTIVE rejected");
    }

    // 3. Stale/duplicate snapshots rejected; skipped snapshots accepted.
    {
        ServiceDeadlineValidator stale_eq(scope);
        check(stale_eq.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "snapshot 1");
        check(!stale_eq.accept(make_pregrant_active(1, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value()
            && stale_eq.revoked(), "duplicate snapshot rejected");

        ServiceDeadlineValidator stale_lt(scope);
        check(stale_lt.accept(make_stage(5, Clocks{15'000, kBaseUnix}), Clocks{15'000, kBaseUnix}).has_value(), "snapshot 5");
        check(!stale_lt.accept(make_pregrant_active(4, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value()
            && stale_lt.revoked(), "older snapshot rejected");

        ServiceDeadlineValidator skipped(scope);
        check(skipped.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "snapshot 1");
        check(skipped.accept(make_pregrant_active(7, Clocks{15'200, kBaseUnix + 200}), Clocks{15'200, kBaseUnix + 200}).has_value()
            && skipped.last_snapshot() == 7, "skipped snapshot sequence accepted");
    }

    // 4. All four clock rollbacks and sticky effective wall clock.
    {
        ServiceDeadlineValidator rb_svc_qpc(scope);
        check(rb_svc_qpc.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "stage");
        check(!rb_svc_qpc.accept(make_pregrant_active(2, Clocks{14'999, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value()
            && rb_svc_qpc.revoked(), "service QPC rollback rejected");

        ServiceDeadlineValidator rb_svc_utc(scope);
        check(rb_svc_utc.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "stage");
        check(!rb_svc_utc.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix - 1}), Clocks{15'100, kBaseUnix + 100}).has_value()
            && rb_svc_utc.revoked(), "service UTC rollback rejected");

        ServiceDeadlineValidator rb_loc_qpc(scope);
        check(rb_loc_qpc.accept(golden_stage, Clocks{15'050, kBaseUnix + 50}).has_value(), "stage");
        check(!rb_loc_qpc.accept(make_pregrant_active(2, Clocks{15'020, kBaseUnix + 20}), Clocks{15'049, kBaseUnix + 60}).has_value()
            && rb_loc_qpc.revoked(), "local QPC rollback rejected");

        ServiceDeadlineValidator rb_loc_utc(scope);
        check(rb_loc_utc.accept(golden_stage, Clocks{15'050, kBaseUnix + 50}).has_value(), "stage");
        check(!rb_loc_utc.accept(make_pregrant_active(2, Clocks{15'050, kBaseUnix + 50}), Clocks{15'060, kBaseUnix + 49}).has_value()
            && rb_loc_utc.revoked(), "local UTC rollback rejected");

        // Sticky projected wall lead: 1ms lead from service cannot be regained from raw local wall.
        ServiceDeadlineValidator sticky_wall(scope);
        check(sticky_wall.accept(make_stage(1, Clocks{15'000, kBaseUnix + 1}), Clocks{15'000, kBaseUnix}).has_value(),
            "1ms service wall lead accepted");
        check(sticky_wall.accept(
                  make_pregrant_active(2, Clocks{15'020, kBaseUnix + 21}),
                  Clocks{15'025, kBaseUnix + 25}).has_value(),
            "pregrant ACTIVE preserves sticky wall lead");
        const auto active_lead = sticky_wall.accept(
            make_granted_active(3, Clocks{15'050, kBaseUnix + 51}, 1, 500, kBaseUnix + 60),
            Clocks{15'055, kBaseUnix + 55});
        check(active_lead.has_value() && active_lead->transit_ms == 5
            && same_clocks(active_lead->effective_receipt, Clocks{15'055, kBaseUnix + 56})
            && active_lead->transport.has_value()
            && same_clocks(active_lead->transport->until, Clocks{15'059, kBaseUnix + 60}),
            "projected wall transit tightens grant mono cutoff to 15059");
        check(sticky_wall.effective_mono_cutoff(Clocks{15'058, kBaseUnix + 58}) == 15'059,
            "effective_mono_cutoff preserves sticky wall lead");
        check(!sticky_wall.poll(Clocks{15'059, kBaseUnix + 59}) && sticky_wall.revoked()
            && !sticky_wall.active() && !sticky_wall.has_grant(),
            "poll revokes at 15059 without regaining 1ms from raw wall");
    }

    // 5. Clipping hard, join, begin, and same-grant deadlines (never extend on repeated use).
    {
        ServiceDeadlineValidator clip_stage(scope);
        const auto s1 = clip_stage.accept(
            make_stage(1, Clocks{15'000, kBaseUnix}, 25'000, 40'000, 80'000, 50'000, 1'700, 5'000, 1'000),
            Clocks{15'000, kBaseUnix});
        check(s1.has_value() && s1->hard_until == 65'000 && s1->join_until == 20'000 && s1->begin_until == 16'000,
            "initial STAGE deadlines");

        // Second STAGE tries to extend hard, join, and begin: all three MUST clip!
        const auto s2 = clip_stage.accept(
            make_stage(2, Clocks{15'200, kBaseUnix + 200}, 25'000, 40'000, 80'000, 100'000, 2'000, 12'000, 2'000),
            Clocks{15'200, kBaseUnix + 200});
        check(s2.has_value() && s2->hard_until == 65'000 && s2->join_until == 20'000 && s2->begin_until == 16'000
            && s2->visible_until == 17'200,
            "repeated STAGE clips hard/join/begin while allowing renewable visible lease");

        // Third STAGE tightens hard and join; fourth pregrant ACTIVE tries to restore them -> stays clipped!
        const auto s3 = clip_stage.accept(
            make_stage(3, Clocks{15'400, kBaseUnix + 400}, 25'000, 40'000, 80'000, 40'000, 2'000, 4'000, 500),
            Clocks{15'400, kBaseUnix + 400});
        check(s3.has_value() && s3->hard_until == 55'400 && s3->join_until == 19'400 && s3->begin_until == 15'900,
            "STAGE tightening sticks");

        const auto a4 = clip_stage.accept(
            make_pregrant_active(4, Clocks{15'500, kBaseUnix + 500}, 12'000, 25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{15'500, kBaseUnix + 500});
        check(a4.has_value() && a4->hard_until == 55'400 && a4->join_until == 19'400 && a4->begin_until == 0,
            "pregrant ACTIVE clips hard and join to tightened bounds");

        // First grant arrives before join_until (19'400).
        const auto a5 = clip_stage.accept(
            make_granted_active(5, Clocks{16'000, kBaseUnix + 1'000}, 1, 2'000, kBaseUnix + 3'000,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{16'000, kBaseUnix + 1'000});
        check(a5.has_value() && a5->hard_until == 55'400 && a5->join_until == 19'400
            && a5->transport.has_value() && a5->transport->grant_sequence == 1
            && same_clocks(a5->transport->until, Clocks{18'000, kBaseUnix + 3'000}),
            "first grant accepted before join_until");

        // Same-grant refresh attempts to extend both mono and UTC -> clipped to {18'000, kBaseUnix + 3'000}.
        const auto a6 = clip_stage.accept(
            make_granted_active(6, Clocks{16'500, kBaseUnix + 1'500}, 1, 3'000, kBaseUnix + 4'500,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{16'500, kBaseUnix + 1'500});
        check(a6.has_value() && a6->transport.has_value()
            && same_clocks(a6->transport->until, Clocks{18'000, kBaseUnix + 3'000}),
            "same grant refresh cannot extend mono or UTC");

        // Same-grant refresh narrows UTC to kBaseUnix + 2'500 -> narrows BOTH mono (17'500) and UTC.
        const auto a7 = clip_stage.accept(
            make_granted_active(7, Clocks{16'600, kBaseUnix + 1'600}, 1, 3'000, kBaseUnix + 2'500,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{16'600, kBaseUnix + 1'600});
        check(a7.has_value() && a7->transport.has_value()
            && same_clocks(a7->transport->until, Clocks{17'500, kBaseUnix + 2'500}),
            "same grant wall narrowing tightens both clocks");

        // Another same-grant refresh tries to restore old expiry -> stays clipped at {17'500, kBaseUnix + 2'500}.
        const auto a8 = clip_stage.accept(
            make_granted_active(8, Clocks{16'700, kBaseUnix + 1'700}, 1, 3'000, kBaseUnix + 4'700,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{16'700, kBaseUnix + 1'700});
        check(a8.has_value() && a8->transport.has_value()
            && same_clocks(a8->transport->until, Clocks{17'500, kBaseUnix + 2'500}),
            "same grant cannot restore narrowed expiry");

        // Replacement grant (seq 2) while grant 1 is still live, then advancing past join_until (19'400) succeeds.
        const auto a9 = clip_stage.accept(
            make_granted_active(9, Clocks{17'400, kBaseUnix + 2'400}, 2, 3'000, kBaseUnix + 5'400,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{17'400, kBaseUnix + 2'400});
        check(a9.has_value() && a9->transport.has_value() && a9->transport->grant_sequence == 2
            && same_clocks(a9->transport->until, Clocks{20'400, kBaseUnix + 5'400}),
            "replacement grant accepted while prior grant live");

        const auto a10 = clip_stage.accept(
            make_granted_active(10, Clocks{19'300, kBaseUnix + 4'300}, 2, 1'100, kBaseUnix + 5'400,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{19'300, kBaseUnix + 4'300});
        check(a10.has_value(), "refresh before crossing join_until");

        const auto a11 = clip_stage.accept(
            make_granted_active(11, Clocks{19'500, kBaseUnix + 4'500}, 3, 2'000, kBaseUnix + 6'500,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{19'500, kBaseUnix + 4'500});
        check(a11.has_value() && a11->transport.has_value() && a11->transport->grant_sequence == 3,
            "once granted, session continues past original join_until");

        // Grant sequence rollback (3 -> 2) rejected.
        check(!clip_stage.accept(
                  make_granted_active(12, Clocks{19'600, kBaseUnix + 4'600}, 2, 2'000, kBaseUnix + 6'600,
                      25'000, 40'000, 80'000, 1'000'000, 2'000),
                  Clocks{19'600, kBaseUnix + 4'600}).has_value() && clip_stage.revoked(),
            "grant sequence rollback rejected");
    }

    // 6. Prevent revival across every deadline boundary.
    {
        // Elapsed STAGE begin_until cannot be revived by ACTIVE.
        ServiceDeadlineValidator expired_begin(scope);
        check(expired_begin.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE begin_until=16400");
        check(!expired_begin.accept(
                  make_pregrant_active(2, Clocks{16'400, kBaseUnix + 1'400}),
                  Clocks{16'400, kBaseUnix + 1'400}).has_value() && expired_begin.revoked(),
            "ACTIVE at elapsed begin_until rejected");

        // Elapsed join_until cannot be revived by first granted ACTIVE.
        ServiceDeadlineValidator expired_join(scope);
        check(expired_join.accept(
                  make_stage(1, Clocks{15'000, kBaseUnix}, 25'000, 40'000, 80'000, 1'700'000, 2'000, 1'500, 1'000),
                  Clocks{15'000, kBaseUnix}).has_value(),
            "STAGE join_until=16500");
        check(expired_join.accept(
                  make_pregrant_active(2, Clocks{15'500, kBaseUnix + 500}, 12'000, 25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'500, kBaseUnix + 500}).has_value(),
            "pregrant ACTIVE clips join_until at 16500");
        check(!expired_join.accept(
                  make_granted_active(3, Clocks{16'500, kBaseUnix + 1'500}, 1, 2'000, kBaseUnix + 3'500,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{16'500, kBaseUnix + 1'500}).has_value() && expired_join.revoked(),
            "first grant cannot revive elapsed join window");

        // Elapsed visible_until cannot be revived by fresh ACTIVE.
        ServiceDeadlineValidator expired_visible(scope);
        check(expired_visible.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(expired_visible.accept(
                  make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}, 8'800, 24'800, 39'800, 79'800, 1'699'800, 1'500),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE visible_until=16700");
        check(!expired_visible.accept(
                  make_granted_active(3, Clocks{16'700, kBaseUnix + 1'700}, 1, 1'200, kBaseUnix + 2'900,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{16'700, kBaseUnix + 1'700}).has_value() && expired_visible.revoked()
            && !expired_visible.active() && !expired_visible.has_grant(),
            "fresh ACTIVE cannot revive elapsed visible_until");

        // Elapsed prior grant cannot be revived by replacement grantSeq=2 (mono expiry and UTC-only expiry).
        ServiceDeadlineValidator expired_grant(scope);
        check(expired_grant.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(expired_grant.accept(
                  make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}),
                  Clocks{15'100, kBaseUnix + 100}).has_value(),
            "pregrant ACTIVE before grant 1");
        check(expired_grant.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 500, kBaseUnix + 700,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "grant 1 expires at 15700");
        check(!expired_grant.accept(
                  make_granted_active(4, Clocks{15'700, kBaseUnix + 700}, 2, 2'000, kBaseUnix + 2'700,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'700, kBaseUnix + 700}).has_value() && expired_grant.revoked()
            && !expired_grant.active() && !expired_grant.has_grant(),
            "replacement grant cannot revive expired prior grant");

        ServiceDeadlineValidator expired_grant_utc(scope);
        check(expired_grant_utc.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(expired_grant_utc.accept(
                  make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}),
                  Clocks{15'100, kBaseUnix + 100}).has_value(),
            "pregrant ACTIVE before UTC-expiring grant 1");
        check(expired_grant_utc.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 1'000, kBaseUnix + 1'200,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "grant 1 expires at mono 16200 / UTC +1200");
        // Wall jump tightens effective_mono_cutoff while still live, then UTC reaching +1200 blocks replacement grant.
        check(expired_grant_utc.effective_mono_cutoff(Clocks{15'300, kBaseUnix + 1'150}) == 15'350,
            "wall jump tightens effective_mono_cutoff");
        check(!expired_grant_utc.accept(
                  make_granted_active(4, Clocks{15'300, kBaseUnix + 300}, 2, 2'000, kBaseUnix + 3'200,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'300, kBaseUnix + 1'200}).has_value() && expired_grant_utc.revoked()
            && !expired_grant_utc.active() && !expired_grant_utc.has_grant(),
            "replacement grant cannot revive prior grant expired on UTC");

        // Same-grant mono narrowing tightens both mono and UTC deadlines.
        ServiceDeadlineValidator mono_narrow(scope);
        check(mono_narrow.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(mono_narrow.accept(
                  make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}),
                  Clocks{15'100, kBaseUnix + 100}).has_value(),
            "pregrant ACTIVE before mono narrow grant");
        check(mono_narrow.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 2'000, kBaseUnix + 2'200,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "initial grant until {17200, +2200}");
        const auto narrowed = mono_narrow.accept(
            make_granted_active(4, Clocks{15'300, kBaseUnix + 300}, 1, 400, kBaseUnix + 2'200,
                25'000, 40'000, 80'000, 1'700'000, 2'000),
            Clocks{15'300, kBaseUnix + 300});
        check(narrowed.has_value() && narrowed->transport.has_value()
            && same_clocks(narrowed->transport->until, Clocks{15'700, kBaseUnix + 700}),
            "same grant mono narrowing tightens both mono and UTC");

        // Poll rollback/expiry latches revoked and blocks revival.
        ServiceDeadlineValidator poll_revoked(scope);
        check(poll_revoked.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(poll_revoked.poll(Clocks{15'100, kBaseUnix + 100}), "poll live");
        check(!poll_revoked.poll(Clocks{15'100, kBaseUnix + 99}) && poll_revoked.revoked(),
            "poll local UTC rollback revokes");
        check(!poll_revoked.accept(make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}), Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE cannot revive after poll rollback");
    }
}

std::string make_foreground_begin(
    std::string_view begin_nonce,
    std::string_view attempt,
    Time expiry_unix = kBaseUnix + 1'700'000) {
    const std::string tok16 = "BBBBBBBBBBBBBBBBBBBBBA";
    const std::string tok32a = std::string(42, 'B') + 'A';
    const std::string tok32b = std::string(42, 'C') + 'A';
    const std::string key1 = std::string(42, 'D') + 'A';
    const std::string key2 = std::string(42, 'E') + 'A';
    std::string payload = "HOST ";
    payload.append(attempt).append(" ").append(tok16).append(" ").append(tok32a)
        .append(" ").append(tok32b).append(" ").append(std::to_string(expiry_unix))
        .append(" https://127.0.0.1:4443 wss://127.0.0.1:4444 ")
        .append(key1).append(" ").append(key2);
    return frontera::tunnel_foreground::encode(
        frontera::tunnel_foreground::Kind::begin, begin_nonce, payload);
}

void test_utc_jump_and_cutoff_latching() {
    const Scope scope = golden_scope();
    const auto golden_stage = *decode_service_message(kGoldenStage, scope)->as_stage();
    const auto golden_revoke = *decode_service_message(kGoldenRevoke, scope)->as_revoke();

    // 1. UTC leap with little QPC advance cannot revive elapsed visible_until on fresh ACTIVE.
    {
        ServiceDeadlineValidator utc_vis(scope);
        check(utc_vis.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(utc_vis.accept(
                  make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}, 8'800, 24'800, 39'800, 79'800, 1'699'800, 1'500),
                  Clocks{15'200, kBaseUnix + 200}).has_value()
            && utc_vis.active() && !utc_vis.has_grant(),
            "pregrant ACTIVE visible_until={16700, +1700}");
        // Only +50ms QPC elapsed, but UTC jumped +1500ms to exact visibility deadline.
        check(!utc_vis.accept(
                  make_pregrant_active(3, Clocks{15'250, kBaseUnix + 1'700}, 8'800, 25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'250, kBaseUnix + 1'700}).has_value()
            && utc_vis.revoked() && !utc_vis.active() && !utc_vis.has_grant() && !utc_vis.latest().has_value(),
            "UTC leap with little QPC advance cannot revive elapsed visible_until");
        check(!utc_vis.accept(
                  make_pregrant_active(4, Clocks{15'300, kBaseUnix + 1'750}),
                  Clocks{15'300, kBaseUnix + 1'750}).has_value(),
            "cannot resume after UTC visibility expiry");
    }

    // 2. UTC leap with little QPC advance tightens and expires hard_until on fresh ACTIVE.
    {
        ServiceDeadlineValidator utc_hard(scope);
        check(utc_hard.accept(
                  make_stage(1, Clocks{15'000, kBaseUnix}, 25'000, 40'000, 80'000, 5'000, 2'000, 4'000, 1'400),
                  Clocks{15'000, kBaseUnix}).has_value(),
            "STAGE hard_until={20000, +5000}");
        check(utc_hard.accept(
                  make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}, 3'800, 25'000, 40'000, 80'000, 4'800, 2'000),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE");
        check(utc_hard.accept(
                  make_granted_active(3, Clocks{15'300, kBaseUnix + 300}, 1, 3'000, kBaseUnix + 3'300,
                      25'000, 40'000, 80'000, 4'700, 2'000),
                  Clocks{15'300, kBaseUnix + 300}).has_value()
            && utc_hard.active() && utc_hard.has_grant(),
            "grant 1 active");

        // UTC leaps +1850ms beyond QPC (still 100ms before prior visible +2300): hard_until clips to 15350 + 2800 = 18150.
        const auto a4 = utc_hard.accept(
            make_granted_active(4, Clocks{15'350, kBaseUnix + 2'200}, 2, 3'000, kBaseUnix + 5'200,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{15'350, kBaseUnix + 2'200});
        check(a4.has_value() && a4->hard_until == 18'150,
            "live UTC leap tightens clipped hard_until on fresh ACTIVE");

        // Second UTC leap to +4100 (still live before visible +4200): hard_until clips to 15400 + 900 = 16300.
        const auto a5 = utc_hard.accept(
            make_granted_active(5, Clocks{15'400, kBaseUnix + 4'100}, 2, 3'000, kBaseUnix + 5'200,
                25'000, 40'000, 80'000, 1'000'000, 2'000),
            Clocks{15'400, kBaseUnix + 4'100});
        check(a5.has_value() && a5->hard_until == 16'300 && a5->effective_mono_cutoff() == 16'300,
            "cumulative UTC leap tightens hard_until and ProjectedDeadlines cutoff");
        check(utc_hard.effective_mono_cutoff(Clocks{15'450, kBaseUnix + 4'900}) == 15'550,
            "effective_mono_cutoff reflects UTC hard deadline");

        // UTC reaches +5000 with QPC still 15460 (< 15550 and < 20000): fresh ACTIVE cannot revive hard duration.
        check(!utc_hard.accept(
                  make_granted_active(6, Clocks{15'460, kBaseUnix + 5'000}, 3, 3'000, kBaseUnix + 8'000,
                      25'000, 40'000, 80'000, 1'000'000, 2'000),
                  Clocks{15'460, kBaseUnix + 5'000}).has_value()
            && utc_hard.revoked() && !utc_hard.active() && !utc_hard.has_grant(),
            "UTC leap with little QPC advance cannot revive elapsed hard_until");
    }

    // 3. UTC leap with little QPC advance expires begin_until, join_until, and service_until (native_ms).
    {
        ServiceDeadlineValidator utc_begin(scope);
        check(utc_begin.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE begin_until={16400, +1400}");
        check(utc_begin.effective_mono_cutoff(Clocks{15'050, kBaseUnix + 1'000}) == 15'450,
            "UTC jump tightens STAGE begin_until cutoff");
        check(!utc_begin.accept(
                  make_pregrant_active(2, Clocks{15'100, kBaseUnix + 1'400}),
                  Clocks{15'100, kBaseUnix + 1'400}).has_value() && utc_begin.revoked(),
            "UTC leap with little QPC advance expires STAGE begin_until");

        ServiceDeadlineValidator utc_join(scope);
        check(utc_join.accept(
                  make_stage(1, Clocks{15'000, kBaseUnix}, 25'000, 40'000, 80'000, 1'700'000, 2'000, 1'500, 1'000),
                  Clocks{15'000, kBaseUnix}).has_value(),
            "STAGE join_until={16500, +1500}");
        check(utc_join.accept(
                  make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}, 12'000, 25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE visible_until={17200, +2200}, join_until={16500, +1500}");
        check(utc_join.effective_mono_cutoff(Clocks{15'250, kBaseUnix + 1'300}) == 15'450,
            "UTC jump tightens pregrant join_until cutoff");
        check(!utc_join.accept(
                  make_granted_active(3, Clocks{15'300, kBaseUnix + 1'500}, 1, 2'000, kBaseUnix + 3'500,
                      25'000, 40'000, 80'000, 1'700'000, 2'000),
                  Clocks{15'300, kBaseUnix + 1'500}).has_value()
            && utc_join.revoked() && !utc_join.active() && !utc_join.has_grant(),
            "UTC leap with little QPC advance expires join_until before first grant");

        ServiceDeadlineValidator utc_service_poll(scope);
        check(utc_service_poll.accept(
                  make_stage(1, Clocks{15'000, kBaseUnix}, 1'000, 40'000, 80'000, 1'700'000, 2'000, 9'000, 1'400),
                  Clocks{15'000, kBaseUnix}).has_value(),
            "STAGE service_until governed by native_ms=1000");
        check(utc_service_poll.poll(Clocks{15'050, kBaseUnix + 999}), "poll live 1ms before UTC native deadline");
        check(!utc_service_poll.poll(Clocks{15'060, kBaseUnix + 1'000}) && utc_service_poll.revoked(),
            "poll revokes when UTC hits native_ms deadline despite small QPC advance");
        check(!utc_service_poll.accept(
                  make_pregrant_active(2, Clocks{15'100, kBaseUnix + 1'050}),
                  Clocks{15'100, kBaseUnix + 1'050}).has_value(),
            "cannot revive after poll UTC expiry");
    }

    // 4. effective_mono_cutoff latches rollbacks, expiries, and invalid clocks via poll; active/has_grant reflect revocation.
    {
        // QPC rollback on effective_mono_cutoff latches revocation and blocks revival.
        ServiceDeadlineValidator cutoff_qpc_rb(scope);
        check(cutoff_qpc_rb.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(cutoff_qpc_rb.accept(make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}), Clocks{15'200, kBaseUnix + 200}).has_value()
            && cutoff_qpc_rb.active() && !cutoff_qpc_rb.has_grant() && cutoff_qpc_rb.latest().has_value(),
            "pregrant ACTIVE live");
        check(!cutoff_qpc_rb.effective_mono_cutoff(Clocks{15'199, kBaseUnix + 250}).has_value()
            && cutoff_qpc_rb.revoked() && !cutoff_qpc_rb.active() && !cutoff_qpc_rb.has_grant()
            && !cutoff_qpc_rb.latest().has_value(),
            "effective_mono_cutoff QPC rollback latches revoked and clears active");
        check(!cutoff_qpc_rb.effective_mono_cutoff(Clocks{15'250, kBaseUnix + 250}).has_value(),
            "effective_mono_cutoff cannot revive after QPC rollback");
        check(!cutoff_qpc_rb.accept(make_pregrant_active(3, Clocks{15'300, kBaseUnix + 300}), Clocks{15'300, kBaseUnix + 300}).has_value(),
            "ACTIVE cannot revive after cutoff QPC rollback");

        // UTC rollback on effective_mono_cutoff latches revocation and clears active()/has_grant().
        ServiceDeadlineValidator cutoff_utc_rb(scope);
        check(cutoff_utc_rb.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(cutoff_utc_rb.accept(make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}), Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE");
        check(cutoff_utc_rb.accept(
                  make_granted_active(3, Clocks{15'300, kBaseUnix + 300}, 1, 2'000, kBaseUnix + 2'300),
                  Clocks{15'300, kBaseUnix + 300}).has_value()
            && cutoff_utc_rb.active() && cutoff_utc_rb.has_grant(),
            "granted ACTIVE live");
        check(!cutoff_utc_rb.effective_mono_cutoff(Clocks{15'350, kBaseUnix + 299}).has_value()
            && cutoff_utc_rb.revoked() && !cutoff_utc_rb.active() && !cutoff_utc_rb.has_grant(),
            "effective_mono_cutoff UTC rollback latches revoked and clears active/has_grant");
        check(!cutoff_utc_rb.accept(
                  make_granted_active(4, Clocks{15'400, kBaseUnix + 400}, 1, 1'800, kBaseUnix + 2'200),
                  Clocks{15'400, kBaseUnix + 400}).has_value(),
            "granted ACTIVE cannot revive after cutoff UTC rollback");

        // Live UTC jump through effective_mono_cutoff advances watermark; later lower UTC latches rollback.
        ServiceDeadlineValidator cutoff_jump_then_rb(scope);
        check(cutoff_jump_then_rb.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(cutoff_jump_then_rb.accept(
                  make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}, 8'800, 24'800, 39'800, 79'800, 1'699'800, 1'500),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE visible_until={16700, +1700}");
        check(cutoff_jump_then_rb.effective_mono_cutoff(Clocks{15'250, kBaseUnix + 900}) == 16'050,
            "live UTC jump tightens cutoff to 16050 and advances watermark");
        check(!cutoff_jump_then_rb.effective_mono_cutoff(Clocks{15'260, kBaseUnix + 899}).has_value()
            && cutoff_jump_then_rb.revoked() && !cutoff_jump_then_rb.active(),
            "rollback below cutoff-observed UTC jump latches revoked");
        check(!cutoff_jump_then_rb.accept(
                  make_pregrant_active(3, Clocks{15'300, kBaseUnix + 950}),
                  Clocks{15'300, kBaseUnix + 950}).has_value(),
            "ACTIVE cannot revive after post-jump cutoff rollback");

        // Cutoff expiry on UTC latches revocation and blocks subsequent revival.
        ServiceDeadlineValidator cutoff_utc_exp(scope);
        check(cutoff_utc_exp.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(cutoff_utc_exp.accept(
                  make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}, 8'800, 24'800, 39'800, 79'800, 1'699'800, 1'500),
                  Clocks{15'200, kBaseUnix + 200}).has_value(),
            "pregrant ACTIVE");
        check(!cutoff_utc_exp.effective_mono_cutoff(Clocks{15'250, kBaseUnix + 1'700}).has_value()
            && cutoff_utc_exp.revoked() && !cutoff_utc_exp.active(),
            "effective_mono_cutoff UTC expiry latches revoked");
        check(!cutoff_utc_exp.accept(
                  make_pregrant_active(3, Clocks{15'300, kBaseUnix + 1'750}),
                  Clocks{15'300, kBaseUnix + 1'750}).has_value(),
            "ACTIVE cannot revive after cutoff UTC expiry");

        // Pre-STAGE invalid clock or rollback on effective_mono_cutoff latches revocation.
        ServiceDeadlineValidator pre_invalid(scope);
        check(!pre_invalid.effective_mono_cutoff(Clocks{-1, kBaseUnix}).has_value() && pre_invalid.revoked(),
            "pre-STAGE negative QPC on cutoff latches revoked");
        ServiceDeadlineValidator pre_rb(scope);
        check(!pre_rb.effective_mono_cutoff(Clocks{15'000, kBaseUnix}).has_value() && !pre_rb.revoked(),
            "pre-STAGE valid cutoff returns nullopt without revoking");
        check(!pre_rb.effective_mono_cutoff(Clocks{14'999, kBaseUnix}).has_value() && pre_rb.revoked(),
            "pre-STAGE QPC rollback on cutoff latches revoked");

        // Explicit revoke() and accept_revoke() both clear active() and has_grant().
        ServiceDeadlineValidator explicit_rev(scope);
        check(explicit_rev.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(explicit_rev.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value(),
            "pregrant ACTIVE");
        check(explicit_rev.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 2'000, kBaseUnix + 2'200),
                  Clocks{15'200, kBaseUnix + 200}).has_value()
            && explicit_rev.active() && explicit_rev.has_grant(),
            "granted ACTIVE active and has_grant");
        explicit_rev.revoke();
        check(explicit_rev.revoked() && !explicit_rev.active() && !explicit_rev.has_grant() && !explicit_rev.latest().has_value(),
            "revoke() clears active/has_grant/latest");

        ServiceDeadlineValidator wire_rev(scope);
        check(wire_rev.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(wire_rev.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value(),
            "pregrant ACTIVE");
        check(wire_rev.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 2'000, kBaseUnix + 2'200),
                  Clocks{15'200, kBaseUnix + 200}).has_value()
            && wire_rev.active() && wire_rev.has_grant(),
            "granted ACTIVE active and has_grant before REVOKE");
        check(wire_rev.accept_revoke(golden_revoke) && wire_rev.revoked()
            && !wire_rev.active() && !wire_rev.has_grant() && !wire_rev.latest().has_value(),
            "accept_revoke() clears active/has_grant/latest");
    }
}

void test_grant_sequencing_and_pregrant_requirement() {
    const Scope scope = golden_scope();
    const auto golden_stage = *decode_service_message(kGoldenStage, scope)->as_stage();
    const auto golden_active = *decode_service_message(kGoldenActive, scope)->as_active();

    // 1. Granted ACTIVE immediately after STAGE (skipping ungranted ACTIVE) rejected and cannot revive.
    {
        ServiceDeadlineValidator skip_pregrant(scope);
        check(skip_pregrant.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(!skip_pregrant.accept(golden_active, Clocks{15'200, kBaseUnix + 200}).has_value()
            && skip_pregrant.revoked() && !skip_pregrant.active() && !skip_pregrant.has_grant(),
            "first granted ACTIVE immediately after STAGE rejected and latched");
        check(!skip_pregrant.accept(make_pregrant_active(3, Clocks{15'250, kBaseUnix + 250}), Clocks{15'250, kBaseUnix + 250}).has_value(),
            "pregrant ACTIVE cannot revive after direct-grant rejection");
    }

    // 2. First grant sequence != 1 (e.g., 2) after pregrant ACTIVE rejected and cannot revive with grant 1.
    {
        ServiceDeadlineValidator bad_first_seq(scope);
        check(bad_first_seq.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(bad_first_seq.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value()
            && bad_first_seq.active() && !bad_first_seq.has_grant(),
            "pregrant ACTIVE");
        check(!bad_first_seq.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 2, 2'000, kBaseUnix + 2'200),
                  Clocks{15'200, kBaseUnix + 200}).has_value()
            && bad_first_seq.revoked() && !bad_first_seq.active() && !bad_first_seq.has_grant(),
            "first grant sequence 2 rejected and latched");
        check(!bad_first_seq.accept(
                  make_granted_active(4, Clocks{15'250, kBaseUnix + 250}, 1, 2'000, kBaseUnix + 2'250),
                  Clocks{15'250, kBaseUnix + 250}).has_value(),
            "grant sequence 1 cannot revive after bad first grant");
    }

    // 3. Skipped replacement grant (1 -> 3) rejected and cannot revive with grant 2.
    {
        ServiceDeadlineValidator skipped_grant(scope);
        check(skipped_grant.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(skipped_grant.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value(),
            "pregrant ACTIVE");
        check(skipped_grant.accept(
                  make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 2'000, kBaseUnix + 2'200),
                  Clocks{15'200, kBaseUnix + 200}).has_value()
            && skipped_grant.has_grant(),
            "grant 1 accepted");
        check(!skipped_grant.accept(
                  make_granted_active(4, Clocks{15'300, kBaseUnix + 300}, 3, 2'000, kBaseUnix + 2'300),
                  Clocks{15'300, kBaseUnix + 300}).has_value()
            && skipped_grant.revoked() && !skipped_grant.active() && !skipped_grant.has_grant(),
            "skipped grant 1 -> 3 rejected and latched");
        check(!skipped_grant.accept(
                  make_granted_active(5, Clocks{15'350, kBaseUnix + 350}, 2, 2'000, kBaseUnix + 2'350),
                  Clocks{15'350, kBaseUnix + 350}).has_value(),
            "grant 2 cannot revive after skipped grant fault");
    }

    // 4. Valid progression: pregrant -> grant 1 -> grant 1 (clipped) -> grant 2 -> grant 3, then rollback/skip fails.
    {
        ServiceDeadlineValidator seq_ok(scope);
        check(seq_ok.accept(golden_stage, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(seq_ok.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value()
            && seq_ok.active() && !seq_ok.has_grant(),
            "pregrant ACTIVE");
        const auto g1 = seq_ok.accept(
            make_granted_active(3, Clocks{15'200, kBaseUnix + 200}, 1, 1'000, kBaseUnix + 1'200),
            Clocks{15'200, kBaseUnix + 200});
        check(g1.has_value() && g1->transport.has_value() && g1->transport->grant_sequence == 1
            && same_clocks(g1->transport->until, Clocks{16'200, kBaseUnix + 1'200}) && seq_ok.has_grant(),
            "first grant 1 accepted");
        const auto g1_clip = seq_ok.accept(
            make_granted_active(4, Clocks{15'300, kBaseUnix + 300}, 1, 3'000, kBaseUnix + 3'300),
            Clocks{15'300, kBaseUnix + 300});
        check(g1_clip.has_value() && g1_clip->transport.has_value() && g1_clip->transport->grant_sequence == 1
            && same_clocks(g1_clip->transport->until, Clocks{16'200, kBaseUnix + 1'200}),
            "same grant 1 clips instead of extending");
        const auto g2 = seq_ok.accept(
            make_granted_active(5, Clocks{15'400, kBaseUnix + 400}, 2, 2'000, kBaseUnix + 2'400),
            Clocks{15'400, kBaseUnix + 400});
        check(g2.has_value() && g2->transport.has_value() && g2->transport->grant_sequence == 2,
            "consecutive grant 2 accepted");
        const auto g3 = seq_ok.accept(
            make_granted_active(6, Clocks{15'500, kBaseUnix + 500}, 3, 2'000, kBaseUnix + 2'500),
            Clocks{15'500, kBaseUnix + 500});
        check(g3.has_value() && g3->transport.has_value() && g3->transport->grant_sequence == 3,
            "consecutive grant 3 accepted");
        check(!seq_ok.accept(
                  make_granted_active(7, Clocks{15'600, kBaseUnix + 600}, 5, 2'000, kBaseUnix + 2'600),
                  Clocks{15'600, kBaseUnix + 600}).has_value()
            && seq_ok.revoked() && !seq_ok.active() && !seq_ok.has_grant(),
            "skipped grant 3 -> 5 rejected and latched");
    }
}

void test_pending_stage_and_foreground_begin() {
    const PendingScope pending{std::string(kAttempt), std::string(kRun)};
    const Scope scope = golden_scope();
    const std::string valid_begin = make_foreground_begin(kBeginNonce, kAttempt);
    check(!valid_begin.empty(), "construct valid N2 BEGIN frame");

    // 1. Pure narrow pending STAGE decoder: valid canonical STAGE, no side effects, rejects everything else.
    {
        std::optional<StageMessage> decoded;
        {
            std::string transient(kGoldenStage);
            decoded = decode_pending_stage(transient, kAttempt, kRun);
            transient.assign(transient.size(), 'x');
        }
        check(decoded.has_value() && decoded->scope == scope && decoded->snapshot == 1
            && decoded->begin_ms == 1'400 && decoded->durations.join_ms == 9'000,
            "decode_pending_stage extracts provisional begin_nonce and owns strings");

        const auto via_pending_scope = decode_pending_stage(kGoldenStage, pending);
        check(via_pending_scope.has_value() && *via_pending_scope == *decoded,
            "decode_pending_stage PendingScope overload matches");

        // Narrow: rejects non-STAGE verbs (ACTIVE, REVOKE, GRANT, EVIDENCE, SETTLED).
        check(!decode_pending_stage(kGoldenActive, pending), "pending STAGE rejects ACTIVE");
        check(!decode_pending_stage(kGoldenRevoke, pending), "pending STAGE rejects REVOKE");
        check(!decode_pending_stage(kGoldenGrant, pending), "pending STAGE rejects GRANT");
        check(!decode_pending_stage(kGoldenEvidence, pending), "pending STAGE rejects EVIDENCE");
        check(!decode_pending_stage(kGoldenSettled, pending), "pending STAGE rejects SETTLED");

        // Scope & identity validation.
        check(!decode_pending_stage(kGoldenStage, kOtherId, kRun), "pending STAGE rejects wrong attempt");
        check(!decode_pending_stage(kGoldenStage, kAttempt, kOtherId), "pending STAGE rejects wrong run");
        check(!decode_pending_stage(kGoldenStage, kAttempt, kAttempt), "pending STAGE rejects duplicate attempt==run");
        check(!decode_pending_stage(kGoldenStage, "00000000000000000000000000000000", kRun),
            "pending STAGE rejects all-zero attempt");
        check(!decode_pending_stage(
                  build_service_line("STAGE", Scope{std::string(kAttempt), std::string(kRun), std::string(kAttempt)},
                      "1 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400"),
                  pending),
            "pending STAGE rejects provisional begin_nonce == attempt");
        check(!decode_pending_stage(
                  build_service_line("STAGE", Scope{std::string(kAttempt), std::string(kRun), std::string(kRun)},
                      "1 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400"),
                  pending),
            "pending STAGE rejects provisional begin_nonce == run");
        check(!decode_pending_stage(
                  build_service_line("STAGE", Scope{std::string(kAttempt), std::string(kRun), "A3333333333333333333333333333333"},
                      "1 15000 1800000000000 25000 40000 80000 1700000 1700 9000 1400"),
                  pending),
            "pending STAGE rejects uppercase provisional begin_nonce");

        // Canonical bytes & fragmented/glued STAGE frames.
        const std::string_view stage_head = kGoldenStage.substr(0, kGoldenStage.size() / 2);
        const std::string_view stage_tail = kGoldenStage.substr(kGoldenStage.size() / 2);
        check(!decode_pending_stage(stage_head, pending), "pending STAGE rejects first fragment");
        check(!decode_pending_stage(stage_tail, pending), "pending STAGE rejects second fragment");
        std::string stage_no_lf(kGoldenStage);
        stage_no_lf.pop_back();
        check(!decode_pending_stage(stage_no_lf, pending), "pending STAGE rejects missing LF");
        check(!decode_pending_stage(stage_no_lf + "\r\n", pending), "pending STAGE rejects CRLF");
        check(!decode_pending_stage(std::string(kGoldenStage) + std::string(kGoldenActive), pending),
            "pending STAGE rejects glued STAGE+ACTIVE");
        check(!decode_pending_stage(std::string(kGoldenStage) + valid_begin, pending),
            "pending STAGE rejects glued STAGE+BEGIN");
        // Pure decoder has no side effects: valid STAGE still decodes cleanly after rejected fragments.
        check(decode_pending_stage(kGoldenStage, pending).has_value(),
            "pending STAGE remains stateless after rejected inputs");
    }

    // 2. Pure foreground N2 BEGIN matcher: canonical bytes, exact attempt + begin_nonce, no side effects.
    {
        check(match_foreground_begin(valid_begin, scope), "match_foreground_begin accepts exact canonical N2 BEGIN");
        check(!match_foreground_begin(make_foreground_begin(kOtherId, kAttempt), scope),
            "match_foreground_begin rejects mismatched begin_nonce");
        check(!match_foreground_begin(make_foreground_begin(kBeginNonce, kOtherId), scope),
            "match_foreground_begin rejects mismatched attempt");
        const std::string check_wire = frontera::tunnel_foreground::encode(
            frontera::tunnel_foreground::Kind::check, kBeginNonce);
        check(!check_wire.empty() && !match_foreground_begin(check_wire, scope),
            "match_foreground_begin rejects non-BEGIN N2 CHECK even with same nonce");
        const std::string begin_head = valid_begin.substr(0, valid_begin.size() / 2);
        const std::string begin_tail = valid_begin.substr(valid_begin.size() / 2);
        check(!match_foreground_begin(begin_head, scope), "match_foreground_begin rejects fragmented BEGIN head");
        check(!match_foreground_begin(begin_tail, scope), "match_foreground_begin rejects fragmented BEGIN tail");
        std::string begin_crlf = valid_begin;
        begin_crlf.pop_back();
        begin_crlf.append("\r\n");
        check(!match_foreground_begin(begin_crlf, scope), "match_foreground_begin rejects CRLF");
        check(!match_foreground_begin(valid_begin + check_wire, scope),
            "match_foreground_begin rejects concatenated BEGIN+CHECK");
        check(!match_foreground_begin(make_foreground_begin(kBeginNonce, kAttempt, max_wire_integer + 1), scope),
            "match_foreground_begin rejects expiry > max safe integer");
    }

    // 3. Full pending STAGE -> foreground N2 BEGIN -> pregrant ACTIVE -> granted ACTIVE happy path.
    {
        ServiceDeadlineValidator v(pending);
        check(!v.revoked() && !v.has_provisional_begin_nonce() && !v.begin_confirmed()
            && !v.active() && !v.has_grant() && v.scope().begin_nonce.empty(),
            "pending validator starts unbound");
        const auto stage1 = decode_pending_stage(kGoldenStage, pending);
        check(stage1.has_value(), "decode initial pending STAGE");
        const auto p1 = v.accept(*stage1, Clocks{15'050, kBaseUnix + 50});
        check(p1.has_value() && v.has_provisional_begin_nonce() && !v.begin_confirmed()
            && !v.active() && !v.has_grant() && v.scope() == scope,
            "initial STAGE binds provisional begin_nonce without confirming BEGIN");

        // Second STAGE with same provisional begin_nonce is allowed and clips deadlines before BEGIN.
        const auto p2 = v.accept(
            make_stage(2, Clocks{15'070, kBaseUnix + 70}, 25'000, 40'000, 80'000, 1'800'000, 2'000, 12'000, 2'000),
            Clocks{15'080, kBaseUnix + 80});
        check(p2.has_value() && p2->begin_until == 16'400 && !v.begin_confirmed(),
            "second STAGE with same provisional nonce clips and remains unconfirmed");

        check(v.confirm_foreground_begin(valid_begin, Clocks{15'100, kBaseUnix + 100})
            && v.begin_confirmed() && !v.active() && !v.has_grant(),
            "exact next foreground N2 BEGIN confirms provisional scope");

        check(v.accept(make_pregrant_active(3, Clocks{15'150, kBaseUnix + 150}), Clocks{15'150, kBaseUnix + 150}).has_value()
            && v.active() && !v.has_grant(),
            "pregrant ACTIVE succeeds after foreground BEGIN match");
        check(v.accept(
                  make_granted_active(4, Clocks{15'250, kBaseUnix + 250}, 1, 2'700, kBaseUnix + 2'950),
                  Clocks{15'250, kBaseUnix + 250}).has_value()
            && v.active() && v.has_grant(),
            "granted ACTIVE seq 1 succeeds after pregrant ACTIVE");
    }

    // 4. Activation before foreground BEGIN rejected and latched; provisional rebind rejected and latched.
    {
        ServiceDeadlineValidator no_begin(pending);
        const auto stage1 = *decode_pending_stage(kGoldenStage, pending);
        check(no_begin.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE binds provisional nonce");
        check(!no_begin.accept(make_pregrant_active(2, Clocks{15'100, kBaseUnix + 100}), Clocks{15'100, kBaseUnix + 100}).has_value()
            && no_begin.revoked() && !no_begin.active() && !no_begin.begin_confirmed(),
            "pregrant ACTIVE before foreground BEGIN match rejected and latched");
        check(!no_begin.confirm_foreground_begin(valid_begin, Clocks{15'150, kBaseUnix + 150}),
            "late foreground BEGIN cannot revive after premature ACTIVE");

        ServiceDeadlineValidator rebind(pending);
        check(rebind.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "first STAGE binds kBeginNonce");
        StageMessage alt_stage = make_stage(2, Clocks{15'100, kBaseUnix + 100});
        alt_stage.scope.begin_nonce = std::string(kOtherId);
        check(!rebind.accept(alt_stage, Clocks{15'100, kBaseUnix + 100}).has_value() && rebind.revoked(),
            "second STAGE cannot rebind provisional begin_nonce");
    }

    // 5. Mismatched, non-BEGIN, fragmented, premature, and duplicate foreground BEGIN all latch revocation.
    {
        const auto stage1 = *decode_pending_stage(kGoldenStage, pending);

        // Mismatched BEGIN nonce -> latched, matching BEGIN cannot revive.
        ServiceDeadlineValidator bad_nonce(pending);
        check(bad_nonce.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(!bad_nonce.confirm_foreground_begin(make_foreground_begin(kOtherId, kAttempt), Clocks{15'100, kBaseUnix + 100})
            && bad_nonce.revoked() && !bad_nonce.begin_confirmed(),
            "mismatched N2 BEGIN nonce latches revoked");
        check(!bad_nonce.confirm_foreground_begin(valid_begin, Clocks{15'150, kBaseUnix + 150}),
            "exact N2 BEGIN cannot revive after mismatched BEGIN nonce");

        // Mismatched BEGIN attempt -> latched.
        ServiceDeadlineValidator bad_attempt(pending);
        check(bad_attempt.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(!bad_attempt.confirm_foreground_begin(make_foreground_begin(kBeginNonce, kOtherId), Clocks{15'100, kBaseUnix + 100})
            && bad_attempt.revoked(),
            "mismatched N2 BEGIN attempt latches revoked");

        // Non-BEGIN next foreground message (CHECK) -> latched, later BEGIN cannot revive.
        ServiceDeadlineValidator non_begin(pending);
        check(non_begin.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        const std::string check_wire = frontera::tunnel_foreground::encode(
            frontera::tunnel_foreground::Kind::check, kBeginNonce);
        check(!non_begin.confirm_foreground_begin(check_wire, Clocks{15'100, kBaseUnix + 100})
            && non_begin.revoked(),
            "non-BEGIN next foreground frame latches revoked");
        check(!non_begin.confirm_foreground_begin(valid_begin, Clocks{15'150, kBaseUnix + 150}),
            "exact N2 BEGIN cannot revive after interleaved non-BEGIN frame");

        // Fragmented N2 BEGIN (truncated without LF) -> latched, reassembled BEGIN cannot revive.
        ServiceDeadlineValidator frag_begin(pending);
        check(frag_begin.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(!frag_begin.confirm_foreground_begin(valid_begin.substr(0, valid_begin.size() / 2), Clocks{15'100, kBaseUnix + 100})
            && frag_begin.revoked(),
            "fragmented N2 BEGIN latches revoked");
        check(!frag_begin.confirm_foreground_begin(valid_begin, Clocks{15'150, kBaseUnix + 150}),
            "reassembled N2 BEGIN cannot revive after fragmented frame");

        // Foreground BEGIN before STAGE -> latched, subsequent STAGE cannot revive.
        ServiceDeadlineValidator begin_before_stage(pending);
        check(!begin_before_stage.confirm_foreground_begin(valid_begin, Clocks{15'000, kBaseUnix})
            && begin_before_stage.revoked(),
            "foreground BEGIN before STAGE latches revoked");
        check(!begin_before_stage.accept(stage1, Clocks{15'050, kBaseUnix + 50}).has_value(),
            "STAGE cannot revive after premature BEGIN");

        // Duplicate foreground BEGIN after confirmation -> latched.
        ServiceDeadlineValidator dup_begin(pending);
        check(dup_begin.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(dup_begin.confirm_foreground_begin(valid_begin, Clocks{15'100, kBaseUnix + 100}), "first BEGIN accepted");
        check(!dup_begin.confirm_foreground_begin(valid_begin, Clocks{15'150, kBaseUnix + 150})
            && dup_begin.revoked() && !dup_begin.begin_confirmed(),
            "duplicate N2 BEGIN latches revoked");

        // Expired STAGE begin_until (on UTC jump) blocks foreground BEGIN.
        ServiceDeadlineValidator utc_exp_begin(pending);
        check(utc_exp_begin.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE begin_until={16400, +1400}");
        check(!utc_exp_begin.confirm_foreground_begin(valid_begin, Clocks{15'100, kBaseUnix + 1'400})
            && utc_exp_begin.revoked(),
            "UTC jump past STAGE begin_until blocks foreground BEGIN");

        // Tighter N2 BEGIN expiry clips hard_until; out-of-range/expired N2 BEGIN rejected.
        ServiceDeadlineValidator tight_begin(pending);
        check(tight_begin.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE hard_until=1715000");
        const std::string short_begin = make_foreground_begin(kBeginNonce, kAttempt, kBaseUnix + 5'100);
        check(tight_begin.confirm_foreground_begin(short_begin, Clocks{15'100, kBaseUnix + 100}),
            "tighter N2 BEGIN expiry accepted");
        const auto act = tight_begin.accept(
            make_pregrant_active(2, Clocks{15'200, kBaseUnix + 200}), Clocks{15'200, kBaseUnix + 200});
        check(act.has_value() && act->hard_until == 20'100,
            "tighter N2 BEGIN expiry clips subsequent hard_until");

        ServiceDeadlineValidator over_hard_begin(pending);
        check(over_hard_begin.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(!over_hard_begin.confirm_foreground_begin(
                  make_foreground_begin(kBeginNonce, kAttempt, kBaseUnix + 100 + max_hard_ms + 1),
                  Clocks{15'100, kBaseUnix + 100})
            && over_hard_begin.revoked(),
            "N2 BEGIN expiry exceeding max_hard_ms rejected");

        ServiceDeadlineValidator expired_begin_field(pending);
        check(expired_begin_field.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(!expired_begin_field.confirm_foreground_begin(
                  make_foreground_begin(kBeginNonce, kAttempt, kBaseUnix + 100),
                  Clocks{15'100, kBaseUnix + 100})
            && expired_begin_field.revoked(),
            "already-expired N2 BEGIN expiry rejected");

        // Matching REVOKE during pending STAGE revokes and blocks BEGIN; invalid PendingScope starts revoked;
        // transit-expired first STAGE leaves provisional begin_nonce unbound.
        ServiceDeadlineValidator rev_pending(pending);
        check(rev_pending.accept(stage1, Clocks{15'000, kBaseUnix}).has_value(), "STAGE");
        check(!rev_pending.accept_revoke(RevokeMessage{Scope{std::string(kAttempt), std::string(kRun), std::string(kOtherId)}})
            && !rev_pending.revoked(),
            "wrong provisional begin_nonce REVOKE ignored");
        check(rev_pending.accept_revoke(RevokeMessage{scope}) && rev_pending.revoked()
            && !rev_pending.has_provisional_begin_nonce(),
            "matching provisional REVOKE latches revoked");
        check(!rev_pending.confirm_foreground_begin(valid_begin, Clocks{15'100, kBaseUnix + 100}),
            "BEGIN blocked after pending REVOKE");

        ServiceDeadlineValidator bad_pending(PendingScope{std::string(kAttempt), std::string(kAttempt)});
        check(bad_pending.revoked() && !bad_pending.has_provisional_begin_nonce(),
            "invalid PendingScope starts revoked");

        ServiceDeadlineValidator failed_first_stage(pending);
        check(!failed_first_stage.accept(stage1, Clocks{16'400, kBaseUnix + 1'400}).has_value()
            && failed_first_stage.revoked() && !failed_first_stage.has_provisional_begin_nonce()
            && failed_first_stage.scope().begin_nonce.empty(),
            "expired initial STAGE revokes without binding provisional begin_nonce");
    }
}

} // namespace

int main() try {
    test_golden_vectors();
    test_counter_milliseconds();
    test_malformed_framing_and_aliases();
    test_wrong_direction_and_scope();
    test_integer_caps_and_active_coupling();
    test_helper_encoders_and_base64url();
    test_pure_projection();
    test_stateful_validation_and_revival();
    test_utc_jump_and_cutoff_latching();
    test_grant_sequencing_and_pregrant_requirement();
    test_pending_stage_and_foreground_begin();
    std::cout << "Passed " << checks << " staff media protocol checks.\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
