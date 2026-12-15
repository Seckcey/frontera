#include "tunnel_web_protocol.hpp"

#include <fstream>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

using namespace frontera::tunnel_web;
using frontera::PacketType;
constexpr std::string_view run = "0123456789abcdef0123456789abcdef";
constexpr std::string_view attempt = "1123456789abcdef0123456789abcdef";
constexpr std::string_view drain = "a123456789abcdef0123456789abcdef";
constexpr std::string_view socket = "wss://127.0.0.1:18443";
constexpr Time wall_start = 1'700'000'000'000;
constexpr std::size_t pattern_bytes = 48 * 32 * 4;
int checks = 0;

struct Vector {
    Sender sender;
    bool valid;
    std::string wire;
};
std::vector<Vector> vectors;

void check(bool ok, std::string_view description) {
    if (!ok) throw std::runtime_error(std::string(description));
    ++checks;
}

std::string_view golden(Kind kind, Sender sender) {
    for (const auto& vector : vectors) {
        if (!vector.valid || vector.sender != sender) continue;
        const auto message = decode(vector.wire, sender);
        if (message && message->kind == kind) return vector.wire;
    }
    throw std::runtime_error("missing golden vector");
}

std::string replace(std::string_view source, std::string_view from, std::string_view to) {
    const auto offset = source.find(from);
    if (offset == source.npos) throw std::runtime_error("test token missing");
    return std::string(source).replace(offset, from.size(), to);
}

std::string nonce(unsigned index) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string value(32, '0');
    for (auto at = value.rbegin(); index; ++at, index >>= 4) *at = digits[index & 15];
    return value;
}

std::string web(Kind kind, std::string_view tail) {
    auto wire = encode(kind, Sender::web, run, tail);
    if (wire.empty()) throw std::runtime_error("invalid test wire");
    return wire;
}

void golden_vectors() {
    std::array<bool, names.size()> kinds{};
    for (const auto& vector : vectors) {
        const auto message = decode(vector.wire, vector.sender);
        check(message.has_value() == vector.valid, vector.wire);
        if (!message) continue;
        kinds.at(static_cast<std::size_t>(message->kind)) = true;
        const auto wrong_sender = vector.sender == Sender::native ? Sender::web : Sender::native;
        check(!decode(vector.wire, wrong_sender), "cross-direction use rejected");
        std::string tail;
        for (const auto token : message->fields) {
            if (token.empty()) break;
            if (!tail.empty()) tail.push_back(' ');
            tail.append(token);
        }
        check(encode(message->kind, vector.sender, message->run, tail) == vector.wire, "canonical roundtrip");
    }
    check(std::all_of(kinds.begin(), kinds.end(), [](bool seen) { return seen; }), "every frozen H2 message in vectors");
    check(!decode(" H2 READY", Sender::web) && !decode("H2 READY ", Sender::web) &&
        !decode("H2 READY\n", Sender::web) && !decode("H2\tREADY", Sender::web) &&
        !decode(std::string_view("H2 READY\0", 9), Sender::web) && !decode("H2 READY\xff", Sender::web) &&
        !decode(std::string(4097, 'a'), Sender::web), "reject invalid size, whitespace and non-ASCII");
}

struct Fixture {
    foreground::Peer peer{nonce(100), 42, 7, 7, 110, 111, true, true, true, true};
    foreground::Launch launch{std::string(attempt), 42, 7, 100, 20'000};
    std::unique_ptr<foreground::Host> link = foreground::Host::bind(launch, peer, 112);
    Gate gate{*link, attempt, 7, socket};
    Authorization auth{attempt, 10'000, 10'000, 10'000, 10'000};
    Clocks now{200, wall_start};
    bool navigated = true;
    std::uint64_t generation = 7;
    std::string_view top = page_uri;

    Context context() const { return {now, peer, auth, generation, top, navigated}; }
    void at(Time mono) { now = {mono, wall_start + (mono - 200)}; }

    bool receive(std::string_view wire, std::string_view source = page_uri) {
        return gate.receive(wire, source, context());
    }

    void exchange(foreground::Kind request, foreground::Kind answer, std::string_view token, Time when,
        std::string_view tail = {}) {
        auto wire = foreground::encode(request, token, tail);
        auto reply = link->receive(wire, peer, when, wall_start + when - 200);
        const auto parsed = foreground::decode(reply);
        check(parsed && parsed->kind == answer && parsed->nonce == token, "foreground received matching command");
        check(link->commit_reply(token, peer, when, when), "foreground reply written");
    }

    void foreground_prepare() {
        exchange(foreground::Kind::hello, foreground::Kind::hello_ack, nonce(1), 190);
        exchange(foreground::Kind::check, foreground::Kind::visible, nonce(2), 191);
        exchange(foreground::Kind::prepare, foreground::Kind::prepare_ack, run, 192);
    }

    void prepare() {
        foreground_prepare();
        check(receive("H2 READY"), "accept one READY");
        check(gate.begin_prepare_post(context()) == golden(Kind::prepare, Sender::native), "PREPARE binds foreground run and pin");
        check(gate.finish_control_post(Kind::prepare, true, context()), "record PREPARE receipt");
    }

    void prepared() {
        prepare();
        at(210);
        check(receive(golden(Kind::prepared, Sender::web)) && gate.phase() == Phase::prepared,
            "bound prepared keys accepted");
        exchange(foreground::Kind::check, foreground::Kind::prepared, nonce(3), 211);
    }

    std::string stage_begin(std::string_view hard_expiry = "1700000060000") {
        at(220);
        auto tail = golden(Kind::begin, Sender::native).substr(std::string_view("H2 BEGIN ").size() + run.size() + 1);
        const auto adjusted = replace(tail, "1700000060000", hard_expiry);
        auto response = gate.stage_begin(foreground::encode(foreground::Kind::begin, nonce(4), adjusted), context());
        check(response == foreground::encode(foreground::Kind::begun, nonce(4)), "stage matching authenticated BEGIN receipt");
        return replace(golden(Kind::begin, Sender::native), "1700000060000", hard_expiry);
    }

    void start(std::string_view hard_expiry = "1700000060000") {
        prepared();
        const auto begin = stage_begin(hard_expiry);
        at(221);
        check(gate.start_begin_post(context()) == begin, "request becomes H2 BEGIN only after foreground write");
        check(gate.finish_control_post(Kind::begin, true, context()) && gate.phase() == Phase::running, "BEGIN posted once");
    }

    bool grant(Time sequence, Time elapsed, Time until_unix, Time ttl) {
        const auto tail = std::to_string(sequence) + " " + std::to_string(elapsed) + " " + std::to_string(until_unix)
            + " " + std::to_string(ttl);
        return receive(web(Kind::grant, tail));
    }

    void started_grant() {
        start();
        at(230);
        check(receive(golden(Kind::grant, Sender::web)), "grant one follows BEGIN");
    }

    void demand() {
        check(receive(golden(Kind::frame, Sender::web)), "demand original frame");
        check(gate.begin_frame_work(1, context()) && gate.can_copy(1, context()), "enter and recheck the copy stage");
    }

    void acknowledge_buffer() {
        check(gate.begin_pixels_post(1, 48, 32, pattern_bytes, context()) == golden(Kind::pixels, Sender::native),
            "include earliest effective cutoff in PIXELS");
        check(gate.finish_pixels_post(1, PixelPost::posted, context()), "posted buffer marked outstanding");
        check(receive(golden(Kind::released, Sender::web)), "account for successful release");
    }

    void local_stop() {
        check(gate.stop(context()) == golden(Kind::stop, Sender::native), "native STOP emits canonical message");
        check(!gate.held_input() && gate.phase() == Phase::stopping, "native STOP revoked and cleared held input before post");
        check(gate.finish_stop_post(true, context()), "record STOP post result");
    }
};

void startup_and_identity() {
    Fixture f;
    f.foreground_prepare();
    f.navigated = false;
    check(!f.receive("H2 READY", "https://malformed.invalid/") && !f.receive("H2 READY /"), "wrong source and READY syntax");
    check(f.receive("H2 READY") && !f.receive("H2 READY"), "REPLAY of READY rejected");
    check(f.gate.begin_prepare_post(f.context()).empty(), "READY alone cannot begin PREPARE");
    f.navigated = true;
    check(f.gate.begin_prepare_post(f.context()) == golden(Kind::prepare, Sender::native), "successful navigation and READY");
    const auto prepared = golden(Kind::prepared, Sender::web);
    check(!f.receive(replace(prepared, run, nonce(9))), "wrong preparation run rejected");
    check(f.receive(prepared) && !f.receive(prepared), "allow matching reentrant PREPARED once");
    check(f.gate.finish_control_post(Kind::prepare, true, f.context()), "reentrant PREPARED does not overwrite its phase");
    check(f.gate.phase() == Phase::prepared && f.gate.begin_prepare_post(f.context()).empty(), "PREPARE cannot be replayed");

    Fixture stale;
    stale.prepare();
    stale.generation = 8;
    check(!stale.receive(prepared) && stale.gate.end() == End::unconfirmed, "new browser generation cannot take over");
    stale.generation = 7;
    check(!stale.receive(golden(Kind::drain, Sender::web)) && stale.gate.begin_drained_post(stale.context()).empty(),
        "lost generation cannot recover a trusted drain");
    Fixture wrong_top;
    wrong_top.prepare();
    wrong_top.top = foreground::source_origin;
    check(!wrong_top.receive(prepared) && wrong_top.gate.end() == End::unconfirmed, "origin alone lacks exact top document identity");

    Fixture wrong_attempt;
    wrong_attempt.prepared();
    const auto other_attempt = nonce(99);
    wrong_attempt.auth.attempt = other_attempt;
    check(!wrong_attempt.gate.poll(wrong_attempt.context()), "authorization bound to attempted dispatch");

    Fixture no_report;
    no_report.prepare();
    check(no_report.receive(prepared), "renderer prepared before foreground key report");
    const auto begin = golden(Kind::begin, Sender::native).substr(10 + run.size());
    check(no_report.gate.stage_begin(foreground::encode(foreground::Kind::begin, nonce(4), begin), no_report.context()).empty()
        && no_report.gate.phase() == Phase::stopping, "BEGIN requires foreground report of the same prepared keys");

    Fixture mismatched;
    mismatched.prepared();
    const auto changed = replace(begin, attempt, nonce(99));
    check(mismatched.gate.stage_begin(foreground::encode(foreground::Kind::begin, nonce(4), changed), mismatched.context()).empty() &&
        mismatched.gate.phase() == Phase::stopping, "BEGIN attempt matches trusted snapshot and foreground launch");
}

void grant_boundaries() {
    Fixture f;
    f.start();
    check(!f.grant(2, 0, wall_start + 500, 100) && f.grant(1, 0, wall_start + 500, 100), "grant sequence starts at one");
    check(!f.grant(1, 10, wall_start + 500, 400), "replayed grant does not refresh");
    f.at(299);
    check(f.gate.poll(f.context()), "grant valid before elapsed anchor plus TTL");
    f.at(300);
    check(!f.grant(2, 100, wall_start + 900, 300) && f.gate.phase() == Phase::stopping, "grant cannot revive at exclusive expiry");

    Fixture wall;
    wall.start();
    check(wall.grant(1, 0, wall_start + 24, 3000), "wall expiry caps monotonic late delivery");
    wall.now = {222, wall_start + 24};
    check(!wall.gate.poll(wall.context()), "check wall expiry without waiting for monotonic clock");

    Fixture old;
    old.start();
    old.at(260);
    check(!old.grant(1, 0, wall_start + 1000, 60) && old.gate.phase() == Phase::stopping, "arrival at anchor deadline never activates");

    Fixture later;
    later.started_grant();
    later.at(240);
    check(!later.grant(1, 40, wall_start + 5000, 3000) &&
        later.grant(2, 40, wall_start + 5000, 150), "new current sequence replaces an unexpired grant");
    later.at(390);
    check(!later.gate.poll(later.context()), "TTL caps a far-future wall timestamp");

    Fixture renderer_rollback;
    renderer_rollback.started_grant();
    renderer_rollback.at(240);
    check(renderer_rollback.grant(2, 40, wall_start + 600, 500), "advance renderer elapsed time");
    renderer_rollback.at(241);
    check(!renderer_rollback.grant(3, 39, wall_start + 600, 500) &&
        renderer_rollback.gate.phase() == Phase::stopping, "correctly sequenced renderer clock rollback revokes");
    check(!renderer_rollback.grant(3, 41, wall_start + 600, 500) &&
        !renderer_rollback.receive(web(Kind::frame, "2 1")) &&
        !renderer_rollback.receive(web(Kind::input, "2 release")), "corrected grant cannot restore frames or input");

    Fixture overflow;
    overflow.start();
    overflow.auth = {attempt, std::numeric_limits<Time>::max(), std::numeric_limits<Time>::max(),
        std::numeric_limits<Time>::max(), std::numeric_limits<Time>::max()};
    check(!overflow.grant(1, maximum_wire_integer, wall_start + 10'000, grant_ms) &&
        !checked_add(std::numeric_limits<Time>::max() - 1, 2), "reject impossible elapsed time and signed overflow");

    Fixture backward;
    backward.started_grant();
    --backward.now.unix_ms;
    check(!backward.gate.poll(backward.context()) && backward.gate.end() == End::unconfirmed, "native wall rollback revokes");
    Fixture reverse;
    reverse.started_grant();
    --reverse.now.mono;
    check(!reverse.gate.poll(reverse.context()) && reverse.gate.end() == End::unconfirmed, "native monotonic rollback revokes");
}

void independent_authority() {
    for (const auto deadline : {&Authorization::grant_until, &Authorization::poll_until, &Authorization::offer_until,
        &Authorization::visible_until}) {
        Fixture f;
        f.auth.*deadline = 300;
        f.started_grant();
        f.at(299);
        check(f.gate.poll(f.context()), "independent authorization valid before deadline");
        f.at(300);
        f.auth.*deadline = 500;
        check(!f.gate.poll(f.context()) && f.gate.phase() == Phase::stopping,
            "late trusted refresh cannot revive expired native authority");
    }
    Fixture before_grant;
    before_grant.auth.grant_until = 0;
    before_grant.prepared();
    const auto begin = golden(Kind::begin, Sender::native).substr(10 + run.size());
    check(before_grant.gate.stage_begin(foreground::encode(foreground::Kind::begin, nonce(4), begin), before_grant.context()).empty(),
        "preparation needs visible authorized offer and BEGIN requires independent native grant");

    Fixture pulse;
    pulse.auth.grant_until = 310;
    pulse.started_grant();
    pulse.exchange(foreground::Kind::check, foreground::Kind::visible, nonce(5), 250);
    pulse.auth.visible_until = 2250;
    pulse.at(260);
    check(pulse.grant(2, 60, wall_start + 1000, 500), "transport and visibility renewed while native authorization live");
    pulse.at(310);
    check(!pulse.gate.poll(pulse.context()), "visibility and web renewal cannot substitute for expired native grant");

    Fixture hard;
    hard.start("1700000000100");
    hard.at(299);
    check(hard.grant(1, 99, wall_start + 1000, 1000), "hard deadline not yet reached");
    hard.at(300);
    check(!hard.gate.poll(hard.context()), "immutable hard deadline wins");

    Fixture peer;
    peer.started_grant();
    peer.peer.connection = nonce(101);
    check(!peer.gate.poll(peer.context()) && peer.gate.phase() == Phase::stopping, "trusted snapshot cannot substitute for original peer");
    Fixture visible;
    visible.started_grant();
    visible.peer.stop_visible = false;
    check(!visible.gate.poll(visible.context()) && visible.gate.phase() == Phase::stopping, "peer must still have visible native Stop");
    Fixture stale;
    stale.start();
    stale.at(2000);
    check(stale.grant(1, 1800, wall_start + 4000, 2000), "browser grant may outlast foreground visibility");
    stale.at(2211);
    check(!stale.gate.poll(stale.context()), "actual N2 peer visibility expires despite a fresh synthetic snapshot");
}

void frames_and_input() {
    Fixture f;
    f.started_grant();
    check(!f.receive(web(Kind::frame, "1 2")) && !f.receive(web(Kind::frame, "2 1")), "sequential frame and live grant required");
    f.demand();
    f.auth.first_frame_acknowledged = true;
    check(!f.receive(web(Kind::input, "1 key 65 1")), "viewer observation alone cannot precede a native posted buffer");
    check(!f.receive(web(Kind::frame, "1 2")) && !f.receive(web(Kind::released, "1")),
        "request backpressure and unsolicited RELEASED before post");
    check(f.gate.begin_pixels_post(1, 48, 32, pattern_bytes - 1, f.context()).empty(), "check exact RGBA bytes before posting");
    f.acknowledge_buffer();
    check(!f.receive(web(Kind::released, "1")), "duplicate RELEASED rejected");
    f.auth.first_frame_acknowledged = false;
    check(!f.receive(web(Kind::input, "1 key 65 1")), "buffer release alone does not prove first viewer frame");
    f.auth.first_frame_acknowledged = true;
    check(f.receive(web(Kind::input, "1 key 65 1")) && f.gate.held_input(), "hold a synthetic in-memory key");
    check(f.receive(web(Kind::input, "1 button 2 1")) && f.gate.held_input() &&
        f.gate.last_input()->type == PacketType::button, "hold a synthetic in-memory button");
    check(f.receive(web(Kind::input, "1 release")) && !f.gate.held_input() && f.gate.input_count() == 3, "release all memory-held input");
    check(f.receive(web(Kind::frame, "1 2")), "next demand after release and encoding window");
    f.local_stop();
    check(!f.receive(web(Kind::input, "1 move 1 1")) && f.gate.input_count() == 3, "stopping run never admits input");

    Fixture limit;
    limit.auth.visible_until = 320;
    limit.started_grant();
    limit.demand();
    auto wire = limit.gate.begin_pixels_post(1, 48, 32, pattern_bytes, limit.context());
    auto pixels = decode(wire, Sender::native);
    check(pixels && pixels->numbers[4] == wall_start + 120, "independent native visibility shortens PIXELS deadline");

    Fixture original;
    original.started_grant();
    original.demand();
    original.at(1000);
    check(original.grant(2, 800, wall_start + 2000, 1200), "fresh current grant can overlap older demand");
    wire = original.gate.begin_pixels_post(1, 48, 32, pattern_bytes, original.context());
    check(wire == golden(Kind::pixels, Sender::native), "new grant neither relabels nor extends original pixels");

    Fixture expired;
    expired.started_grant();
    expired.demand();
    expired.at(1000);
    check(expired.grant(2, 800, wall_start + 2000, 1200), "renew before former effective transport expiry");
    expired.at(1200);
    check(expired.gate.poll(expired.context()) && !expired.gate.can_copy(1, expired.context()) &&
        expired.gate.begin_pixels_post(1, 48, 32, pattern_bytes, expired.context()).empty(), "old pixels cannot return under new grant");
    check(expired.gate.cancel_frame_work(1, expired.context()), "settled canceled copy accounted for");
}

void drain_and_reentry() {
    const auto request = golden(Kind::drain, Sender::web);
    const auto drained = golden(Kind::drained, Sender::native);
    const auto positive = web(Kind::ended, "1");
    Fixture native_stop;
    native_stop.started_grant();
    native_stop.demand();
    native_stop.acknowledge_buffer();
    native_stop.auth.first_frame_acknowledged = true;
    check(native_stop.receive(web(Kind::input, "1 key 65 1")) && native_stop.gate.held_input(), "hold key before Stop");
    native_stop.local_stop();
    check(native_stop.gate.stop(native_stop.context()).empty(), "native Stop published once");
    check(native_stop.receive(request) && !native_stop.receive(request), "bind one drain nonce without extending cleanup");
    check(native_stop.gate.begin_drained_post(native_stop.context()) == drained &&
        native_stop.gate.begin_drained_post(native_stop.context()).empty(), "one DRAINED post");
    check(native_stop.receive(positive) && native_stop.gate.end() == End::pending, "reentrant ENDED waits for DRAINED result");
    check(native_stop.gate.finish_drained_post(true, native_stop.context()) &&
        native_stop.gate.end() == End::confirmed && !native_stop.receive(positive), "confirmed once after successful DRAINED");

    Fixture web_stop;
    web_stop.started_grant();
    check(web_stop.receive(golden(Kind::frame, Sender::web)) && web_stop.receive(request), "renderer can stop with an unsatisfied demand");
    check(web_stop.gate.stop(web_stop.context()).empty() && web_stop.gate.begin_drained_post(web_stop.context()) == drained,
        "pure demand canceled once drain establishes no posted buffer");

    Fixture prep_stop;
    prep_stop.foreground_prepare();
    check(prep_stop.receive("H2 READY") && !prep_stop.gate.begin_prepare_post(prep_stop.context()).empty(), "PREPARE post pending");
    prep_stop.local_stop();
    check(!prep_stop.receive(golden(Kind::prepared, Sender::web)) && prep_stop.receive(request) &&
        prep_stop.gate.begin_drained_post(prep_stop.context()).empty(), "in-flight PREPARE must settle before DRAINED");
    check(!prep_stop.gate.finish_control_post(Kind::prepare, true, prep_stop.context()) &&
        prep_stop.gate.begin_drained_post(prep_stop.context()) == drained, "post return cannot undo a reentrant Stop");

    Fixture begin_stop;
    begin_stop.prepared();
    const auto begin = begin_stop.stage_begin();
    check(begin_stop.gate.start_begin_post(begin_stop.context()) == begin, "BEGIN post pending");
    begin_stop.local_stop();
    check(begin_stop.receive(request) && begin_stop.gate.begin_drained_post(begin_stop.context()).empty() &&
        !begin_stop.gate.finish_control_post(Kind::begin, true, begin_stop.context()) &&
        begin_stop.gate.phase() == Phase::stopping && begin_stop.gate.begin_drained_post(begin_stop.context()) == drained,
        "reentrant Stop races BEGIN post without activating");

    Fixture copying;
    copying.started_grant();
    copying.demand();
    copying.local_stop();
    check(copying.receive(request) && copying.gate.begin_drained_post(copying.context()).empty() &&
        !copying.gate.can_copy(1, copying.context()), "Stop revokes copy and awaits cancellation");
    check(copying.gate.cancel_frame_work(1, copying.context()) && copying.gate.begin_drained_post(copying.context()) == drained,
        "known canceled copy can drain");

    Fixture pending;
    pending.started_grant();
    pending.demand();
    check(!pending.gate.begin_pixels_post(1, 48, 32, pattern_bytes, pending.context()).empty(), "PIXELS post pending");
    pending.local_stop();
    check(pending.receive(request) && pending.gate.begin_drained_post(pending.context()).empty(), "do not guess buffer post outcome");
    check(pending.receive(web(Kind::released, "1")) && pending.gate.begin_drained_post(pending.context()).empty(),
        "reentrant RELEASED alone cannot complete native post");
    check(!pending.gate.finish_pixels_post(1, PixelPost::posted, pending.context()) &&
        pending.gate.begin_drained_post(pending.context()) == drained, "matching release and posted result settle drain");

    Fixture unknown;
    unknown.started_grant();
    unknown.demand();
    check(!unknown.gate.begin_pixels_post(1, 48, 32, pattern_bytes, unknown.context()).empty(), "start possibly posted buffer");
    check(!unknown.gate.finish_pixels_post(1, PixelPost::unknown, unknown.context()) && unknown.receive(request) &&
        unknown.receive(web(Kind::released, "1")) && unknown.gate.begin_drained_post(unknown.context()).empty() &&
        unknown.receive(positive) && unknown.gate.end() == End::unconfirmed, "unknown post cannot be turned into confirmed cleanup");

    Fixture failed;
    failed.started_grant();
    failed.local_stop();
    check(failed.receive(request) && failed.gate.begin_drained_post(failed.context()) == drained &&
        failed.receive(positive) && !failed.gate.finish_drained_post(false, failed.context()) &&
        failed.gate.end() == End::unconfirmed, "failed DRAINED post cannot confirm reentrant positive");

    Fixture late;
    late.started_grant();
    late.demand();
    check(!late.gate.begin_pixels_post(1, 48, 32, pattern_bytes, late.context()).empty() &&
        late.gate.finish_pixels_post(1, PixelPost::posted, late.context()), "buffer outstanding before native Stop");
    late.local_stop();
    check(late.receive(request) && !late.receive(web(Kind::released, "2")) &&
        late.gate.begin_drained_post(late.context()).empty(), "wait for exact released frame");
    late.at(230 + drain_ms);
    check(late.receive(web(Kind::released, "1")) && late.gate.begin_drained_post(late.context()).empty() &&
        !late.receive(positive) && late.gate.end() == End::unconfirmed, "release at exclusive cleanup timeout stays unconfirmed");

    Fixture lost;
    lost.started_grant();
    lost.local_stop();
    check(!lost.receive(web(Kind::drain, run)) && lost.receive(positive) && lost.gate.end() == End::unconfirmed,
        "wrong nonce and missing DRAINED cannot confirm end");

    Fixture silent;
    silent.started_grant();
    silent.local_stop();
    silent.at(230 + drain_ms - 1);
    check(!silent.gate.poll(silent.context()) && silent.gate.end() == End::pending, "wait for cleanup within strict deadline");
    silent.at(230 + drain_ms);
    check(!silent.gate.poll(silent.context()) && silent.gate.end() == End::unconfirmed, "missing drain becomes unconfirmed");

    Fixture adapter_failure;
    adapter_failure.started_grant();
    adapter_failure.local_stop();
    adapter_failure.gate.record_cleanup_failure(adapter_failure.context());
    check(adapter_failure.receive(request) && adapter_failure.gate.begin_drained_post(adapter_failure.context()).empty() &&
        adapter_failure.receive(positive) && adapter_failure.gate.end() == End::unconfirmed,
        "native resource failure remains unconfirmed");

    Fixture early;
    early.prepare();
    check(early.receive(web(Kind::ended, "0")) && early.gate.end() == End::unconfirmed, "startup failure without drain is unconfirmed");

    Fixture unsigned_end;
    unsigned_end.prepare();
    unsigned_end.local_stop();
    check(unsigned_end.receive(request) && unsigned_end.gate.begin_drained_post(unsigned_end.context()) == drained &&
        unsigned_end.gate.finish_drained_post(true, unsigned_end.context()) &&
        unsigned_end.receive(positive) && unsigned_end.gate.end() == End::unconfirmed,
        "positive ENDED after confirmed drain requires a delivered BEGIN");

    Fixture unsigned_reentrant;
    unsigned_reentrant.prepare();
    unsigned_reentrant.local_stop();
    check(unsigned_reentrant.receive(request) && unsigned_reentrant.gate.begin_drained_post(unsigned_reentrant.context()) == drained &&
        unsigned_reentrant.receive(positive) && unsigned_reentrant.gate.finish_drained_post(true, unsigned_reentrant.context()) &&
        unsigned_reentrant.gate.end() == End::unconfirmed, "reentrant positive ENDED also requires a delivered BEGIN");
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 2) throw std::runtime_error("usage: tunnel_web_protocol_tests <tunnel_web_vectors.txt>");
        std::ifstream fixture(argv[1]);
        if (!fixture) throw std::runtime_error("shared H2 fixture missing");
        for (std::string line; std::getline(fixture, line);) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line.starts_with('#')) continue;
            const auto first = line.find('|');
            const auto second = line.find('|', first + 1);
            if (first == line.npos || second == line.npos) throw std::runtime_error("malformed H2 vector line");
            const auto sender = line.substr(0, first);
            const auto expectation = line.substr(first + 1, second - first - 1);
            if ((sender != "native" && sender != "web") || (expectation != "valid" && expectation != "invalid"))
                throw std::runtime_error("unexpected H2 vector metadata");
            vectors.push_back({sender == "native" ? Sender::native : Sender::web, expectation == "valid", line.substr(second + 1)});
        }
        if (fixture.bad()) throw std::runtime_error("could not read shared H2 fixture");
        golden_vectors();
        startup_and_identity();
        grant_boundaries();
        independent_authority();
        frames_and_input();
        drain_and_reentry();
        std::cout << "Frontera tunnel H2 native passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << failure.what() << '\n';
        return 1;
    }
}
