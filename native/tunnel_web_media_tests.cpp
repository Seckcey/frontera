#include "tunnel_web_media.hpp"

#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

using namespace frontera::tunnel_web;
constexpr std::string_view attempt = "abcdef00000000000000000000000001";
constexpr std::string_view run = "abcdef00000000000000000000000002";
constexpr std::string_view drain = "abcdef00000000000000000000000003";
constexpr std::string_view request = "abcdef00000000000000000000000004";
constexpr std::string_view other_run = "abcdef00000000000000000000000005";
constexpr std::string_view socket = "wss://127.0.0.1:18443";
constexpr Time epoch = 1'700'000'000'000;
constexpr Time hard = 6'000;
int checks = 0;

void check(bool value, std::string_view name) {
    if (!value) throw std::runtime_error(std::string(name));
    ++checks;
}

std::string line(Kind kind, std::string_view tail) { return encode(kind, Sender::web, run, tail); }

struct Memory {
    std::array<std::uint8_t, synthetic_bytes> bytes{};
    std::function<void()> map;
    unsigned closed = 0;
    bool close_ok = true;
};

class Buffer final : public SyntheticBuffer {
public:
    explicit Buffer(std::shared_ptr<Memory> memory) : memory_(std::move(memory)) {}
    std::span<std::uint8_t> writable_bytes() override {
        if (memory_->map) memory_->map();
        return memory_->bytes;
    }
    bool close() override { ++memory_->closed; return memory_->close_ok; }

private:
    std::shared_ptr<Memory> memory_;
};

struct Fixture {
    foreground::Peer peer{std::string(other_run), 42, 7, 7, 110, 111, true, true, true, true};
    foreground::Launch launch{std::string(attempt), 42, 7, 100, 10'000};
    std::unique_ptr<foreground::Host> link = foreground::Host::bind(launch, peer, 112);
    Gate gate{*link, attempt, 7, socket};
    Time now = 200, wall_shift = 0;
    std::vector<GrantNotice> grants;
    std::vector<std::shared_ptr<Memory>> buffers;
    std::vector<std::string> pixels;
    std::vector<Kind> controls;
    std::function<void(Memory&)> allocating;
    std::function<void()> before_post, in_post, in_drained;
    PixelPost post_result = PixelPost::posted;
    bool auto_release = false;
    MediaAdapter media{gate, attempt, run, 200, epoch + hard, {
        [this] { return context(); },
        [this](GrantNotice notice) { grants.push_back(std::move(notice)); return true; },
        [this] {
            auto buffer = std::make_shared<Memory>();
            buffers.push_back(buffer);
            if (allocating) allocating(*buffer);
            return std::make_unique<Buffer>(std::move(buffer));
        },
        [this](SyntheticBuffer&, const AuthorizeMediaPost& authorize) {
            if (before_post) before_post();
            auto wire = authorize();
            if (wire.empty()) return PixelPost::not_posted;
            pixels.push_back(std::move(wire));
            if (in_post) in_post();
            if (auto_release) {
                check(release(static_cast<Time>(pixels.size())), "accept exact reentrant release");
                check(buffers.back()->closed == 0, "retain reentrant release until post returns");
            }
            return post_result;
        },
        [this](Kind kind, const AuthorizeMediaPost& authorize) {
            const auto wire = authorize();
            if (wire.empty()) return false;
            const auto message = decode(wire, Sender::native);
            check(message && message->kind == kind, "exact H2 control post");
            controls.push_back(kind);
            if (kind == Kind::drained && in_drained) in_drained();
            return true;
        },
    }};

    explicit Fixture(bool activate = true) {
        exchange(foreground::Kind::hello, foreground::Kind::hello_ack, "abcdef00000000000000000000000006", 190);
        exchange(foreground::Kind::check, foreground::Kind::visible, "abcdef00000000000000000000000007", 191);
        exchange(foreground::Kind::prepare, foreground::Kind::prepare_ack, run, 192);
        check(gate.receive("H2 READY", page_uri, context()), "READY");
        check(!gate.begin_prepare_post(context()).empty() && gate.finish_control_post(Kind::prepare, true, context()), "PREPARE");
        now = 210;
        check(gate.receive(line(Kind::prepared,
            "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"),
            page_uri, context()), "PREPARED keys");
        exchange(foreground::Kind::check, foreground::Kind::prepared, "abcdef00000000000000000000000008", 211);
        now = 220;
        check(update(2, 0, 0, 2'000, 510), "staged deadlines");
        const auto tail = "HOST " + std::string(attempt) + " AQEBAQEBAQEBAQEBAQEBAQ "
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM " +
            std::to_string(epoch + hard) + " https://127.0.0.1:19443 " + std::string(socket) +
            " BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU";
        check(gate.stage_begin(foreground::encode(foreground::Kind::begin, request, tail), media.authorize(context())) ==
            foreground::encode(foreground::Kind::begun, request), "staged matching BEGIN");
        now = 221;
        check(!gate.start_begin_post(media.authorize(context())).empty() &&
            gate.finish_control_post(Kind::begin, true, media.authorize(context())), "posted BEGIN once");
        now = 225;
        if (activate) check(update(5), "timely ACTIVE with a skipped service sequence");
    }

    Context context() const { return {{now, epoch + now + wall_shift}, peer, {attempt, hard, hard, hard, hard}, 7, page_uri, true}; }

    bool update(Time sequence, Time grant = 0, Time until = 0, Time native = 2'000, Time staging = 0,
        Time join = 820, Time wall_until = 0) {
        const auto approval = grant ? std::optional(TransportDeadline{grant, {until, epoch + (wall_until ? wall_until : until)}}) : std::nullopt;
        return media.update({attempt, run, sequence, context().now, native, 2'100, 2'200, hard, 2'300, join, staging, approval});
    }

    bool send(Kind kind, std::string_view tail) { return media.receive(line(kind, tail), page_uri); }

    bool grant(Time sequence, Time ttl = 500) {
        return send(Kind::grant, std::to_string(sequence) + " " + std::to_string(now - 200) + " " +
            std::to_string(epoch + now + ttl) + " " + std::to_string(ttl));
    }

    bool frame(Time seq, Time id) { return send(Kind::frame, std::to_string(seq) + " " + std::to_string(id)); }
    bool release(Time id) { return send(Kind::released, std::to_string(id)); }
    void approve_first() { check(grant(1) && update(6, 1, 600), "first transport grant approved"); }

    void exchange(foreground::Kind command, foreground::Kind answer, std::string_view token, Time at) {
        const auto incoming = foreground::encode(command, token);
        const auto reply = link->receive(incoming, peer, at, epoch + at);
        const auto parsed = foreground::decode(reply);
        check(parsed && parsed->kind == answer && parsed->nonce == token, "foreground reply");
        check(link->commit_reply(token, peer, at, at), "committed foreground reply");
    }
};

void queued_frames() {
    Fixture fixture;
    fixture.auto_release = true;
    check(fixture.grant(1) && fixture.grants.size() == 1, "forward first H2 grant immediately");
    const auto& notice = fixture.grants.front();
    check(notice.run == run && notice.sequence == 1 && notice.elapsed == 25 && notice.until_unix == epoch + 725 && notice.ttl == 500,
        "forward exact run and grant fields");
    check(fixture.frame(1, 1) && fixture.grant(2) && fixture.frame(2, 2) && fixture.buffers.empty() && fixture.grants.size() == 1,
        "FIFO waits for approval without relabeling or allocating a frame");
    fixture.now = 255;
    check(fixture.update(8, 1, 480) && fixture.pixels.size() == 1 && fixture.grants.size() == 2,
        "approval posts the original frame before forwarding the replacement");
    check(decode(fixture.pixels[0], Sender::native)->numbers[1] == 1 && fixture.buffers[0]->closed == 1, "first mapping closed once");
    check(fixture.update(20, 2, 490) && fixture.pixels.size() == 2 && fixture.media.last_released_frame() == 2,
        "replacement approval posts exactly the second frame");
    const auto& bytes = fixture.buffers[1]->bytes;
    for (std::size_t offset = 0; offset < bytes.size(); offset += 4) {
        constexpr std::array<std::uint8_t, 4> red{0xdc, 0x30, 0x20, 0xff}, blue{0x20, 0x5f, 0xdc, 0xff};
        const auto& expected = (offset / 4) % synthetic_width < synthetic_width / 2 ? red : blue;
        if (!std::equal(expected.begin(), expected.end(), bytes.begin() + offset)) throw std::runtime_error("pixel pattern");
    }
    check(fixture.buffers[0] != fixture.buffers[1] && fixture.buffers[1]->closed == 1, "fresh complete RGBA mapping per demand");
}

void deadline_edges() {
    Fixture before_active(false);
    check(before_active.grant(1) && before_active.grants.empty(), "hold grant until an active update");
    before_active.now = 510;
    check(!before_active.update(9) && before_active.media.revoked(), "active update cannot reopen elapsed staging cutoff");

    Fixture late;
    check(late.grant(1, 50) && late.frame(1, 1), "frame queued before short grant cutoff");
    late.now = 275;
    check(!late.update(9, 1, 450) && late.buffers.empty(), "approval at H2 cutoff rejected");

    Fixture join;
    check(join.update(6, 0, 0, 2'000, 0, 1'500) && join.grant(1, 1'000), "refresh ahead of join cutoff");
    join.now = 820;
    check(!join.update(7, 1, 1'040) && join.media.revoked(), "first approval cannot revive join window");

    Fixture crossed;
    check(crossed.grant(1) && !crossed.update(9, 2, 400) && crossed.media.revoked(), "crossed grant rejected");
    Fixture stale;
    check(stale.grant(1) && !stale.update(5, 1, 400) && stale.media.revoked(), "stale snapshot rejected");

    Fixture tightened;
    tightened.now = 250;
    check(tightened.media.update({attempt, run, 6, {250, epoch + 251}, 2'000, 2'100, 2'200, hard - 1, 2'300, 820, 0, {}}),
        "one millisecond projected wall lead and hard cutoff tightening accepted");
    tightened.now = 252;
    check(!tightened.media.update({attempt, run, 7, {252, epoch + 253}, 2'000, 2'100, 2'200, hard, 2'300, 820, 0, {}}) &&
        tightened.media.revoked(), "hard cutoff cannot extend back to its original value");

    Fixture transit;
    check(transit.grant(1), "queued approval for projected transit test");
    transit.now = 255;
    check(transit.media.update({attempt, run, 6, {250, epoch + 251}, 2'000, 2'100, 2'200, hard, 2'300, 820, 0,
        TransportDeadline{1, {500, epoch + 260}}}) && transit.media.authorize(transit.context()).authorization.grant_until == 259,
        "both clocks deduct transit from transport wall deadline");
    transit.now = 259;
    transit.media.poll();
    check(transit.media.revoked(), "one millisecond of projected time cannot be regained from raw wall");

    Fixture expired;
    expired.approve_first();
    expired.now = 420;
    check(expired.update(7, 1, 650, 2'000, 0, 820, 450), "narrow same grant wall bound");
    expired.now = 425;
    check(expired.update(8, 1, 900) && expired.grant(2), "same grant refresh cannot extend expiry");
    expired.now = 450;
    check(!expired.update(9, 2, 610), "previous wall cutoff checked before replacement");

    Fixture rollback;
    rollback.approve_first();
    rollback.wall_shift = -1;
    rollback.media.poll();
    check(rollback.media.revoked(), "clock rollback is sticky");
}

void preserve_frame_deadline() {
    Fixture fixture;
    check(fixture.grant(1) && fixture.update(6, 1, 570, 340), "frame starts on shorter service deadline");
    fixture.allocating = [&](Memory&) {
        fixture.now = 260;
        check(fixture.update(9, 1, 700, 600), "same-grant refresh during allocation");
    };
    check(fixture.frame(1, 1) && fixture.pixels.size() == 1, "dispatch approved frame once");
    check(decode(fixture.pixels[0], Sender::native)->numbers[4] == epoch + 340, "original service cutoff retained in PIXELS");
    check(fixture.release(1) && fixture.buffers[0]->closed == 1 && !fixture.release(1), "retire later exact release once");

    Fixture queued;
    check(queued.update(6, 0, 0, 320) && queued.grant(1) && queued.frame(1, 1) && queued.buffers.empty(),
        "hold queued demand under its original service cutoff");
    queued.now = 240;
    check(queued.update(9, 1, 520, 800) && queued.pixels.size() == 1 &&
        decode(queued.pixels[0], Sender::native)->numbers[4] == epoch + 320, "later approval preserves queued demand cutoff");
}

void stop_at_copy_boundaries() {
    Fixture allocation;
    allocation.approve_first();
    allocation.allocating = [&](Memory&) { allocation.media.stop(); };
    check(!allocation.frame(1, 1) && allocation.pixels.empty() && allocation.buffers[0]->closed == 1 &&
        allocation.controls == std::vector{Kind::stop}, "stop during allocation cancels before post");

    Fixture mapping;
    mapping.approve_first();
    mapping.allocating = [&](Memory& memory) { memory.map = [&] { mapping.media.stop(); }; };
    check(!mapping.frame(1, 1) && mapping.pixels.empty() && mapping.buffers[0]->closed == 1 &&
        std::ranges::all_of(mapping.buffers[0]->bytes, [](auto byte) { return byte == 0; }), "stop while mapping prevents copying");

    Fixture after_copy;
    after_copy.approve_first();
    after_copy.before_post = [&] { after_copy.media.stop(); };
    check(!after_copy.frame(1, 1) && after_copy.buffers[0]->closed == 1 && after_copy.pixels.empty(),
        "stop after settled copy blocks final authorization");
}

void stop_and_release() {
    Fixture fixture;
    fixture.approve_first();
    fixture.auto_release = true;
    fixture.in_post = [&] {
        check(fixture.send(Kind::drain, drain) && fixture.media.revoked(), "DRAIN latches during posting");
        check(fixture.controls.empty() && fixture.buffers[0]->closed == 0, "no drain while post is on the stack");
    };
    fixture.in_drained = [&] { check(fixture.send(Kind::ended, "1"), "reentrant terminal report during DRAINED"); };
    check(!fixture.frame(1, 1) && fixture.controls == std::vector{Kind::drained} && fixture.media.drain_confirmed(),
        "release and successful post settle before one DRAINED");
    fixture.media.poll();
    check(fixture.buffers[0]->closed == 1 && fixture.controls.size() == 1, "repeat cleanup has no extra close or post");
}

void uncertain_and_lost() {
    Fixture uncertain;
    uncertain.approve_first();
    uncertain.post_result = PixelPost::unknown;
    check(!uncertain.frame(1, 1) && uncertain.pixels.size() == 1 && uncertain.buffers[0]->closed == 0,
        "uncertain dispatch is not retried or closed early");
    check(uncertain.send(Kind::drain, drain) && !uncertain.media.drain_confirmed(), "uncertain dispatch cannot confirm");
    check(uncertain.release(1) && uncertain.buffers[0]->closed == 1 && uncertain.controls == std::vector{Kind::stop},
        "uncertain dispatch closes only after matching release");

    Fixture lost;
    lost.approve_first();
    check(lost.frame(1, 1) && lost.send(Kind::drain, drain) && lost.controls.empty(), "lost release blocks DRAINED");
    lost.now += drain_ms;
    lost.media.poll();
    check(lost.gate.end() == End::unconfirmed && !lost.media.drain_confirmed() && lost.buffers[0]->closed == 0,
        "drain expires without claiming mapping released");
    lost.media.after_browser_exit();
    check(lost.buffers[0]->closed == 1 && !lost.media.drain_confirmed(), "close unresolved mapping after browser exit");

    Fixture close_error;
    close_error.approve_first();
    close_error.allocating = [](Memory& memory) { memory.close_ok = false; };
    check(close_error.frame(1, 1) && close_error.release(1) && close_error.send(Kind::drain, drain) &&
        close_error.controls == std::vector{Kind::stop} && !close_error.media.drain_confirmed(), "native close failure prevents DRAINED");
}

void paint_and_input() {
    Fixture no_paint;
    no_paint.approve_first();
    check(!no_paint.media.acknowledge_paint(run) && no_paint.frame(1, 1) && no_paint.release(1) &&
        !no_paint.media.acknowledge_paint(other_run) && !no_paint.send(Kind::input, "1 move 1 2") && no_paint.gate.input_count() == 0,
        "renderer release and stale paint cannot authorize input");

    Fixture queued;
    queued.approve_first();
    check(queued.frame(1, 1) && queued.release(1) && queued.grant(2), "released frame precedes pending second grant");
    check(!queued.send(Kind::input, "2 move 1 2"), "input before paint is rejected at ingress during pending approval");
    check(queued.media.acknowledge_paint(run) && queued.update(8, 2, 650) && queued.gate.input_count() == 0,
        "later paint and second grant approval cannot release previously rejected input");
    check(queued.send(Kind::input, "2 move 3 4") && queued.media.moves() == 1, "accept a new input after paint and approval");

    Fixture observed;
    observed.approve_first();
    check(observed.frame(1, 1) && observed.release(1) && observed.media.acknowledge_paint(run) &&
        !observed.media.acknowledge_paint(run), "single matching trusted paint after release");
    check(observed.send(Kind::input, "1 move 1 2") && observed.send(Kind::input, "1 button 0 1") &&
        observed.send(Kind::input, "1 button 0 0") && observed.media.moves() == 1 && observed.media.button_downs() == 1 &&
        observed.media.button_ups() == 1 && !observed.gate.held_input(), "count accepted memory-only pointer events");
    check(observed.send(Kind::input, "1 button 0 1") && observed.gate.held_input(), "simulate held button in memory");
    observed.allocating = [&](Memory&) {
        observed.media.stop();
        check(!observed.gate.held_input(), "reentrant native Stop clears held input before allocation returns");
    };
    check(!observed.frame(1, 2) && !observed.send(Kind::input, "1 move 3 4"), "revoked Stop rejects later input");
}

} // namespace

int main() try {
    check(counter_milliseconds(1'234'567, 10'000) == 123'456 && !counter_milliseconds(10, 0) &&
        !counter_milliseconds(-1, 10) && !counter_milliseconds(std::numeric_limits<Time>::max(), 1), "checked counter conversion");
    queued_frames();
    deadline_edges();
    preserve_frame_deadline();
    stop_at_copy_boundaries();
    stop_and_release();
    uncertain_and_lost();
    paint_and_input();
    std::cout << "Passed " << checks << " deterministic media adapter checks.\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
