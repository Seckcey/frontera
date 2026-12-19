// Tests for one whole attempt inside the media peer: the real order of things, connection, encoder and Agent messages, with a
// played Agent, helper, relay and viewer. Time is made up, so every limit is exact. Drawn pictures only.

#include "../../../native/staff_console_attempt.hpp"
#include "fake_viewer.hpp"

#include <deque>
#include <iostream>
#include <map>
#include <random>

using namespace frontera;
using namespace frontera::staff_peer;
using control::Op;
using staff_console::Coverage;
using staff_console::Desktop;
using staff_console::Lock;
using staff_console::Observation;
using testing::token;
using TestPort = testing::Port;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

const LaunchId launch{1, 2, 3};
const control::Id attempt_id{9, 8, 7};

// The Agent's end. Everything goes through the real records, so nothing can be said here that could not be sent.
struct FakeAgent final : control::Port {
    std::deque<control::Message> waiting;
    std::vector<control::Message> heard;
    control::Order order;
    std::uint32_t sent = 0, received = 0;
    std::optional<control::Id> known;
    bool gone = false;

    void say(const control::Message& message) {
        const auto bytes = control::encode(message, launch, attempt_id, ++sent);
        check(bytes && order.next(message.op), "the Agent says only what it may");
        waiting.push_back(*control::decode(*bytes, launch, attempt_id, sent));
    }
    std::optional<control::Message> next() override {
        if (waiting.empty()) return std::nullopt;
        auto message = std::move(waiting.front());
        waiting.pop_front();
        if (message.op == Op::open) known = attempt_id;
        return message;
    }
    bool send(const control::Message& message) override {
        if (gone) return false;
        const auto bytes = control::encode(message, launch, attempt_id, received + 1);
        check(bytes.has_value() && order.next(message.op), "the peer says only what it may: " + std::to_string(static_cast<int>(message.op)));
        ++received;
        heard.push_back(*control::decode(*bytes, launch, attempt_id, received));
        return true;
    }
    bool failed() const override { return gone; }
    const std::optional<control::Id>& attempt() const override { return known; }
    std::optional<control::Message> last(Op op) const {
        for (auto it = heard.rbegin(); it != heard.rend(); ++it) if (it->op == op) return *it;
        return std::nullopt;
    }
    int count(Op op) const { return static_cast<int>(std::count_if(heard.begin(), heard.end(), [&](const auto& it) { return it.op == op; })); }
};

// What Windows shows. The helper sees it at once, the Agent a little later.
struct Stage {
    int front = 1;
    bool hangs = false, refuses = false, wrong = false;
    double takes_ms = 20, lasts_ms = 1e9; // How long a picture is good, from when it was asked for.
    int asked = 0, given = 0, live = 0;
};

// Looks only at the screen that it was asked for, and gives nothing when Windows has moved on.
struct FakeHelper final : HelperPort {
    Stage& stage;
    TestPort& clock;
    std::optional<CaptureAsk> work;
    double ready = 0, until = 0;
    bool stopped = false;

    FakeHelper(Stage& on, TestPort& time) : stage(on), clock(time) { ++stage.live; }
    ~FakeHelper() override { --stage.live; }
    bool begin(const CaptureAsk& ask) override {
        check(!work && !stopped, "one picture at a time");
        ++stage.asked;
        if (stage.refuses) return false;
        work = ask;
        ready = clock.time.monotonic + stage.takes_ms;
        until = clock.time.monotonic + stage.lasts_ms;
        return true;
    }
    std::optional<CaptureAnswer> finished() override {
        if (!work || stage.hangs || (!stopped && clock.time.monotonic < ready)) return std::nullopt;
        CaptureAnswer answer{*std::exchange(work, std::nullopt), {}, until};
        if (static_cast<int>(answer.ask.context) == stage.front && !stopped) {
            answer.picture.reserve(answer.ask.width, answer.ask.height);
            const auto pixels = answer.picture.pixels();
            std::fill(pixels.begin(), pixels.end(), static_cast<std::uint8_t>(stage.front % 12 * 20 + 10));
            ++stage.given;
        }
        if (stage.wrong) answer.ask.number += 1;
        return answer;
    }
    void stop() override { stopped = true; }
    bool given_back() override { return !work || (stopped && !stage.hangs); }
};

struct World {
    TestPort port;
    testing::Relay relay{port};
    FakeAgent agent;
    Stage stage;
    std::unique_ptr<ConsoleAttempt> attempt;
    int believed = 1;             // The screen that the Agent has noticed.
    std::uint64_t version = 0;
    std::uint32_t helper = 5;
    bool talking = true, renewing = true, reading = true, painting = true, clearing = true;
    double last_permit = -1e9, renewed = 0;
    std::int64_t valid = 20'000;
    std::map<std::uint64_t, int> permits;        // What each version said is in front.
    std::map<std::uint32_t, int> screens;        // What each generation showed, from the Agent's own list.
    std::uint32_t viewer_generation = 0, viewer_mapping = 0;
    std::optional<staff_console::FrameRef> received;
    int shown = 0, pictures = 0;
    bool stop_asked = false, joined = false, helpers_clean = true, releases = true, released = false;
    std::size_t heard = 0;

    World() {
        attempt = std::make_unique<ConsoleAttempt>(agent, port, [this](const control::Message&) { return std::make_unique<FakeHelper>(stage, port); });
    }
    static control::Message message(Op op) { control::Message made; made.op = op; return made; }

    std::optional<Observation> sees; // Instead of the usual one.
    Observation seen() const {
        if (sees) return *sees;
        Observation made{true, 2, Lock::locked, 1, false, Desktop::winlogon, false, static_cast<std::uint32_t>(believed), helper, 3, 64, 48, Coverage::milepost_only};
        return made;
    }
    void permit(double age = 0, bool view = true) {
        auto made = message(Op::permit);
        made.permit = {++version, static_cast<std::uint64_t>((port.time.monotonic - age) * 1'000), static_cast<std::uint64_t>((port.time.monotonic + static_cast<double>(valid)) * 1'000), view, view, seen()};
        permits[version] = believed;
        last_permit = port.time.monotonic;
        agent.say(made);
    }
    void open() {
        auto made = message(Op::open);
        made.enrollment = 4;
        made.connection.fill(6);
        agent.say(made);
        attempt->step();
        check(agent.last(Op::keys) && attempt->transport(), "the peer answers with its keys");
    }
    void begin() {
        auto made = message(Op::begin);
        made.run.fill(1);
        made.begin.fill(2);
        made.session = relay.scope.session;
        made.binding = relay.scope.binding;
        made.authority = relay.scope.authority_key;
        made.hard_expiry = static_cast<std::uint64_t>(relay.scope.hard_expiry);
        made.viewer_origin = relay.scope.viewer_origin;
        made.socket_target = relay.scope.socket_target;
        made.control_ticket = token(3);
        made.media_ticket = token(4);
        agent.say(made);
        attempt->step();
        check(agent.last(Op::begun)->begin == made.begin, "and takes the bootstrap");
    }
    void give_helper(std::uint32_t number) {
        helper = number;
        auto made = message(Op::helper);
        made.helper = number;
        made.process = 1;
        made.section = 1;
        made.size = 1;
        made.channel = 2;
        made.link.fill(3);
        agent.say(made);
    }
    World& start() {
        open();
        begin();
        give_helper(5);
        permit();
        relay.join(*attempt->transport());
        renewed = port.time.monotonic;
        joined = true;
        attempt->step();
        check(agent.last(Op::evidence)->kind == 1 && agent.count(Op::granted) == 1, "the Agent gets the manifest and the first grant");
        return *this;
    }
    // Ten milliseconds for everybody.
    void turn(double ms = 10) {
        port.pass(ms);
        const bool active = attempt->transport() && attempt->transport()->phase() == TransportPhase::active;
        if (renewing && active && port.time.monotonic - renewed >= 1'000) { relay.renew_host(); relay.renew_viewer(); renewed = port.time.monotonic; }
        if (talking && port.time.monotonic - last_permit >= 100 && !agent.gone && !stop_asked) permit();
        work();
        if (reading && joined) view();
        work();
        for (; heard < agent.heard.size(); ++heard) {
            const auto& news = agent.heard[heard];
            if (news.op == Op::screen && news.mapping) screens[news.generation] = permits.at(news.version);
        }
    }
    void work(DWORD pause = 0) { // Every look at the attempt reads the clock. With a pause, waiting for the encoder hardly does.
        attempt->step();
        for (const auto until = GetTickCount64() + 5'000; attempt->encoding() && GetTickCount64() < until;) { Sleep(pause); attempt->step(); }
    }
    void run(double ms) { for (double at = 0; at < ms; at += 10) turn(); }
    // The viewer follows the rules of web/src/staff-console-view.ts, and checks what it is shown.
    void view() {
        if (attempt->transport()->phase() != TransportPhase::active) return;
        for (const auto& got : relay.messages()) {
            if (attempt->transport()->phase() != TransportPhase::active) return;
            const staff_console::Stamp stamp{got.generation, got.mapping};
            if (got.op == staff_console::Op::screen_switch) {
                check(got.generation > viewer_generation, "screens count up");
                viewer_generation = got.generation;
                viewer_mapping = 0;
                const auto left = std::exchange(received, std::nullopt);
                if (left && clearing) answer(staff_console::Op::cleared, *left);
            } else if (got.op == staff_console::Op::screen) {
                check(got.generation == viewer_generation && !viewer_mapping, "a screen follows its switch");
                viewer_mapping = got.mapping;
            } else {
                check(stamp == staff_console::Stamp{viewer_generation, viewer_mapping}, "a picture only ever belongs to the screen that was announced last");
                const auto picture = testing::decode_jpeg(got.body);
                colors.emplace_back(got.generation, picture.bgr[0]);
                ++pictures;
                received = staff_console::FrameRef{stamp, got.frame};
                if (painting) { answer(staff_console::Op::ack, *received); ++shown; }
            }
        }
    }
    std::vector<std::pair<std::uint32_t, int>> colors;
    void answer(staff_console::Op op, const staff_console::FrameRef& frame) {
        staff_console::Message made;
        made.op = op;
        made.generation = frame.stamp.generation;
        made.mapping = frame.stamp.mapping;
        made.frame = frame.id;
        relay.answer(made);
    }
    // Every picture showed exactly what its screen was announced as.
    void right_pictures() {
        for (const auto& [generation, color] : colors) check(screens.contains(generation) && std::abs(color - (screens[generation] % 12 * 20 + 10)) < 6, "a picture shows the screen it was announced for");
        colors.clear();
    }
    void stop(std::uint8_t reason = 1) {
        auto made = message(Op::stop);
        made.reason = reason;
        agent.say(made);
        stop_asked = true;
    }
    // Ending the encoder's thread takes a moment of real time.
    bool wait_for(const std::function<bool()>& done, int ms = 2'000) {
        for (const auto until = GetTickCount64() + ms; !done() && GetTickCount64() < until; Sleep(0)) attempt->step();
        return done();
    }
    // The Agent's answer to the peer's account.
    void release() {
        const auto account = agent.last(Op::account);
        if (!releases || released || !account || agent.gone) return;
        released = true;
        auto made = message(Op::release);
        made.generation = account->generation;
        made.complete = account->complete && helpers_clean;
        agent.say(made);
    }
    // The relay's part of a Stop. False when the peer never confirmed that it had cleaned up.
    bool relay_stops(bool confirms = true) {
        wait_for([&] { return attempt->accounted(); }, 300);
        relay.host->text(Lane::control, relay.stop_notice());
        work();
        check(!relay.stopped_signed(), "nothing is signed before the Agent has heard from the helpers itself");
        release();
        work();
        const bool confirmed = relay.stopped_signed();
        relay.host->text(Lane::control, relay.ended_notice(confirmed && confirms ? "stop_confirmed" : "stop_unconfirmed", confirmed && confirms));
        work();
        return confirmed;
    }
    void finish() {
        agent.say(message(Op::finish));
        stop_asked = true;
        wait_for([&] { return attempt->over(); }, 50);
        for (int at = 0; at < 1'000 && !attempt->over(); ++at) turn(); // Without the relay's answer it listens for its whole time.
        check(wait_for([&] { return attempt->over(); }) && agent.heard.back().op == Op::finished, "Finished is the last word");
        const auto said = agent.heard.size();
        attempt->step();
        check(agent.heard.size() == said, "and nothing follows it");
        attempt.reset();
        check(!stage.live, "nothing is left");
    }
};

void whole() {
    World it;
    it.start().run(400);
    check(it.shown >= 1 && it.stage.given >= 3, "the first screen is shown and watched");
    const auto still = it.pictures;
    it.run(1'500);
    check(it.pictures == still && it.stage.given > 12, "a screen that shows the same is watched but not sent again");
    it.run(1'000);
    check(it.pictures == still + 1, "until two seconds have passed");
    it.right_pictures();

    // Windows goes to another page. The helper gives nothing, the Agent notices, and only then is there a new screen.
    for (int screen = 2; screen < 12; ++screen) {
        it.stage.front = screen;
        it.run(50);
        const auto before = it.viewer_generation;
        it.believed = screen;
        it.permit();
        it.run(300);
        check(it.viewer_generation == before + 1 && it.received && it.received->stamp.generation == before + 1, "a new page is a new screen with its own picture");
        check(it.screens[it.viewer_generation] == screen, "the Agent knows which permit it came from");
    }
    it.right_pictures();
    check(it.agent.count(Op::granted) >= 4 && it.agent.last(Op::granted)->envelope != it.agent.last(Op::granted)->other, "every grant comes with both signed leases");

    it.stop();
    it.turn();
    check(it.port.last_text == "{\"type\":\"stop\"}", "a Stop goes to the relay");
    check(it.relay_stops(), "the peer signs that it has cleaned up");
    check(it.agent.last(Op::account)->complete && it.agent.last(Op::account)->generation == it.viewer_generation && it.agent.count(Op::closing) == 1, "after it gave the Agent its whole account");
    const auto ended = it.agent.last(Op::ended);
    check(ended && ended->is_signed && ended->confirmed && !ended->expired && ended->why == "stop_confirmed" && it.agent.last(Op::evidence)->kind == 3, "the Agent hears the signed end with its evidence");
    it.finish();
}

void permissions() {
    { // Exactly 250 ms after Windows was last looked at, everything closes. Saying it again makes nothing younger.
        World it;
        it.start().run(300);
        it.talking = false;
        it.permit();
        it.attempt->step();
        const auto generation = it.viewer_generation;
        it.port.pass(249);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation, "facts count for a quarter of a second");
        it.port.pass(1);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 1 && !it.viewer_mapping, "and then the viewer's screen is cleared");
        const auto asked = it.stage.asked;
        it.run(500);
        check(it.stage.asked == asked && !it.viewer_mapping, "nothing is looked at meanwhile");
        it.permit(250);
        it.run(100);
        check(!it.viewer_mapping, "an old look that is sent again allows nothing");
        it.permit(200);
        it.port.pass(49);
        it.attempt->step();
        it.view();
        check(it.viewer_mapping, "one that is a little old counts for the rest of its time");
        it.talking = true;
        it.permit();
        it.run(300);
        check(it.received && it.received->stamp.generation == it.viewer_generation, "and the connection goes on");
        it.right_pictures();
    }
    { // Withdrawn while a picture is being taken.
        World it;
        it.start().run(300);
        it.talking = false;
        while (it.stage.asked == it.stage.given) it.turn(1);
        auto revoke = World::message(Op::revoke);
        revoke.version = it.version;
        it.agent.say(revoke);
        const auto sent = it.port.media.size();
        const auto pictures = it.pictures;
        it.attempt->step();
        check(it.port.media.size() == sent + 1, "only the switch leaves");
        it.run(200);
        check(it.pictures == pictures && !it.viewer_mapping, "a withdrawn permit ends everything at once");
        it.permit();
        it.talking = true;
        it.run(300);
        check(it.viewer_mapping && it.pictures > pictures, "until there is a new one");
    }
    { // Looking is allowed, then not.
        World it;
        it.start().run(300);
        it.talking = false;
        it.permit(0, false);
        it.run(100);
        check(!it.viewer_mapping, "no leave to look, no screen");
    }
    { // A long time without anything to look at. The attempt goes on as long as its own authority is renewed.
        World it;
        it.start().run(300);
        it.talking = false;
        it.valid = 400;
        const auto asked = it.stage.asked;
        for (int at = 0; at < 60; ++at) { it.permit(0, false); it.run(200); }
        check(it.attempt->transport()->phase() == TransportPhase::active && !it.viewer_mapping && it.stage.asked <= asked + 1, "twelve seconds without a screen end nothing and show nothing");
        it.talking = true;
        it.run(400);
        check(it.viewer_mapping && it.received, "then it goes on");
        it.talking = false;
        it.permit(0, false);
        it.run(390);
        check(it.attempt->transport()->phase() == TransportPhase::active, "until the authority ends");
        it.run(30);
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "which ends the attempt as well");
    }
    for (const bool slow : {true, false}) { // A picture lives as long as the permit that it began with. A newer one never extends it.
        World it;
        it.start().run(300);
        it.talking = false;
        it.port.pass(100);
        it.stage.front = it.believed = 2;
        it.stage.takes_ms = slow ? 120 : 80;
        it.permit(150); // 100 ms are left of it.
        it.work();
        it.view();
        const auto asked = it.stage.asked;
        it.work();
        check(it.stage.asked == asked + 1, "a picture begins");
        it.port.pass(60);
        it.permit();
        it.work();
        const auto before = it.pictures;
        it.port.pass(slow ? 60 : 20);
        it.work();
        it.view();
        check(it.pictures == before + (slow ? 0 : 1), slow ? "too late for its own permit" : "in time for it");
        it.talking = true;
        it.stage.takes_ms = 20;
        it.run(300);
        check(it.pictures > before && it.received, "the next one is fine");
    }
    { // The helper says how long its picture is good. That can be shorter than anything that is known here.
        World it;
        it.stage.lasts_ms = 15;
        it.start().run(400);
        check(it.viewer_mapping && it.stage.given > 2 && !it.pictures, "a picture that has ended in the helper is never sent");
        it.stage.lasts_ms = 200;
        it.run(300);
        check(it.pictures == 1, "one that has not is");
    }
    { // Nobody has signed in yet. Then somebody does, which is told while nothing may be seen, and locks the PC again.
        for (const bool told : {true, false}) {
            World it;
            const auto page = [&](std::uint32_t logon, Lock lock, Desktop desktop, std::uint32_t context, std::uint32_t helper, Coverage coverage) {
                return Observation{true, 2, lock, logon, logon == 0, desktop, false, context, helper, 3, 64, 48, coverage};
            };
            it.sees = page(0, Lock::locked, Desktop::winlogon, 1, 5, Coverage::milepost_only);
            it.start().run(300);
            check(it.received && it.pictures == 1, "the page before anybody has signed in");
            it.talking = false;
            it.sees = page(1, Lock::unlocked, Desktop::other, 0, 0, Coverage::none);
            it.permit(0, false);
            it.run(60);
            auto gone = World::message(Op::helper_gone);
            gone.helper = 5;
            it.agent.say(gone);
            it.give_helper(6);
            it.sees = page(1, Lock::unlocked, Desktop::standard, 0, 6, Coverage::none);
            if (told) it.permit(0, false);
            it.run(60);
            check(!it.viewer_mapping && it.attempt->transport()->phase() == TransportPhase::active, "an open desktop is not shown");
            it.sees = page(1, Lock::locked, Desktop::standard, 0, 6, Coverage::milepost_only);
            it.stage.front = 0;
            it.talking = true;
            it.run(400);
            check((it.viewer_mapping != 0) == told, told ? "the lock screen of the one who signed in is shown" : "without having heard who it is, nothing is");
            if (!told) continue;
            check(it.received && it.received->stamp.generation == it.viewer_generation, "with its own picture");
            it.sees = page(2, Lock::locked, Desktop::standard, 0, 6, Coverage::milepost_only);
            it.talking = false;
            it.permit(0, false);
            it.run(20);
            check(it.attempt->transport()->phase() == TransportPhase::stopping, "somebody else ends the attempt, also while nothing may be seen");
        }
    }
    { // The time of the authority itself.
        World it;
        it.start().run(300);
        it.valid = 120;
        it.permit();
        it.talking = false;
        it.attempt->step();
        it.port.pass(119);
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::active, "authority lasts until its end");
        it.port.pass(1);
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "and not longer");
    }
    { // A permit that waited on its way has lost that time, and one that arrives after the one before ran out bridges nothing.
        World it;
        it.start().run(300);
        it.talking = false;
        it.permit();
        it.attempt->step();
        const auto generation = it.viewer_generation;
        it.port.pass(150);
        it.permit();               // Looked at now, but it stays in the pipe.
        auto late = std::move(it.agent.waiting.back());
        it.agent.waiting.pop_back();
        it.port.pass(100);         // The first one has run out. Nobody has looked at the clock since.
        it.agent.waiting.push_back(std::move(late));
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 1 && it.viewer_mapping, "a gap ends the screen, also when the next permit is already there");
        it.port.pass(149);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 1, "the late one counts from when Windows was looked at");
        it.port.pass(1);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 2, "and not from when it arrived");
        it.permit(-5);
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "a look from the future ends the attempt");
    }
    { // The permit runs out at every single point of sending a picture. Then nothing leaves, or it left in time.
        int late = 0, sent = 0;
        for (int at = 1; at < 400; ++at) {
            World it;
            it.start().run(300);
            it.talking = false;
            it.port.pass(100); // So that the next picture may begin at once.
            it.stage.front = it.believed = 2;
            it.permit();
            it.work();
            it.view();
            it.work();
            it.port.pass(21); // The picture is taken. Now it is encoded and sent, and all of that asks the clock.
            const auto end = it.last_permit + 250;
            const auto before = it.port.media.size();
            it.port.jump_at = at;
            it.port.jump_to = end;
            it.work(2);
            const bool unused = it.port.jump_at > 0;
            it.port.jump_at = 0;
            std::size_t pictures = 0;
            for (auto packet = before; packet < it.port.media.size(); ++packet) pictures += it.port.media[packet].size() > 400;
            for (std::size_t packet = before; packet < it.port.media.size(); ++packet) if (it.port.media[packet].size() > 400) check(it.port.sent_at[packet] < end, "no picture leaves after its permit has run out");
            (pictures ? sent : late) += 1;
            if (unused) break;
        }
        check(late > 10 && sent > 0, "every point was tried: " + std::to_string(late) + ", " + std::to_string(sent));
    }
    for (const bool same : {true, false}) { // Versions only go up.
        World it;
        it.start().run(200);
        it.talking = false;
        if (same) --it.version; else it.version -= 2;
        it.permit();
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "an older permit ends the attempt");
    }
}

void helpers() {
    { // It never answers. The connection lives for the 2.5 seconds that the old screen may take, and not longer.
        World it;
        it.start().run(300);
        while (it.stage.asked == it.stage.given) it.turn(1);
        it.stage.hangs = true;
        it.believed = it.stage.front = 2;
        it.permit();
        it.turn(0);
        const auto began = it.port.time.monotonic;
        while (it.attempt->transport()->phase() == TransportPhase::active && it.port.time.monotonic - began < 4'000) it.turn();
        check(it.port.time.monotonic - began >= 2'490 && it.port.time.monotonic - began <= 2'520, "a helper that hangs is waited for, then the attempt ends");
        check(!it.relay_stops(), "which is never confirmed while the picture is still out");
        check(!it.agent.last(Op::ended)->confirmed, "and the Agent is told so");
    }
    { // It ends in the middle of a picture, and another one takes its place.
        World it;
        it.start().run(300);
        while (it.stage.asked == it.stage.given) it.turn(1);
        it.talking = false;
        auto gone = World::message(Op::helper_gone);
        gone.helper = 5;
        it.agent.say(gone);
        it.run(100);
        check(!it.stage.live && !it.viewer_mapping && it.attempt->transport()->phase() == TransportPhase::active, "its screen closes and the connection stays");
        it.give_helper(6);
        it.permit();
        it.talking = true;
        it.run(400);
        check(it.viewer_mapping && it.received, "the next helper shows its own screen");
        it.right_pictures();
        it.stop();
        it.turn();
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and it ends cleanly");
        it.finish();
    }
    for (const auto* fault : {"two at once", "another picture"}) {
        World it;
        it.start().run(300);
        if (std::string_view(fault) == "two at once") it.give_helper(7); else it.stage.wrong = true;
        it.run(200);
        check(it.attempt->transport()->phase() == TransportPhase::stopping, std::string("a fault ends the attempt: ") + fault);
    }
    { // It does not want to. Nothing is shown, and the first-picture limit ends it.
        World it;
        it.stage.refuses = true;
        it.start();
        it.run(7'900);
        check(it.attempt->transport()->phase() == TransportPhase::active && !it.pictures, "a helper that refuses shows nothing");
        it.run(200);
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "and after eight seconds it is over: phase " + std::to_string(static_cast<int>(it.attempt->transport()->phase())) + ", screen " + std::to_string(it.viewer_generation) + "." + std::to_string(it.viewer_mapping) + ", asked " + std::to_string(it.stage.asked));
    }
}

// Stop at every kind of moment. It is confirmed exactly when everything came back.
void stops() {
    for (const auto* moment : {"before any picture", "while one is taken", "with one on its way", "while it is watched", "between screens"})
        for (const std::uint8_t reason : {std::uint8_t{1}, std::uint8_t{2}}) {
            World it;
            const std::string_view when(moment);
            if (when == "before any picture") it.stage.takes_ms = 1e9;
            if (when == "with one on its way") it.painting = false;
            it.start().run(300);
            if (when == "while one is taken") while (it.stage.asked == it.stage.given) it.turn(1);
            if (when == "between screens") { it.talking = false; it.run(400); check(!it.viewer_mapping, "between screens"); }
            const auto asked = it.stage.asked;
            const auto sent = it.port.media.size();
            it.stop(reason);
            it.attempt->step();
            check(it.attempt->transport()->phase() == TransportPhase::stopping && it.port.media.size() == sent, std::string("a Stop closes media at once: ") + moment);
            check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, std::string("and is confirmed: ") + moment);
            it.run(300);
            check(it.stage.asked == asked, "nothing is looked at afterwards");
            it.finish();
        }
    { // The screen changed while a picture was on its way, and the viewer's receipt never came.
        World it;
        it.start().run(300);
        it.clearing = it.painting = false;
        it.stage.front = it.believed = 2; // A new picture, not answered.
        it.permit();
        it.run(200);
        it.clearing = true;
        check(it.received.has_value(), "a picture is on its way");
        it.clearing = false;
        it.stage.front = it.believed = 3;
        it.permit();
        it.run(100);
        check(!it.viewer_mapping && !(it.agent.last(Op::settled)->kinds & 8), "the next screen waits for the receipt");
        it.stop();
        it.turn();
        check(!it.relay_stops() && !it.agent.last(Op::account)->complete && it.agent.last(Op::ended)->is_signed && !it.agent.last(Op::ended)->confirmed, "a lost receipt is never called a clean Stop");
        it.finish();
    }
    { // The viewer never answers after a switch at all.
        World it;
        it.start().run(300);
        it.painting = false;
        it.stage.front = it.believed = 2;
        it.permit();
        it.run(200);
        it.reading = false;
        it.stage.front = it.believed = 3;
        it.permit();
        it.run(2'400);
        check(it.attempt->transport()->phase() == TransportPhase::active, "its receipt has two and a half seconds");
        it.run(200);
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "and not more");
    }
    for (const bool answers : {true, false}) { // The peer is fine, but a helper kept something or never answered. The relay must not hear "clean".
        World it;
        it.start().run(300);
        it.helpers_clean = false;
        it.releases = answers;
        it.stop();
        it.turn();
        check(!it.relay_stops() && it.agent.last(Op::account)->complete, "the relay never hears about a clean Stop that the helpers did not agree to");
        check(it.agent.last(Op::ended)->is_signed && !it.agent.last(Op::ended)->confirmed, "and the technician is told that it is unconfirmed");
        it.finish();
    }
    { // It names another screen than the peer's account.
        World it;
        it.start().run(300);
        it.stop();
        it.turn();
        it.wait_for([&] { return it.attempt->accounted(); });
        auto made = World::message(Op::release);
        made.generation = it.agent.last(Op::account)->generation + 1;
        made.complete = true;
        it.agent.say(made);
        it.releases = false;
        check(!it.relay_stops(), "an answer about another screen releases nothing");
    }
    { // The relay says something else than we signed.
        World it;
        it.start().run(300);
        it.stop();
        it.turn();
        it.relay_stops(false);
        check(!it.agent.last(Op::ended)->confirmed, "only the relay's own confirmation counts");
    }
    { // The Agent is gone. The peer stops by itself and holds nothing.
        World it;
        it.start().run(300);
        it.agent.gone = true;
        it.attempt->step();
        it.releases = false;
        check(it.attempt->transport()->phase() == TransportPhase::stopping && it.port.last_text == "{\"type\":\"stop\"}", "without the Agent it stops at once");
        it.relay_stops();
        it.run(50);
        check(it.attempt->over(), "and is over after the signed end");
    }
    { // Nobody answers a Stop.
        World it;
        it.start().run(300);
        it.stop();
        it.run(7'900);
        check(!it.agent.last(Op::ended), "the signed end may take eight seconds");
        it.run(200);
        check(it.agent.last(Op::ended) && !it.agent.last(Op::ended)->is_signed && !it.agent.last(Op::ended)->confirmed, "then it is over without one");
        it.finish();
    }
    { World it; it.open(); it.finish(); check(!it.agent.last(Op::ended), "an attempt that never began has no end"); }
    { // A bootstrap that does not fit.
        World it;
        it.open();
        it.relay.scope.socket_target = "wss://";
        it.begin();
        check(it.wait_for([&] { return it.agent.last(Op::ended).has_value(); }) && it.agent.last(Op::ended)->why == "bootstrap", "a wrong bootstrap is told");
        it.finish();
    }
    { // Input is not delivered yet, and says nothing about itself.
        World it;
        it.start().run(300);
        staff_console::Message key;
        key.op = staff_console::Op::input;
        key.generation = it.received->stamp.generation;
        key.mapping = it.received->stamp.mapping;
        key.frame = it.received->id;
        key.input_sequence = 1;
        const std::string_view text = "{\"type\":\"release\"}";
        key.body.assign(text.begin(), text.end());
        it.relay.answer(key);
        it.run(100);
        check(it.attempt->transport()->phase() == TransportPhase::active, "a key changes nothing");
    }
}

// Screens change, permits come late or not at all, pictures take any time, and the viewer is sometimes slow.
void chaos() {
    int pictures = 0, switches = 0, confirmed = 0;
    for (unsigned seed = 1; seed <= 60; ++seed) {
        std::mt19937 random(seed);
        const auto roll = [&](unsigned sides) { return random() % sides; };
        World it;
        it.start();
        for (int turn = 0; turn < 800; ++turn) {
            if (!roll(40)) it.stage.front = static_cast<int>(1 + roll(11));
            if (!roll(6)) it.believed = it.stage.front;
            if (!roll(50)) it.talking = !it.talking;
            if (!roll(25)) it.stage.takes_ms = roll(150);
            if (!roll(30)) it.painting = !it.painting;
            if (it.talking && !roll(5)) it.permit(roll(120));
            it.turn(1 + roll(25));
            if (it.attempt->transport()->phase() != TransportPhase::active) break;
        }
        it.right_pictures();
        pictures += it.pictures;
        switches += static_cast<int>(it.viewer_generation);
        const bool alive = it.attempt->transport()->phase() == TransportPhase::active;
        if (alive) { it.stop(); it.turn(); }
        if (it.attempt->transport()->phase() == TransportPhase::stopping) confirmed += it.relay_stops() && it.agent.last(Op::ended)->confirmed;
        it.finish();
    }
    check(pictures > 500 && switches > 500 && confirmed > 20, "everything happened often: " + std::to_string(pictures) + ", " + std::to_string(switches) + ", " + std::to_string(confirmed));
}

} // namespace

int main() {
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) || !crypto::ready()) return 1;
    try {
        whole();
        permissions();
        helpers();
        stops();
        chaos();
        std::cout << "Frontera console attempt (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera console attempt (native) failed: " << error.what() << '\n';
        return 1;
    }
}
