#include "staff_console_cases.hpp"
#include "staff_console_state.hpp"

#include <functional>
#include <map>

using namespace frontera::staff_console;
using staff_console_cases::check;

namespace {

template <typename Value>
Value named(const std::map<std::string, Value>& names, const std::string& name) {
    const auto found = names.find(name);
    if (found == names.end()) throw std::runtime_error("Unknown word in the shared cases: " + name);
    return found->second;
}

const std::map<std::string, Phase> phases{{"switching", Phase::switching}, {"await_frame", Phase::await_frame},
    {"await_ack", Phase::await_ack}, {"controlling", Phase::controlling}, {"stopping", Phase::stopping}, {"ended", Phase::ended}};
const std::map<std::string, End> ends{{"none", End::none}, {"stop", End::stop}, {"revoked", End::revoked}, {"expired", End::expired},
    {"clock", End::clock}, {"exhausted", End::exhausted}, {"unsettled", End::unsettled}, {"frame_timeout", End::frame_timeout},
    {"picture_stale", End::picture_stale}, {"first_frame", End::first_frame}, {"panel_lost", End::panel_lost},
    {"helper_lost", End::helper_lost}, {"remote_session", End::remote_session}, {"session_replaced", End::session_replaced},
    {"identity_changed", End::identity_changed}, {"signed_out", End::signed_out}};
const std::map<std::string, Lock> locks{{"unknown", Lock::unknown}, {"locked", Lock::locked}, {"unlocked", Lock::unlocked}};
const std::map<std::string, Desktop> desktops{{"other", Desktop::other}, {"default", Desktop::standard}, {"winlogon", Desktop::winlogon}};
const std::map<std::string, Coverage> coverages{{"none", Coverage::none}, {"local", Coverage::local_verified}, {"milepost", Coverage::milepost_only}};
const std::map<std::string, Effect> effects{{"none", Effect::none}, {"down", Effect::down}, {"up", Effect::up}, {"release", Effect::release}};
const std::map<std::string, Delivery> deliveries{{"delivered", Delivery::delivered}, {"refused", Delivery::refused}, {"unknown", Delivery::unknown}};
const std::map<std::string, Owed> debts{{"input", Owed::input}, {"helper", Owed::helper}, {"peer", Owed::peer}, {"viewer", Owed::viewer}};

Scope scope_until(Time hard) { return {"attempt-a", "connection-a", "binding-a", 7, hard}; }

// A picture in the cases is "<generation> <mapping> <sequence> <nonce byte>".
FrameRef picture(std::istringstream& words) {
    FrameRef frame;
    std::uint64_t sequence = 0;
    unsigned nonce = 0;
    words >> frame.stamp.generation >> frame.stamp.mapping >> sequence >> nonce;
    for (int at = 7; at >= 0; --at, sequence >>= 8) frame.id[static_cast<std::size_t>(at)] = static_cast<std::uint8_t>(sequence);
    frame.id[8] = static_cast<std::uint8_t>(nonce);
    return frame;
}

bool apply(ConsoleState& state, const Scope& own, Time now, std::istringstream& words) {
    std::string event;
    words >> event;
    Scope scope = own;
    if (event.starts_with("other:")) { // Genuine evidence, but for another attempt.
        scope.attempt = "attempt-b";
        event = event.substr(6);
    }
    if (event == "observe") {
        Observation seen;
        std::string lock, desktop, coverage;
        words >> seen.console >> seen.session >> lock >> seen.logon >> seen.prelogon >> desktop >> seen.uac >> seen.context >>
            seen.helper >> seen.layout >> seen.width >> seen.height >> coverage;
        seen.lock = named(locks, lock);
        seen.desktop = named(desktops, desktop);
        seen.coverage = named(coverages, coverage);
        return state.observe(now, scope, seen);
    }
    if (event == "screen") return state.screen(now);
    if (event == "tick") { state.tick(now); return true; }
    if (event == "wants_capture") { state.tick(now); return state.needs_capture(); }
    if (event == "stop") {
        std::string reason;
        words >> reason;
        return state.stop(now, scope, named(ends, reason));
    }
    if (event == "frame") {
        std::uint32_t capture = 0;
        words >> capture;
        return state.frame(now, scope, capture, picture(words));
    }
    if (event == "ack") return state.ack(now, picture(words));
    if (event == "cleared") return state.cleared(now, picture(words));
    if (event == "input") {
        const auto frame = picture(words);
        std::uint32_t sequence = 0, elapsed = 0, slot = 0;
        std::string effect;
        words >> sequence >> elapsed >> effect >> slot;
        return state.begin_input(now, frame, sequence, elapsed, named(effects, effect), slot) != 0;
    }
    std::uint64_t number = 0;
    words >> number;
    if (event == "grant") return state.grant(now, scope, static_cast<Time>(number));
    if (event == "receipt") return state.receipt(now, scope, number != 0);
    const auto first = static_cast<std::uint32_t>(number);
    if (event == "helper_exited") return state.helper_exited(now, scope, first);
    if (event == "done") {
        std::string delivery;
        words >> delivery;
        return state.complete_input(now, scope, first, named(deliveries, delivery));
    }
    if (event == "settle") {
        std::string kind;
        bool complete = false;
        words >> kind >> complete;
        return state.settle(now, scope, first, named(debts, kind), complete);
    }
    if (event == "returned") return state.return_capture(now, scope, first);
    std::uint32_t second = 0;
    words >> second;
    if (event == "authority") return state.authority(now, scope, first != 0, second != 0);
    if (event == "captured") return state.end_capture(now, scope, first, second != 0);
    if (event == "capture") return state.begin_capture(now, {first, second}) != 0;
    throw std::runtime_error("Unknown event in the shared cases: " + event);
}

FrameRef numbered(Stamp stamp, std::uint64_t sequence) {
    FrameRef frame{stamp, {}};
    for (int at = 7; at >= 0; --at, sequence >>= 8) frame.id[static_cast<std::size_t>(at)] = static_cast<std::uint8_t>(sequence);
    frame.id[8] = 1;
    return frame;
}

Observation lock_screen() {
    return {.console = true, .session = 1, .lock = Lock::locked, .logon = 1, .desktop = Desktop::standard, .helper = 1, .layout = 1,
        .width = 1280, .height = 800, .coverage = Coverage::milepost_only};
}

void quiet_screen() {
    constexpr Time three_minutes = 180'000;
    const auto scope = scope_until(three_minutes + 5'000);
    ConsoleState state(scope, 0, 3'000);
    check(state.authority(0, scope, true, true) && state.observe(0, scope, lock_screen()) && state.screen(0), "a quiet lock screen opens");
    std::uint64_t pictures = 0, captures = 0;
    std::uint32_t capture = 0;
    for (Time now = 100; now <= three_minutes; now += 100) {
        check(state.grant(now, scope, now + 3'000), "the grant renews");
        if (state.needs_capture()) {
            if (capture) check(state.return_capture(now, scope, capture), "an unpublished capture is given back");
            ++captures;
            capture = state.begin_capture(now, state.stamp());
            check(capture && state.end_capture(now, scope, capture, true), "a genuine capture counts");
        }
        if (state.needs_frame() && capture) {
            const auto frame = numbered(state.stamp(), ++pictures);
            check(state.frame(now, scope, capture, frame) && state.ack(now, frame), "a genuine picture keeps it current");
            capture = 0;
        }
        check(state.control(), "control never lapses on a healthy quiet screen");
    }
    check(state.phase() == Phase::controlling && state.stamp().generation == 1 && pictures >= 170 && pictures <= 181 &&
          captures >= 170 && captures <= 181, "three quiet minutes stay on one screen, with a new picture every second");
}

// One screen with control, and its first picture painted.
struct Shown {
    Scope scope = scope_until(100'000);
    ConsoleState state{scope, 0, 100'000};
    FrameRef frame;
    std::uint32_t capture = 0;

    explicit Shown(bool control = true) {
        check(state.authority(0, scope, true, control) && state.observe(0, scope, lock_screen()) && state.screen(0), "a screen opens");
        picture(10, 1);
    }
    void picture(Time now, std::uint64_t sequence, bool painted = true) {
        capture = state.begin_capture(now, state.stamp());
        frame = numbered(state.stamp(), sequence);
        check(capture && state.end_capture(now, scope, capture, true) && state.frame(now, scope, capture, frame) && (!painted || state.ack(now, frame)), "a picture");
    }
};

// A silent line takes away typing and nothing else.
void silence_is_no_withdrawal() {
    Shown it;
    auto& state = it.state;
    const auto before = state.stamp();
    const auto first = state.begin_input(20, it.frame, 1, 1, Effect::down, 7);
    check(first && state.complete_input(21, it.scope, first, Delivery::delivered) && state.control(), "a key is held");
    state.suspend();
    check(!state.control() && state.showing() && state.phase() == Phase::controlling && state.stamp() == before && !state.owed(), "the screen and its numbers stay");
    const auto under_way = state.pass_input(Effect::down, 8);
    check(!state.begin_input(22, it.frame, 2, 2, Effect::up, 8) && under_way, "an event is refused, also when another one of the same key is under way");
    const auto passed = state.pass_input(Effect::up, 8);
    check(passed == under_way + 1 && state.complete_input(23, it.scope, under_way, Delivery::refused) && state.complete_input(23, it.scope, passed, Delivery::refused), "and still has a number for the helper");
    state.let_go();
    it.picture(30, 2);
    check(!state.control() && state.stamp() == before, "pictures go on, and typing does not come back with them");
    check(!state.begin_input(31, it.frame, 3, 3, Effect::none, 0), "nor with the next event");
    state.resume();
    check(state.control() && state.begin_input(32, it.frame, 4, 4, Effect::none, 0), "then the next number counts again, and none was lost");
    Shown gap;
    gap.state.suspend();
    check(!gap.state.begin_input(20, gap.frame, 2, 1, Effect::none, 0) && gap.state.stamp().generation == 2, "a number that is missing ends the screen, also in a silence");

    Shown unsent; // One that could not be given to the helper. The next one gets its number, also on another screen.
    const auto number = unsent.state.begin_input(20, unsent.frame, 1, 1, Effect::down, 7);
    unsent.state.input_not_sent(number);
    check(number && unsent.state.restart(21) && !unsent.state.owed() && unsent.state.screen(22), "what never left is owed by nobody");
    unsent.picture(23, 2);
    check(unsent.state.begin_input(24, unsent.frame, 1, 1, Effect::none, 0) == number, "and its number is free");
    const auto next = unsent.state.pass_input(Effect::none, 0);
    unsent.state.input_not_sent(number);
    check(next == number + 1 && unsent.state.pass_input(Effect::none, 0) == number + 2, "but never one that is followed by another");

    // What was let go of is owed by nobody when the screen changes.
    for (const bool let_go : {true, false}) {
        Shown held;
        const auto key = held.state.begin_input(20, held.frame, 1, 1, Effect::down, 7);
        held.state.complete_input(21, held.scope, key, Delivery::delivered);
        held.state.suspend();
        if (let_go) held.state.let_go();
        auto other = lock_screen();
        other.layout = 2;
        check(held.state.observe(30, held.scope, other) && held.state.owed() == (let_go ? 0u : static_cast<unsigned>(Owed::input)), "a key that was let go of is not owed any more");
        check(held.state.screen(31) == let_go, "so the next screen opens");
        if (let_go) { held.picture(32, 2); check(held.state.control(), "and a new screen begins without the silence"); }
    }
    // A key that went down and is up again, because its page has closed.
    Shown page;
    const auto tap = page.state.begin_input(20, page.frame, 1, 1, Effect::down, 7);
    check(page.state.complete_input(21, page.scope, tap, Delivery::delivered, false) && page.state.restart(22) && !page.state.owed(), "a key that is up again is not held");
}

void the_same_screen_again() {
    for (const bool control : {true, false}) {
        Shown it(control);
        it.picture(20, 2, false);
        check(it.state.restart(30) && it.state.stamp().generation == 2 && it.state.owed() == 14 && !it.state.screen(31), "a new beginning waits for what was on its way");
        check(it.state.settle(32, it.scope, 1, Owed::helper, true) && it.state.settle(32, it.scope, 1, Owed::peer, true) && it.state.cleared(33, it.frame) && it.state.screen(34), "then the same screen opens");
        it.picture(40, 3);
        check(it.state.control() == control, "with the permission that it had");
        check(!ConsoleState(it.scope, 0, 1'000).restart(0), "without a screen there is nothing to begin again");
    }
}

// Which debt has ended an attempt.
void what_was_not_paid() {
    const auto run = [](const std::function<void(Shown&)>& act) { Shown it; it.picture(20, 2, false); act(it); return it.state.unpaid(); };
    const auto pay = [](Shown& it, Owed kind) { check(it.state.settle(31, it.scope, 1, kind, true), "paid"); };
    check(run([&](Shown& it) { it.state.restart(30); pay(it, Owed::peer); it.state.tick(2'530); }) == static_cast<unsigned>(Owed::helper), "the helper's memory after two and a half seconds");
    check(run([&](Shown& it) { it.state.restart(30); pay(it, Owed::peer); pay(it, Owed::helper); it.state.tick(12'029); check(it.state.reason() == End::none, "the viewer has longer"); it.state.tick(12'030); }) == static_cast<unsigned>(Owed::viewer), "the viewer's receipt after twelve");
    check(run([&](Shown& it) { it.state.settle(30, it.scope, 1, Owed::peer, false); }) == 0, "nothing is owed while a screen is shown");
    check(run([&](Shown& it) { const auto key = it.state.pass_input(Effect::down, 1); it.state.complete_input(30, it.scope, key, Delivery::unknown); }) == static_cast<unsigned>(Owed::input), "a key that nobody can account for");
}

constexpr Time slow = timing::slow_ms, recovery = timing::recovery_ms;

void direct_routes() {
    Shown it;
    auto& state = it.state;
    const auto scope = it.scope;
    const auto stamp = state.stamp();
    state.route_open(12);
    const auto picture = [&](Time at, std::uint64_t n) {
        const auto capture = state.begin_capture(at, stamp);
        const auto frame = numbered(stamp, n);
        check(capture && state.end_capture(at, scope, capture, true) && state.publish_direct(at, scope, capture, frame), "independent capture");
        return frame;
    };
    const auto a = picture(20, 11);
    const auto lost = picture(120, 12);
    const auto b = picture(220, 13);
    check(state.painted_direct(221, a, false) && state.control(), "older receipt can precede the newest one");
    const auto key = state.begin_input(222, a, 1, 8, Effect::down, 7);
    check(key && state.complete_input(223, scope, key, Delivery::delivered), "drag begins on 11");
    check(state.painted_direct(224, b, false) && !state.painted_direct(225, lost, false), "paint 13 retires 12");
    check(!state.begin_input(226, a, 2, 9, Effect::none, 0), "no retargeting");
    state.route_freeze(true);
    check(!state.control() && !state.begin_capture(227, stamp), "barrier freezes capture and typing");
    check(!state.begin_input(228, b, 3, 10, Effect::up, 7), "a refused release is still counted");
    state.let_go();
    state.route_open(230);
    const auto c = picture(331, 14);
    check(state.painted_direct(332, c, false), "same screen after route change");
    check(!state.begin_input(333, c, 3, 10, Effect::none, 0), "no duplicate at Open");
    check(!state.begin_input(334, c, 4, 9, Effect::none, 0), "event time cannot go backwards");
    const auto next = state.begin_input(335, c, 5, 11, Effect::none, 0);
    check(next && state.complete_input(336, scope, next, Delivery::delivered), "same input counter across routes");
    check(!state.begin_input(337, c, 7, 13, Effect::none, 0) && state.stamp().generation != stamp.generation, "gap retires generation");
    for (const int age : {499,500}) {
        Shown t;
        t.state.route_open(11);
        const auto capture = t.state.begin_capture(12, t.state.stamp());
        check(capture && t.state.end_capture(13, t.scope, capture, true), "played capture");
        check(t.state.publish_direct(12+age, t.scope, capture, numbered(t.state.stamp(),2)) == (age<500), "exclusive publication cutoff");
    }
    Shown hidden;
    hidden.state.route_open(11);
    hidden.state.viewer_hidden(12, true);
    hidden.state.tick(13000);
    check(hidden.state.showing() && !hidden.state.control() && !hidden.state.begin_capture(13000, hidden.state.stamp()),
        "hidden viewer keeps grant without control or capture");
    hidden.state.viewer_hidden(13001, false);
    hidden.state.tick(25001);
    check(hidden.state.reason() == End::first_frame, "showing resumes the picture deadline");
    Shown expired;
    expired.state.route_open(11);
    expired.state.viewer_hidden(12, true);
    expired.state.tick(100000);
    check(expired.state.reason() == End::expired, "hidden viewer cannot extend grant");
    Shown stalled;
    stalled.state.route_open(11);
    stalled.state.tick(12011);
    check(stalled.state.reason() == End::first_frame, "first direct paint watchdog");
    Shown uncertain;
    const auto dispatch = uncertain.state.begin_input(20, uncertain.frame, 1, 1, Effect::down, 8);
    check(dispatch && !uncertain.state.complete_input(21, uncertain.scope, dispatch, Delivery::unknown) &&
        uncertain.state.lost() && !uncertain.state.control(), "uncertain drag cannot be replayed");
}

void silent_lines() {
    { // A resting desktop on a good line.
        LineWatch line;
        line.renewed(100);
        line.announced(100);
        for (Time at = 200; at < 60'000; at += 950) { // The host sends the next one a little before the second is over.
            line.published(at, at - 50);
            check(!line.suspend(at + 400), "a new picture every second is no silence");
            line.renewed(at + 390);
            check(!line.acknowledged(at + 400, true) && !line.suspended() && !line.hurries(), "and needs no hurry");
        }
    }
    for (const bool renewals : {true, false}) { // To the millisecond, whichever of the two stops first.
        LineWatch line;
        line.renewed(renewals ? 1'000 : 1'700);
        line.announced(1'000);
        line.published(1'100, 1'050);
        line.acknowledged(renewals ? 1'700 : 1'200, true);
        const Time last = renewals ? 1'000 : 1'200;
        check(line.silent_at() == last + slow && !line.suspend(last + slow - 1) && line.suspend(last + slow) && line.suspended() && !line.suspend(last + slow + 1), "the line is silent after a second and a half, once");
    }
    {
        LineWatch line;
        line.renewed(5'000);
        line.announced(5'000);
        check(!line.suspend(5'780) && !line.recovering(), "three missed renewals alone do not trim a desktop picture");
        line.renewed(6'300);
        check(line.hurries() && !line.suspend(6'300) && !line.recovering(), "a viewer gap gets quick follow-up pictures at the chosen quality");
        line.published(6'310, 6'301);
        line.acknowledged(6'320, true);
        check(line.hurries(), "one picture can have crossed the renewal");
        line.published(6'430, 6'402);
        line.acknowledged(6'450, true);
        check(!line.hurries() && !line.recovering(), "the ordinary pace returns after two receipts");
        line.tab_requested();
        line.published(6'550, 6'500);
        line.acknowledged(6'580, true);
        check(line.hurries() && !line.recovering(), "a declined move needs one full-quality picture after the one already in flight");
        line.published(6'650, 6'600);
        line.acknowledged(6'680, true);
        check(!line.hurries(), "an idle desktop can rest again");
    }
    {
        LineWatch line;
        line.renewed(1'000);
        line.announced(1'000);
        for (int i = 0; i < 20; ++i) {
            const Time sent = line.heard() + 10, received = sent + (i % 2 ? 310 : 290);
            line.published(sent, sent - 5);
            line.renewed(received);
            line.acknowledged(received, true);
            check(!line.hurries() && !line.recovering(), "alternating 290 and 310 ms receipts never trigger recovery");
        }
    }
    const auto fallen = [] { // The last acknowledgment came at 1,200. One picture is on its way since 1,300.
        LineWatch line;
        line.renewed(1'200);
        line.announced(1'000);
        line.published(1'100, 1'050);
        line.acknowledged(1'200, true);
        line.published(1'300, 1'250);
        check(line.suspend(2'700), "silent");
        return line;
    };
    { // The late picture proves nothing. The next one does, when everything about it is right.
        auto line = fallen();
        line.renewed(7'000);
        check(!line.acknowledged(7'000, true) && line.suspended() && line.heard() == 7'000, "a late answer alone brings nothing back");
        line.published(7'150, 7'000);
        check(line.acknowledged(7'200, true) && !line.suspended(), "the next picture does");
        check(line.silent_at() == 7'000 + slow, "and from then on the line is watched again");
        check(line.hurries(), "perhaps only the answer was late, and the viewer goes on waiting");
        line.published(7'300, 7'250);
        line.acknowledged(7'350, true);
        check(!line.hurries(), "so one more comes quickly");
    }
    struct Case { const char* what; Time begun, published, painted, renewed; bool let_go, good; };
    for (const auto& one : std::vector<Case>{
             {"a picture from before the answer came", 6'999, 7'100, 7'200, 7'000, true, false},
             {"one whose answer came in the last moment", 7'000, 7'100, 7'000 + recovery - 1, 7'000, true, true},
             {"one that had left in time, and was too long on its way", 7'000, 7'100, 7'000 + recovery, 7'000, true, false},
             {"something is still held", 7'010, 7'100, 7'200, 7'000, false, false},
             {"no renewal from the viewer", 7'010, 7'100, 7'200, 7'200 - slow, true, false},
             {"the last good moment of a renewal", 7'010, 7'100, 7'200, 7'201 - slow, true, true}}) {
        auto line = fallen();
        line.renewed(one.renewed);
        line.acknowledged(7'000, true);
        line.published(one.published, one.begun);
        check(line.acknowledged(one.painted, one.let_go) == one.good && line.suspended() != one.good, one.what);
        if (one.good) continue;
        line.renewed(one.painted + 10);
        line.published(one.painted + 100, one.painted + 20);
        check(line.acknowledged(one.painted + 150, true), "and the one after it makes up for that");
    }
    { // Nobody has looked at the clock in between. A renewal that comes after a gap does not hide it.
        LineWatch line;
        line.renewed(1'000);
        line.announced(1'000);
        line.published(2'000, 1'950);
        line.acknowledged(2'050, true);
        line.renewed(1'000 + slow);
        check(line.suspend(1'000 + slow + 1), "a gap between two renewals was a silence");
        LineWatch close;
        close.renewed(1'000);
        close.announced(1'000);
        close.renewed(999 + slow);
        check(!close.suspend(999 + slow) && close.silent_at() == 1'000 + slow, "one that is shorter was none");
    }
    { // The viewer can be waiting without anybody here knowing it. Then the next picture comes soon.
        LineWatch line;
        line.renewed(1'000);
        line.announced(1'000);
        line.published(1'100, 1'050);
        line.renewed(2'000);
        line.acknowledged(2'400, true);
        check(!line.suspended() && !line.hurries(), "a first picture in time");
        line.renewed(2'500);
        line.published(2'500, 2'450);
        line.acknowledged(2'600, true); // For the viewer up to 1,500 ms can lie between the two.
        check(!line.suspended() && line.hurries(), "perhaps it was too late for the viewer");
        line.published(2'700, 2'650);
        line.acknowledged(2'800, true);
        check(!line.hurries(), "a quick one is certain to bring it back");
    }
    { // How large the next picture may be depends on whether it only has to bring typing back, and on whether that has failed before.
        auto line = fallen();
        check(line.recovering() && !line.failed(), "silent, and nothing was tried yet");
        line.renewed(7'000);
        line.acknowledged(7'000, true);
        check(line.recovering() && !line.failed(), "the late picture was no try");
        line.published(7'100, 7'000);
        line.acknowledged(8'050, true);
        check(line.recovering() && line.failed(), "the next one was, and it was too slow");
        line.renewed(8'100);
        line.published(8'150, 8'060);
        check(line.acknowledged(8'600, true) && !line.suspended() && line.recovering() && line.failed(), "a smaller one brings the host back, and perhaps not the viewer");
        line.published(8'700, 8'650);
        line.acknowledged(9'000, true);
        check(!line.recovering() && !line.failed() && !line.hurries(), "until that is certain");
    }
    { // A picture takes more than half a second there and back. Two of those in a row are proof enough, and then they may be large again.
        auto line = fallen();
        line.renewed(7'000);
        line.acknowledged(7'000, true);
        line.published(7'050, 7'010);
        check(line.acknowledged(7'700, true) && line.recovering(), "one quick answer");
        line.renewed(8'000);
        line.published(7'750, 7'710);
        line.acknowledged(8'400, true);
        check(!line.recovering() && !line.hurries(), "and another one");
    }
    { // A line that takes a second for every picture is no silence, but a viewer that waits for a reason of its own would never come back
      // with such pictures. So after two in a row they are small, until two in a row were quick. On a line like that it goes on in turns.
        LineWatch line;
        line.renewed(1'000);
        line.announced(1'000);
        Time at = 1'000;
        const auto picture = [&](Time takes) { line.published(at + 50, at + 20); at += takes; line.renewed(at - 10); line.acknowledged(at, true); check(!line.suspended(), "and nothing is suspended for it"); return line.recovering(); };
        check(!picture(1'200) && !picture(1'200) && picture(1'200) && line.hurries() && !line.failed(), "two slow answers after the first one");
        check(picture(700) && !line.failed() && !picture(700) && !line.hurries(), "two quick ones end that");
        for (int round = 0; round < 10; ++round) check(!picture(1'200) && !picture(700) && !picture(700), "one slow picture alone is nothing");
        check(!picture(1'000) && picture(1'000) && picture(1'000) && line.failed(), "from exactly a second on, and one that fails makes the next one smaller");
        check(picture(999) && line.failed() && !picture(999) && !line.failed(), "just below it is quick");
        line = LineWatch();
        line.renewed(at);
        line.announced(at);
        check(!picture(1'200) && !picture(1'200), "another screen begins to count anew");
        line = LineWatch();
        at = 60'000;
        line.renewed(at);
        line.announced(at);
        check(!picture(300) && !picture(300), "a good line");
        line.renewed(60'600);
    }
    {
        LineWatch line;
        line.renewed(60'000);
        line.announced(60'000);
        line.published(60'050, 60'020);
        line.renewed(60'300);
        line.acknowledged(60'300, true);
        line.renewed(61'500); // One answer comes nearly as late as the viewer would wait.
        const Time last = line.heard();
        line.published(last + 50, last + 20);
        line.renewed(last + 1'400);
        line.acknowledged(last + 1'400, true);
        check(!line.suspended() && line.recovering(), "but then he may be waiting");
    }
    { // Another screen.
        auto line = fallen();
        line.left();
        check(!line.suspended() && !line.suspend(60'000) && !line.hurries(), "between screens nobody waits for a picture");
        line.renewed(60'000);
        line.announced(60'000);
        check(!line.suspend(60'000) && line.heard() == 60'000, "and a new one begins with its own time");
        LineWatch dead;
        dead.renewed(1'000);
        dead.announced(9'000);
        check(dead.suspend(9'000), "unless nothing comes from the viewer anyway");
    }
}

void every_scope_field_counts() {
    const auto own = scope_until(50'000);
    for (int field = 0; field < 5; ++field) {
        auto other = own;
        if (field == 0) other.attempt += "x";
        if (field == 1) other.connection += "x";
        if (field == 2) other.binding += "x";
        if (field == 3) ++other.enrollment;
        if (field == 4) ++other.hard_expiry;
        ConsoleState state(own, 0, 1'000);
        check(!state.authority(0, other, true, true) && !state.observe(0, other, lock_screen()) && !state.grant(0, other, 2'000) &&
              !state.helper_exited(0, other, 1) && !state.stop(0, other, End::stop) && state.phase() == Phase::switching,
              "evidence that differs in one scope field is refused");
        check(state.stop(0, own, End::stop) && !state.receipt(1, other, true) && state.receipt(1, own, true) && state.confirmed(),
              "only this attempt's receipt confirms it");
    }
}

} // namespace

int main(int count, char** values) {
    return staff_console_cases::run(count, values, "Staff console state", [](const std::vector<std::string>& lines) {
        std::optional<ConsoleState> state;
        Scope scope;
        std::string trace;
        int traces = 0;
        for (const auto& line : lines) {
            std::istringstream words(line);
            if (!staff_console_cases::of_trace(line)) continue;
            if (line.starts_with("trace ")) {
                std::string type;
                Time start = 0, hard = 0, grant = 0;
                Stamp first;
                words >> type >> trace >> start >> hard >> grant >> first.generation >> first.mapping;
                scope = scope_until(hard);
                state.emplace(scope, start, grant, first);
                ++traces;
                continue;
            }
            const auto split = line.find(" => ");
            check(state && split != std::string::npos, "a case line belongs to a trace");
            std::istringstream event(line.substr(0, split)), expected(line.substr(split + 4));
            Time now = 0;
            event >> now;
            const bool accepted = apply(*state, scope, now, event);
            std::string verdict, phase, reason;
            bool control = false, confirmed = false;
            Stamp stamp;
            expected >> verdict >> phase >> control >> stamp.generation >> stamp.mapping >> reason >> confirmed;
            check(!event.fail() && !expected.fail() && accepted == (verdict == "ok") && state->phase() == named(phases, phase) &&
                  state->control() == control && state->stamp() == stamp && state->reason() == named(ends, reason) &&
                  state->confirmed() == confirmed, trace + ": " + line);
        }
        check(traces >= 111, "the shared traces were read");
        quiet_screen();
        every_scope_field_counts();
        silence_is_no_withdrawal();
        the_same_screen_again();
        what_was_not_paid();
        direct_routes();
        silent_lines();
    });
}
