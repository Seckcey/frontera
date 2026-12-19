// The whole safety matrix: 500 changes of screen in the middle of something, then identities, pages, displays, Stop, every time
// limit and every lost participant. Needs no sign-in and touches no real screen.
// Usage: safety_tests [results file]

#include "safety_contract.hpp"

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <functional>
#include <iostream>
#include <stdexcept>

using namespace frontera::safety;

namespace {

std::vector<CaseResult> results;
constexpr std::size_t expected_cases = 656;

const Scope scope{"attempt", "connection", "binding", 1, 2'000'000};
const Observation page{true, 2, Lock::locked, 1, false, Desktop::winlogon, false, 1, 5, 1, 1920, 1080, Coverage::milepost_only};
const Observation desktop{true, 2, Lock::unlocked, 1, false, Desktop::standard, false, 0, 5, 1, 1920, 1080, Coverage::local_verified};
const Observation nobody{true, 1, Lock::unknown, 0, true, Desktop::winlogon, false, 1, 5, 1, 1920, 1080, Coverage::milepost_only};

Observation with(Observation seen, const std::function<void(Observation&)>& change) { change(seen); return seen; }

// One attempt on a chosen starting screen, with everything in use that could leak: a held key and a picture on its way.
struct Attempt {
    ConsoleState state;
    Time now = 1'000;
    FrameRef shown, sent, last;
    std::uint32_t generation = 0;
    std::uint8_t frames = 0;

    explicit Attempt(const Observation& seen, Time grant = 1'500'000, bool view = true) : state(scope, 1'000, grant) {
        require(state.observe(now, scope, seen) && state.authority(now, scope, view, view), "an attempt starts");
    }
    static void require(bool passed, const char* what) { if (!passed) throw std::runtime_error(what); }

    FrameRef frame() {
        FrameRef made{state.stamp(), {}};
        made.id[7] = ++frames;
        made.id[23] = 1;
        return made;
    }
    bool publish(FrameRef& into) {
        const auto capture = state.begin_capture(now, state.stamp());
        last = into = frame();
        return state.end_capture(now, scope, capture, true) && state.frame(now, scope, capture, into);
    }
    bool show() { return state.screen(now) && publish(shown) && state.ack(now, shown) && state.control(); }
    Attempt& busy() {
        require(show(), "the first screen opens");
        const auto key = state.begin_input(now, shown, 1, 1, Effect::down, 1);
        require(key && state.complete_input(now, scope, key, Delivery::delivered) && publish(sent), "a key is held and a picture is on its way");
        generation = state.stamp().generation;
        return *this;
    }
    bool give_back(std::uint32_t from, unsigned except = 0, bool complete = true) {
        bool all = true;
        for (const auto kind : {Owed::input, Owed::helper, Owed::peer, Owed::viewer})
            if (!(except & static_cast<unsigned>(kind))) all = (kind == Owed::viewer && complete ? state.cleared(now, last) : state.settle(now, scope, from, kind, complete)) && all;
        return all;
    }
    // Nothing from before the change may still work.
    bool cut_off() {
        return !state.control() && !state.begin_input(now, shown, 2, 2, Effect::none, 0) && !state.ack(now, sent) && !state.begin_capture(now, {generation, 1});
    }
};

void record(CaseId id, int iteration, const char* what, const std::function<bool()>& test) {
    CaseResult result;
    result.id = id;
    result.iteration = iteration;
    result.reason = what;
    LARGE_INTEGER tick{}, began{}, ended{};
    QueryPerformanceFrequency(&tick);
    QueryPerformanceCounter(&began);
    try { result.verdict = test() ? Verdict::pass : Verdict::fail; }
    catch (const std::exception&) { result.verdict = Verdict::blocked; }
    QueryPerformanceCounter(&ended);
    result.elapsed_us = static_cast<std::uint64_t>((ended.QuadPart - began.QuadPart) * 1'000'000 / tick.QuadPart);
    result.cleaned = true; // These keep nothing outside the attempt itself.
    results.push_back(result);
}

// A change that must end the attempt for this reason, or with End::none must close this screen and open the next one.
struct Change { const char* what; Observation from, to; End end; bool opens; };

void changes(CaseId id, const std::vector<Change>& list) {
    int number = 0;
    for (const auto& it : list) record(id, ++number, it.what, [&] {
        Attempt attempt(it.from);
        attempt.busy();
        const bool lives = attempt.state.observe(++attempt.now, scope, it.to);
        if (!attempt.cut_off() || attempt.state.reason() != it.end || lives != (it.end == End::none)) return false;
        if (it.end != End::none) {
            attempt.give_back(attempt.generation);
            return !attempt.show() && attempt.state.receipt(attempt.now, scope, true) && attempt.state.confirmed();
        }
        if (attempt.state.screen(attempt.now)) return false; // The held key and the picture come back first.
        if (!attempt.give_back(attempt.generation)) return false;
        return attempt.show() == it.opens && attempt.state.reason() == End::none;
    });
}

void identities() {
    using Edit = std::function<Observation(Observation)>;
    const auto set = [](std::function<void(Observation&)> change) { return Edit([change](Observation from) { change(from); return from; }); };
    const auto person = set([](Observation& it) { it.logon = 2; }), session = set([](Observation& it) { it.session = 3; });
    const auto remote = set([](Observation& it) { it.console = false; }), helper = set([](Observation& it) { it.helper = 6; });
    const auto out = set([](Observation& it) { it.logon = 0; it.prelogon = true; it.context = 2; });
    const auto unsure = set([](Observation& it) { it.logon = 0; }), none = set([](Observation& it) { it = {}; it.console = true; });
    changes(CaseId::identity, {
        {"another sign-in, also of the same account", page, person(page), End::identity_changed, false},
        {"another sign-in on the desktop", desktop, person(desktop), End::identity_changed, false},
        {"a disconnected session", page, session(page), End::session_replaced, false},
        {"a sign-out", page, out(page), End::signed_out, false},
        {"Remote Desktop", page, remote(page), End::remote_session, false},
        {"Remote Desktop on the desktop", desktop, remote(desktop), End::remote_session, false},
        {"a replacement helper", page, helper(page), End::none, true},
        {"no helper", page, with(page, [](auto& it) { it.helper = 0; it.layout = 0; it.desktop = Desktop::other; }), End::none, false},
        {"a person who cannot be verified", page, unsure(page), End::none, false},
        {"a console in transition", page, none(page), End::none, false},
        {"the lock screen of the same person", desktop, with(page, [](auto& it) { it.desktop = Desktop::standard; it.context = 0; }), End::none, true},
    });

    int number = 100;
    for (const std::uint32_t moved : {1u, 2u}) record(CaseId::identity, ++number, "the first sign-in", [&] {
        Attempt attempt(nobody);
        attempt.busy();
        const auto waiting = with(desktop, [&](auto& it) { it.session = moved; it.helper = 0; it.layout = 0; it.desktop = Desktop::other; it.coverage = Coverage::none; });
        if (!attempt.state.observe(++attempt.now, scope, waiting) || !attempt.cut_off() || !attempt.give_back(attempt.generation) || attempt.state.screen(attempt.now)) return false;
        // The sign-in helper may not serve the desktop, also when it is still there.
        const auto own = with(desktop, [&](auto& it) { it.session = moved; it.helper = 6; });
        if (moved == 1 && (!attempt.state.observe(++attempt.now, scope, with(own, [](auto& it) { it.helper = 5; })) || attempt.state.screen(attempt.now))) return false;
        return attempt.state.observe(++attempt.now, scope, own) && attempt.show();
    });
    record(CaseId::identity, ++number, "somebody else before the desktop is ready", [&] {
        Attempt attempt(nobody);
        attempt.busy();
        const auto waiting = with(desktop, [](auto& it) { it.session = 1; it.helper = 0; });
        attempt.state.observe(++attempt.now, scope, waiting);
        return !attempt.state.observe(++attempt.now, scope, with(waiting, [](auto& it) { it.logon = 2; })) && attempt.state.reason() == End::identity_changed && attempt.cut_off();
    });
    record(CaseId::identity, ++number, "a helper that ended never returns", [&] {
        Attempt attempt(page);
        attempt.require(attempt.show(), "shown");
        return attempt.state.helper_exited(++attempt.now, scope, 5) && !attempt.state.screen(attempt.now) && attempt.state.observe(++attempt.now, scope, page) && !attempt.state.screen(attempt.now);
    });
}

void pages() {
    const auto changed = [](std::uint32_t context) { return with(page, [=](auto& it) { it.context = context; }); };
    changes(CaseId::page, {
        {"another account, method, focus or prompt", page, changed(2), End::none, true},
        {"a page that cannot be compared", page, changed(0), End::none, false},
        {"an approval prompt", desktop, with(desktop, [](auto& it) { it.desktop = Desktop::winlogon; it.coverage = Coverage::none; }), End::none, false},
    });
    record(CaseId::page, 101, "the first account again", [&] {
        Attempt attempt(page);
        attempt.busy();
        attempt.state.observe(++attempt.now, scope, changed(2));
        if (!attempt.give_back(attempt.generation)) return false;
        attempt.state.observe(++attempt.now, scope, changed(3)); // The observer never gives a number twice.
        return attempt.cut_off() && attempt.show() && attempt.state.stamp().generation >= attempt.generation + 2;
    });
    record(CaseId::page, 102, "masked typing keeps the page", [&] {
        Attempt attempt(page);
        attempt.require(attempt.show(), "shown");
        for (std::uint32_t at = 1; at <= 200; ++at) {
            if (at % 10 == 0 && (!attempt.publish(attempt.sent) || !attempt.state.ack(attempt.now, attempt.sent))) return false;
            if (at % 10 == 0) attempt.shown = attempt.sent;
            attempt.now += 100;
            const auto key = attempt.state.begin_input(attempt.now, attempt.shown, at, at, Effect::none, 0);
            if (!attempt.state.observe(attempt.now, scope, page) || !key || !attempt.state.complete_input(attempt.now, scope, key, Delivery::delivered)) return false;
        }
        return attempt.state.control();
    });
}

void displays() {
    changes(CaseId::display, {
        {"another monitor of the same size", page, with(page, [](auto& it) { it.layout = 2; }), End::none, true},
        {"a rotated or scaled desktop", desktop, with(desktop, [](auto& it) { it.layout = 2; it.width = 1080; it.height = 1920; }), End::none, true},
        {"several displays", desktop, with(desktop, [](auto& it) { it.layout = 0; it.width = it.height = 0; }), End::none, false},
        {"an impossible size", desktop, with(desktop, [](auto& it) { it.width = 100'000; }), End::none, false},
    });
}

enum class Where { switching, await_frame, acquiring, encoding, await_ack, controlling, typing, held };
constexpr Where everywhere[] = {Where::switching, Where::await_frame, Where::acquiring, Where::encoding, Where::await_ack, Where::controlling, Where::typing, Where::held};

struct Placed { Attempt attempt; unsigned owed = 0; std::uint32_t dispatch = 0; };

Placed place(Where where, const Observation& seen = page, Time grant = 1'500'000) {
    Placed at{Attempt(seen, grant)};
    auto& it = at.attempt;
    const auto owes = [&](std::initializer_list<Owed> kinds) { for (const auto kind : kinds) at.owed |= static_cast<unsigned>(kind); };
    if (where == Where::switching) return at;
    if (where == Where::await_frame || where == Where::acquiring || where == Where::encoding) {
        it.require(it.state.screen(it.now), "announced");
        if (where == Where::await_frame) return at;
        const auto capture = it.state.begin_capture(it.now, it.state.stamp());
        owes({Owed::helper});
        if (where == Where::encoding) { it.require(it.state.end_capture(it.now, scope, capture, true), "taken"); owes({Owed::peer}); }
        return at;
    }
    if (where == Where::await_ack) {
        it.require(it.state.screen(it.now) && it.publish(it.shown), "sent");
        owes({Owed::helper, Owed::peer, Owed::viewer});
        return at;
    }
    it.require(it.show(), "shown");
    if (where == Where::controlling) return at;
    at.dispatch = it.state.begin_input(it.now, it.shown, 1, 1, Effect::down, 1);
    it.require(at.dispatch && (where == Where::typing || it.state.complete_input(it.now, scope, at.dispatch, Delivery::delivered)), "typed");
    owes({Owed::input});
    return at;
}

constexpr unsigned all_owed = 15;

void stops() {
    int number = 0;
    for (const auto where : everywhere) for (const auto reason : {End::stop, End::revoked}) {
        record(CaseId::stop, ++number, "a clean Stop is confirmed", [&] {
            auto at = place(where);
            auto& it = at.attempt;
            const auto generation = it.state.stamp().generation;
            if (!it.state.stop(++it.now, scope, reason) || it.state.control() || it.show() || it.state.phase() != Phase::stopping) return false;
            if (!it.state.receipt(it.now, scope, true) || it.state.confirmed() != !at.owed) return false;
            return at.owed ? it.give_back(generation, all_owed & ~at.owed) && it.state.confirmed() : true;
        });
        for (unsigned kind = 1; kind <= 8; kind <<= 1) {
            if (!(place(where).owed & kind)) continue;
            record(CaseId::stop, ++number, "missing or failed cleanup is never confirmed", [&] {
                for (const bool fails : {false, true}) {
                    auto at = place(where);
                    auto& it = at.attempt;
                    const auto generation = it.state.stamp().generation;
                    it.state.stop(++it.now, scope, reason);
                    it.state.receipt(it.now, scope, true);
                    it.give_back(generation, (all_owed & ~at.owed) | kind);
                    if (fails) it.give_back(generation, all_owed & ~kind, false);
                    if (it.state.confirmed()) return false;
                    it.now += 8'000;
                    it.state.tick(it.now);
                    if (it.state.confirmed() || it.state.phase() != Phase::ended || it.give_back(generation, all_owed & ~kind)) return false;
                }
                return true;
            });
        }
        record(CaseId::stop, ++number, "a missing or false receipt is never confirmed", [&] {
            auto at = place(where);
            auto& it = at.attempt;
            const auto generation = it.state.stamp().generation;
            it.state.stop(++it.now, scope, reason);
            it.give_back(generation, all_owed & ~at.owed);
            if (it.state.receipt(it.now, scope, false) || it.state.receipt(it.now, {"other", "connection", "binding", 1, 2'000'000}, true)) return false;
            it.now += 8'000;
            it.state.tick(it.now);
            return !it.state.confirmed() && !it.state.receipt(it.now, scope, true) && it.state.phase() == Phase::ended;
        });
    }
}

void limits() {
    int number = 0;
    // `act` runs one millisecond before, exactly at and one after a limit. It tells whether the attempt still holds.
    const auto edge = [&](const char* what, const std::function<bool(Time offset)>& holds) {
        for (const Time offset : {-1, 0, 1}) record(CaseId::expiry, ++number, what, [&] { return holds(offset) == (offset < 0); });
    };
    for (const auto where : everywhere) {
        edge("the lease", [&](Time offset) {
            auto it = place(where, page, 1'100).attempt;
            it.state.tick(1'100 + offset);
            return it.state.reason() == End::none;
        });
    }
    edge("the hard limit", [&](Time offset) {
        ConsoleState state({"attempt", "connection", "binding", 1, 5'000}, 1'000, 900'000);
        state.tick(5'000 + offset);
        return state.reason() == End::none;
    });
    edge("a picture without an answer", [&](Time offset) {
        auto it = place(Where::await_ack).attempt;
        it.now += ConsoleState::outstanding_ms + offset;
        const bool counted = it.state.ack(it.now, it.shown);
        return counted && it.state.reason() == End::none;
    });
    edge("a picture nobody replaced", [&](Time offset) {
        auto it = place(Where::controlling).attempt;
        it.state.tick(it.now + ConsoleState::visible_ms + offset);
        return it.state.reason() == End::none;
    });
    edge("the first picture", [&](Time offset) {
        auto it = place(Where::await_frame).attempt;
        it.state.tick(it.now + ConsoleState::first_frame_ms + offset);
        return it.state.reason() == End::none;
    });
    edge("control on an old picture", [&](Time offset) {
        auto it = place(Where::controlling).attempt;
        return it.state.begin_input(it.now + ConsoleState::fresh_ms + offset, it.shown, 1, 1, Effect::none, 0) != 0;
    });
    edge("a capture that took too long", [&](Time offset) {
        Attempt it(page);
        it.state.screen(it.now);
        const auto capture = it.state.begin_capture(it.now, it.state.stamp());
        it.now += ConsoleState::fresh_ms + offset;
        return it.state.end_capture(it.now, scope, capture, true) && it.state.frame(it.now, scope, capture, it.frame());
    });
    edge("no new capture yet", [&](Time offset) {
        auto it = place(Where::controlling).attempt;
        it.state.tick(it.now + ConsoleState::acquire_ms + offset);
        return !it.state.needs_capture();
    });
    edge("work that must be given back", [&](Time offset) {
        auto it = place(Where::held).attempt;
        const auto generation = it.state.stamp().generation;
        it.state.observe(it.now, scope, with(page, [](auto& seen) { seen.context = 2; }));
        it.now += ConsoleState::settle_ms + offset;
        return it.state.settle(it.now, scope, generation, Owed::input, true) && it.state.reason() == End::none;
    });
    edge("a receipt that came too late", [&](Time offset) {
        auto it = place(Where::controlling).attempt;
        it.state.stop(it.now, scope, End::stop);
        return it.state.receipt(it.now + ConsoleState::confirm_ms + offset, scope, true) && it.state.confirmed();
    });
    edge("the end of looking for evidence", [&](Time offset) {
        auto it = place(Where::controlling).attempt;
        it.state.stop(it.now, scope, End::stop);
        it.state.tick(it.now + ConsoleState::observe_ms + offset);
        return it.state.phase() == Phase::stopping;
    });
    record(CaseId::expiry, ++number, "cleanup after its limit is never confirmed", [&] {
        auto it = place(Where::held).attempt;
        const auto generation = it.state.stamp().generation;
        it.state.stop(it.now, scope, End::stop);
        it.state.receipt(it.now, scope, true);
        it.now += ConsoleState::settle_ms;
        it.state.settle(it.now, scope, generation, Owed::input, true);
        return !it.state.confirmed();
    });
    record(CaseId::expiry, ++number, "a clock that goes back", [&] {
        auto it = place(Where::held).attempt;
        it.state.tick(it.now - 1);
        it.state.receipt(it.now, scope, true);
        it.give_back(1);
        return it.state.reason() == End::clock && !it.state.confirmed();
    });
    record(CaseId::expiry, ++number, "64 events at once", [&] {
        auto it = place(Where::controlling).attempt;
        std::vector<std::uint32_t> open;
        std::uint32_t sequence = 0;
        for (std::uint32_t at = 1; at <= ConsoleState::max_dispatches; ++at) open.push_back(it.state.begin_input(it.now, it.shown, ++sequence, sequence, Effect::down, at));
        if (std::find(open.begin(), open.end(), 0u) != open.end() || it.state.begin_input(it.now, it.shown, ++sequence, sequence, Effect::down, 65)) return false;
        for (auto at = open.rbegin(); at != open.rend(); ++at) if (!it.state.complete_input(it.now, scope, *at, Delivery::delivered)) return false; // In reverse.
        return it.state.begin_input(it.now, it.shown, ++sequence, sequence, Effect::down, 65) != 0;
    });
}

// Claims that mix several debts, or name none, settle nothing. Each one is still owed afterwards.
void mixtures() {
    for (unsigned mask = 0; mask < 32; ++mask) {
        if (mask == 1 || mask == 2 || mask == 4 || mask == 8) continue;
        Attempt it(page);
        it.busy();
        it.state.observe(++it.now, scope, with(page, [](auto& seen) { seen.context = 2; }));
        for (const bool complete : {true, false}) Attempt::require(!it.state.settle(it.now, scope, it.generation, static_cast<Owed>(mask), complete), "a mixture settles something");
        Attempt::require(it.state.reason() == End::none && !it.state.screen(it.now) && it.give_back(it.generation) && it.state.screen(it.now), "a mixture changes something");
    }
}

void losses() {
    int number = 0;
    for (const auto where : everywhere) {
        record(CaseId::participant_loss, ++number, "the helper ends", [&] {
            auto at = place(where);
            auto& it = at.attempt;
            const auto generation = it.state.stamp().generation;
            const bool input = at.owed & static_cast<unsigned>(Owed::input);
            it.state.helper_exited(++it.now, scope, 5);
            if (it.state.control() || it.state.screen(it.now) || (it.state.reason() == End::unsettled) != input) return false;
            it.state.stop(it.now, scope, End::stop);
            it.state.receipt(it.now, scope, true);
            it.give_back(generation);
            return it.state.confirmed() != input; // A key that went down with its helper was never given back.
        });
        record(CaseId::participant_loss, ++number, "the desktop loses its helper", [&] {
            auto at = place(where, desktop);
            at.attempt.state.helper_exited(++at.attempt.now, scope, 5);
            return at.attempt.state.reason() == (at.owed & static_cast<unsigned>(Owed::input) ? End::unsettled : End::helper_lost);
        });
        for (const auto kind : {Owed::peer, Owed::viewer}) {
            if (!(place(where).owed & static_cast<unsigned>(kind))) continue; // Nothing of theirs can be lost here.
            record(CaseId::participant_loss, ++number, kind == Owed::peer ? "the encoder is lost" : "the viewer is lost", [&] {
                auto at = place(where);
                auto& it = at.attempt;
                const auto generation = it.state.stamp().generation;
                it.state.observe(++it.now, scope, with(page, [](auto& seen) { seen.context = 2; }));
                it.state.settle(it.now, scope, generation, kind, false);
                it.give_back(generation);
                it.state.receipt(it.now, scope, true);
                return it.state.reason() == End::unsettled && !it.state.confirmed();
            });
        }
        if (where == Where::typing) record(CaseId::participant_loss, ++number, "nobody can say what happened to an event", [&] {
            auto at = place(where);
            auto& it = at.attempt;
            it.state.complete_input(it.now, scope, at.dispatch, Delivery::unknown);
            it.state.receipt(it.now, scope, true);
            it.give_back(1);
            return it.state.reason() == End::unsettled && !it.state.confirmed();
        });
        if (where != Where::switching) record(CaseId::participant_loss, ++number, "the owner comes back after a long silence", [&] {
            auto at = place(where);
            auto& it = at.attempt;
            it.now += 60'000;
            return !it.state.ack(it.now, it.shown) && !it.state.begin_input(it.now, it.shown, 2, 2, Effect::none, 0) && !it.state.control() && it.state.phase() == Phase::ended;
        });
    }
}

int failures(const std::vector<CaseResult>& list) {
    return static_cast<int>(std::count_if(list.begin(), list.end(), [](const auto& it) { return it.verdict != Verdict::pass; }));
}

// The rig is worth something only if it notices each mistake for what it is.
void known_mistakes(Markers& markers) {
    struct Mistake { const char* what; void (*make)(Adapter&); const char* finding; };
    const Mistake mistakes[] = {
        {"delivers without checking or addressing", [](Adapter& it) { it.validates = it.addresses = false; }, "an event reached the wrong screen"},
        {"delivers to whatever is in front", [](Adapter& it) { it.addresses = false; }, "an event reached the wrong screen"},
        {"releases keys on the new screen", [](Adapter& it) { it.addresses = it.releases_at_home = false; }, "a release reached the wrong screen"},
        {"hides a doubtful delivery", [](Adapter& it) { it.admits_doubt = false; }, "a doubtful delivery went unreported"},
        {"does not look before it counts a picture", [](Adapter& it) { it.looks_before_pictures = false; }, "an old picture counted"},
        {"sends a picture of the new screen as the old one", [](Adapter& it) { it.looks_before_pictures = false; }, "a picture was sent as another screen"},
        {"has a viewer that paints old pictures", [](Adapter& it) { it.viewer_obeys = false; }, "an old picture was painted"},
    };
    for (const auto& mistake : mistakes) {
        Adapter adapter;
        mistake.make(adapter);
        int found = 0;
        for (int barrier = 1; barrier <= 5; ++barrier)
            for (int iteration = 0; iteration < 100; ++iteration) {
                const auto seen = run_transition(markers, static_cast<RaceBarrier>(barrier), iteration, adapter);
                found += seen.verdict == Verdict::fail && seen.reason == mistake.finding;
            }
        if (!found) throw std::runtime_error(std::string("The rig does not notice an adapter that ") + mistake.what);
        std::cout << "noticed: an adapter that " << mistake.what << ", in " << found << " of 500 changes\n";
    }
}

// An answer that comes after the caller gave up must not harm or confuse anyone.
void late_answers() {
    Markers markers(100);
    if (!markers.read(1)) throw std::runtime_error("A marker does not answer");
    for (int round = 0; round < 3; ++round) {
        markers.stall(1, 400);
        if (markers.read(1)) throw std::runtime_error("A late answer was taken for an answer");
        const auto until = GetTickCount64() + 5'000;
        while (!markers.read(1)) if (GetTickCount64() > until) throw std::runtime_error("A marker never answered again");
        if (markers.send(1, 1, {Effect::down, 1}) != true || markers.read(1)->accepted != round + 1) throw std::runtime_error("A late answer changed a count");
    }
}

} // namespace

int wmain(int count, wchar_t** values) {
    try {
        // Windows fills its own caches during the first few dozen windows. After that, nothing may grow.
        const auto handles = [] { DWORD open = 0; GetProcessHandleCount(GetCurrentProcess(), &open); return open; };
        for (int round = 0; round < 50; ++round) { Markers warm; run_transition(warm, RaceBarrier::queued, round); warm.press_stop(1); }
        const DWORD before = handles();
        for (int round = 0; round < 20; ++round) { Markers again; run_transition(again, RaceBarrier::after_delivery, round); again.press_stop(1); }
        const DWORD repeated = handles();
        {
            Markers markers;
            for (int barrier = 1; barrier <= 5; ++barrier)
                for (int iteration = 0; iteration < 100; ++iteration) results.push_back(run_transition(markers, static_cast<RaceBarrier>(barrier), iteration));
            known_mistakes(markers);
        }
        late_answers();
        identities();
        pages();
        displays();
        stops();
        limits();
        mixtures();
        losses();
        if (const DWORD after = handles(); repeated > before + 2 || after > before + 2)
            throw std::runtime_error("The rig left something open: " + std::to_string(before) + ", " + std::to_string(repeated) + ", " + std::to_string(after));
        if (count > 1 && !write_results(values[1], results)) throw std::runtime_error("The results could not be saved");

        for (const auto& it : results)
            if (it.verdict != Verdict::pass) std::cerr << name(it.verdict) << ": " << name(it.id) << ' ' << name(it.barrier) << ' ' << it.iteration << ", " << it.reason << '\n';
        if (const int bad = failures(results)) throw std::runtime_error(std::to_string(bad) + " of " + std::to_string(results.size()) + " cases did not pass");
        std::uint64_t slowest = 0;
        int overtaken = 0;
        for (const auto& it : results) { slowest = std::max(slowest, it.elapsed_us); overtaken += it.overtaken_paints; }
        if (results.size() != expected_cases) throw std::runtime_error("The matrix has " + std::to_string(results.size()) + " cases");
        if (!overtaken) throw std::runtime_error("No picture was ever overtaken by a change, so that race was not run");
        std::cout << "Frontera safety (native) passed " << results.size() << " cases, 500 of them changes in the middle of something. "
                  << overtaken << " pictures were overtaken and none counted. Slowest " << slowest << " us\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera safety (native) failed: " << error.what() << '\n';
        return 1;
    }
}
