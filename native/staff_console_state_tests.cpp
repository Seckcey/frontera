#include "staff_console_cases.hpp"
#include "staff_console_state.hpp"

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
    check(state.phase() == Phase::controlling && state.stamp().generation == 1 && pictures >= 80 && pictures <= 91 &&
          captures >= 170 && captures <= 181, "three quiet minutes stay on one screen");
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
        check(traces >= 95, "the shared traces were read");
        quiet_screen();
        every_scope_field_counts();
    });
}
