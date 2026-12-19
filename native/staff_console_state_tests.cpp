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

bool apply(ConsoleState& state, Time now, std::istringstream& words) {
    std::string event;
    words >> event;
    if (event == "observe") {
        Observation seen;
        std::string lock, desktop, coverage;
        words >> seen.console >> seen.session >> lock >> seen.logon >> seen.prelogon >> desktop >> seen.uac >> seen.context >>
            seen.helper >> seen.width >> seen.height >> coverage;
        seen.lock = named(locks, lock);
        seen.desktop = named(desktops, desktop);
        seen.coverage = named(coverages, coverage);
        return state.observe(now, seen);
    }
    if (event == "screen") return state.screen(now);
    if (event == "tick") { state.tick(now); return true; }
    if (event == "stop") {
        std::string reason;
        words >> reason;
        return state.stop(now, named(ends, reason));
    }
    if (event == "input") {
        std::uint32_t generation = 0, mapping = 0, sequence = 0, elapsed = 0, code = 0;
        std::uint64_t frame = 0;
        std::string effect;
        words >> generation >> mapping >> frame >> sequence >> elapsed >> effect >> code;
        return state.input(now, generation, mapping, frame, sequence, elapsed, named(effects, effect), code);
    }
    std::uint64_t first = 0, second = 0, third = 0;
    words >> first;
    if (event == "grant") return state.grant(now, static_cast<Time>(first));
    if (event == "authority") return state.authority(now, first != 0);
    if (event == "receipt") return state.receipt(now, first != 0);
    if (event == "helper_lost") return state.helper_lost(now, static_cast<std::uint32_t>(first));
    words >> second;
    if (event == "frame") return state.frame(now, first, second != 0);
    if (event == "settle") return state.settle(now, static_cast<std::uint32_t>(first), second != 0);
    words >> third;
    if (event == "ack") return state.ack(now, static_cast<std::uint32_t>(first), static_cast<std::uint32_t>(second), third);
    throw std::runtime_error("Unknown event in the shared cases: " + event);
}

void quiet_screen() {
    constexpr Time three_minutes = 180'000;
    ConsoleState state(0, three_minutes + 5'000, 3'000);
    check(state.observe(0, {.console = true, .session = 1, .lock = Lock::locked, .logon = 1, .desktop = Desktop::standard,
        .helper = 1, .width = 1280, .height = 800, .coverage = Coverage::milepost_only}) && state.screen(0), "a quiet lock screen opens");
    std::uint64_t pictures = 0;
    for (Time now = 100; now <= three_minutes; now += 100) {
        check(state.grant(now, now + 3'000), "the grant renews");
        if (!state.needs_frame()) continue;
        ++pictures;
        check(state.frame(now, pictures, true) && state.ack(now, 1, 1, pictures), "a genuine picture keeps it current");
    }
    check(state.phase() == Phase::controlling && state.generation() == 1 && pictures >= 85 && pictures <= 91,
          "three quiet minutes stay on one screen with about one picture every two seconds");
}

} // namespace

int main(int count, char** values) {
    return staff_console_cases::run(count, values, "Staff console state", [](const std::vector<std::string>& lines) {
        std::optional<ConsoleState> state;
        std::string trace;
        int traces = 0;
        for (const auto& line : lines) {
            std::istringstream words(line);
            if (line.starts_with("message ")) continue;
            if (line.starts_with("trace ")) {
                std::string type;
                Time start = 0, hard = 0, grant = 0;
                std::uint32_t generation = 0, mapping = 0;
                words >> type >> trace >> start >> hard >> grant >> generation >> mapping;
                state.emplace(start, hard, grant, generation, mapping);
                ++traces;
                continue;
            }
            const auto split = line.find(" => ");
            check(state && split != std::string::npos, "a case line belongs to a trace");
            std::istringstream event(line.substr(0, split)), expected(line.substr(split + 4));
            Time now = 0;
            event >> now;
            const bool accepted = apply(*state, now, event);
            std::string verdict, phase, reason;
            bool control = false, confirmed = false;
            std::uint32_t generation = 0, mapping = 0;
            expected >> verdict >> phase >> control >> generation >> mapping >> reason >> confirmed;
            check(!expected.fail() && accepted == (verdict == "ok") && state->phase() == named(phases, phase) && state->control() == control &&
                  state->generation() == generation && state->mapping() == mapping && state->reason() == named(ends, reason) &&
                  state->confirmed() == confirmed, trace + ": " + line);
        }
        check(traces >= 48, "the shared traces were read");
        quiet_screen();
    });
}
