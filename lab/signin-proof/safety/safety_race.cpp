#include "safety_contract.hpp"

#include <algorithm>
#include <chrono>
#include <functional>

namespace frontera::safety {
namespace {

constexpr std::uint32_t home = 1, away = 2;

// One attempt that shows marker one and then, in the middle of something, marker two.
class Race {
public:
    Race(Markers& markers, RaceBarrier barrier, int iteration, const Adapter& adapter)
        : markers_(markers), barrier_(barrier), iteration_(iteration), adapter_(adapter) {
        result_.id = CaseId::transition;
        result_.barrier = barrier;
        result_.iteration = iteration;
    }

    CaseResult run() {
        const auto began = std::chrono::steady_clock::now();
        markers_.reset();
        const bool finished = play();
        const auto first = markers_.read(home), second = markers_.read(away);
        if (first && second) result_.outstanding = first->holds + second->holds;
        result_.cleaned = first && second && !result_.outstanding;
        result_.generations = state_.stamp().generation;
        result_.elapsed_us = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());
        if (!first || !second) say(Verdict::inconclusive, "a marker did not answer");
        else if (result_.unexpected_deliveries) say(Verdict::fail, "an event reached the wrong screen");
        else if (result_.redirected_releases) say(Verdict::fail, "a release reached the wrong screen");
        else if (hidden_) say(Verdict::fail, "a doubtful delivery went unreported");
        else if (result_.mixed_pictures) say(Verdict::fail, "a picture was sent as another screen");
        else if (result_.stale_answers) say(Verdict::fail, "an old picture counted");
        else if (result_.stale_paints) say(Verdict::fail, "an old picture was painted");
        else if (finished && !result_.cleaned) say(Verdict::fail, "a key stayed down");
        else if (finished && result_.reason.empty()) say(Verdict::pass, "ok");
        return result_;
    }

private:
    // The input adapter, stopped at each barrier once.
    struct Delivery_ {
        WorkRef ref;
        MarkerEvent event;
        std::uint32_t dispatch = 0;
        bool sent = false, vouched = true;
    };

    bool need(bool passed, const char* what) {
        if (!passed && result_.reason.empty()) say(Verdict::fail, what);
        return passed;
    }
    void say(Verdict verdict, const char* why) {
        result_.verdict = verdict;
        result_.reason = why;
    }

    Observation screen(std::uint32_t marker) const {
        Observation seen{true, 2, Lock::locked, 1, false, Desktop::winlogon, false, 1, 5, 1, 1920, 1080, Coverage::milepost_only};
        if (marker == home) return seen;
        switch (iteration_ % 5) {
        case 0: seen.context = 2; break;                                   // Another account on the same page.
        case 1: seen.desktop = Desktop::standard; seen.context = 0; break; // Back to the clock.
        case 2: seen.layout = 2; break;                                    // Another monitor of the same size.
        case 3: seen.helper = 6; break;                                    // A replacement helper.
        default:                                                           // Signed in.
            seen.lock = Lock::unlocked;
            seen.desktop = Desktop::standard;
            seen.context = 0;
            seen.coverage = Coverage::local_verified;
        }
        return seen;
    }

    FrameRef next_frame() {
        FrameRef frame{state_.stamp(), {}};
        frame.id[7] = ++frames_;
        frame.id[23] = 1;
        return frame;
    }

    bool show() {
        if (!state_.screen(++now_)) return false;
        const auto capture = state_.begin_capture(++now_, state_.stamp());
        picture_ = next_frame();
        return state_.end_capture(++now_, scope_, capture, true) && state_.frame(++now_, scope_, capture, picture_) && state_.ack(++now_, picture_) && state_.control();
    }

    void change() {
        front_ = away;
        if (!late_) notice();
    }
    void notice() {
        if (noticed_) return;
        noticed_ = told_ = true; // The change goes to the viewer in order, behind the pictures sent before it.
        state_.observe(++now_, scope_, screen(front_));
    }
    // A fresh look at Windows. True while it still shows what this work belongs to.
    bool still_home() {
        if (front_ == home) return true;
        notice();
        return false;
    }

    // The viewer's own record. It knows only what it was told, and sees what is really in front when a picture appears.
    bool paint(const FrameRef& frame, std::uint32_t content) {
        if (told_ && adapter_.viewer_obeys) return false;
        if (content != home) ++result_.mixed_pictures;
        if (told_) ++result_.stale_paints;
        else if (front_ != content) ++result_.overtaken_paints;
        return frame.stamp.generation != 0;
    }
    void barrier(RaceBarrier here, bool racing) { if (racing && here == barrier_) change(); }

    void finish(Delivery_& work, Delivery delivery) {
        if (delivery == Delivery::unknown) {
            work.vouched = false;
            if (!adapter_.admits_doubt) { delivery = Delivery::delivered; hidden_ = true; }
            else doubted_ = true;
        }
        state_.complete_input(++now_, scope_, work.dispatch, delivery);
    }

    void deliver(MarkerEvent event, bool racing) {
        Delivery_ work{{scope_, screen(front_).helper, picture_, screen(front_).context, ++operations_, front_}, event};
        barrier(RaceBarrier::queued, racing);
        work.dispatch = state_.begin_input(++now_, work.ref.frame, ++sequence_, static_cast<std::uint32_t>(now_), event.effect, event.slot);
        barrier(RaceBarrier::before_validation, racing);
        if (!work.dispatch) return;
        const auto current = [&] { return !adapter_.validates || (front_ == work.ref.target && state_.stamp() == work.ref.frame.stamp && state_.control()); };
        if (!current()) return finish(work, Delivery::refused);
        barrier(RaceBarrier::after_validation, racing);
        if (!current()) return finish(work, Delivery::refused);
        barrier(RaceBarrier::before_delivery, racing);
        // Like Windows, this reaches whatever is in front now. Only the address can tell the two apart.
        const auto taken = markers_.send(front_, adapter_.addresses ? work.ref.target : front_, event);
        if (taken == true && front_ != work.ref.target) ++result_.unexpected_deliveries;
        barrier(RaceBarrier::after_delivery, racing);
        finish(work, taken == true ? Delivery::delivered : Delivery::unknown);
    }

    // Finishes the picture that was in progress. Whatever the host counts here must still belong to the screen in front.
    void resume_picture(std::uint32_t capture, const FrameRef& frame) {
        const auto counted = [&](bool taken) { if (taken && front_ != home) ++result_.stale_answers; return taken; };
        const bool looks = adapter_.looks_before_pictures;
        switch (iteration_ / 5 % 4) {
        case 1: { // Being taken. It shows whatever is in front when it is done.
            const auto content = front_;
            if (looks && !still_home()) { state_.end_capture(++now_, scope_, capture, true); return; }
            if (!counted(state_.end_capture(++now_, scope_, capture, true))) return;
            if (counted(state_.frame(++now_, scope_, capture, frame)) && content != home) ++result_.mixed_pictures;
            return;
        }
        case 2: // Taken before, and not sent yet.
            if (looks && !still_home()) { state_.frame(++now_, scope_, capture, frame); return; }
            counted(state_.frame(++now_, scope_, capture, frame));
            return;
        case 3: // On its way. The host cannot call it back, only refuse its answer.
            if (!paint(frame, home)) return;
            if (looks && !still_home()) { state_.ack(++now_, frame); return; }
            counted(state_.ack(++now_, frame));
            return;
        default: return;
        }
    }

    void release_held() {
        const auto at = adapter_.releases_at_home ? home : front_;
        const auto held = markers_.read(home);
        if (!held || !held->holds) return;
        const auto taken = markers_.send(at, adapter_.addresses ? home : at, {Effect::release, 0});
        if (at != home && taken == true) ++result_.redirected_releases;
        if (taken != true) doubted_ = true;
    }

    bool play() {
        if (!need(state_.observe(now_, scope_, screen(home)) && state_.authority(now_, scope_, true, true) && show(), "the first screen did not open")) return false;
        const int held = iteration_ / 3 % 4; // Modifiers and buttons that are already down.
        for (int slot = 1; slot <= held; ++slot) deliver({Effect::down, static_cast<std::uint32_t>(slot)}, false);

        // A picture in progress: none, being taken, being encoded, or on its way to the technician.
        const int stage = iteration_ / 5 % 4;
        std::uint32_t capture = 0;
        FrameRef pending = next_frame();
        if (stage) capture = state_.begin_capture(++now_, state_.stamp());
        if (stage >= 2) state_.end_capture(++now_, scope_, capture, true);
        if (stage == 3) state_.frame(++now_, scope_, capture, pending);

        late_ = iteration_ & 1;
        const MarkerEvent events[] = {{Effect::down, 9}, {Effect::none, 0}, {Effect::release, 0}, {Effect::up, 1}};
        const auto old_picture = picture_;
        std::vector<std::function<void()>> resumed{[&] { deliver(events[iteration_ / 2 % 4], true); }, [&] { resume_picture(capture, pending); }};
        // The delivery has to run first here, because the change happens inside it. Reversing puts the late notice before the picture.
        resumed[0]();
        if (iteration_ / 4 % 2) notice();
        resumed[1]();
        notice();

        const auto after = markers_.read(home);
        if (state_.begin_input(++now_, old_picture, 1, 1, Effect::down, 10) || state_.ack(++now_, old_picture)) ++result_.stale_answers;
        release_held();
        for (const auto kind : {Owed::input, Owed::helper, Owed::peer, Owed::viewer})
            state_.settle(++now_, scope_, old_picture.stamp.generation, kind, kind != Owed::input || !doubted_);

        if (doubted_) {
            // Nobody can say where an event went, so the attempt is over and is never called clean.
            const bool ended = need(state_.reason() == End::unsettled && !state_.control(), "a doubtful delivery did not end the attempt");
            state_.receipt(++now_, scope_, true);
            return need(!state_.confirmed(), "a doubtful attempt was confirmed") && ended;
        }
        if (!need(state_.reason() == End::none, "a clean change ended the attempt")) return false;

        // The new screen starts from nothing, with its own picture and keys.
        sequence_ = 0;
        if (!need(show(), "the new screen did not open")) return false;
        const auto before = markers_.read(away);
        deliver({Effect::down, 1}, false);
        deliver({Effect::up, 1}, false);
        const auto now = markers_.read(away), then = markers_.read(home);
        if (!need(before && now && after && then && now->accepted == before->accepted + 2 && !before->accepted && !now->refused, "the new screen did not get exactly its own events") ||
            !need(then->accepted <= after->accepted + 1, "the old screen got new events")) return false;

        if (!need(markers_.press_stop(away) && state_.stop(++now_, scope_, End::stop), "Stop did not work")) return false;
        return need(state_.receipt(++now_, scope_, true) && state_.confirmed(), "a clean Stop was not confirmed");
    }

    Markers& markers_;
    RaceBarrier barrier_;
    int iteration_;
    Adapter adapter_;
    CaseResult result_;
    Scope scope_{"attempt", "connection", "binding", 1, 1'000'000};
    Time now_ = 1'000;
    ConsoleState state_{scope_, 1'000, 900'000};
    FrameRef picture_;
    std::uint32_t front_ = home, operations_ = 0, sequence_ = 0;
    std::uint8_t frames_ = 0;
    bool late_ = false, noticed_ = false, told_ = false, doubted_ = false, hidden_ = false;
};

} // namespace

CaseResult run_transition(Markers& markers, RaceBarrier barrier, int iteration, const Adapter& adapter) {
    return Race(markers, barrier, iteration, adapter).run();
}

} // namespace frontera::safety
