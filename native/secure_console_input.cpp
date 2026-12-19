#include "secure_console_input.hpp"

#include "protocol.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <utility>

namespace frontera::secure_console {
namespace {

using staff_console::InputAction;
using staff_console::ScreenKind;
using Kind = InputAction::Kind;

constexpr std::uint16_t shift_key = 16, space_key = 32;

class Refusing final : public ConsoleInput {
public:
    void permit(const InputPermit&) override {}
    void published(const InputPicture&) override {}
    bool painted(const SignedAck&) override { return false; }
    bool dispatch(const InputDispatch& event) override {
        account_.last_dispatch = event.dispatch;
        const auto read = staff_console::read_proof(event.proof);
        results_.push_back({read ? staff_console::Stamp{read->message.generation, read->message.mapping} : staff_console::Stamp{}, event.dispatch, InputOutcome::refused});
        return false;
    }
    void withdraw() override {}
    void fence(const InputFence&) override {}
    std::optional<InputResult> completed() override {
        if (results_.empty()) return std::nullopt;
        const auto result = results_.front();
        results_.pop_front();
        return result;
    }
    InputAccount account() const override { return account_; }
    void stop() override {}

private:
    std::deque<InputResult> results_;
    InputAccount account_;
};

// The real one. The owner's calls change only what is allowed and what waits. One thread takes one event after another, asks
// Windows everything again, types, and looks once more afterwards. It also lets go of whatever is held. It keeps its own share of
// everything here, so a Windows call that hangs never holds up a Stop.
class Typing final : public ConsoleInput {
public:
    Typing(MakeDesk make, std::function<std::uint64_t()> clock, Verify verify) : it_(std::make_shared<Shared>()) {
        it_->clock = std::move(clock);
        it_->verify = std::move(verify);
        thread_ = std::thread([it = it_, make = std::move(make)] { it->run(make); });
    }
    ~Typing() override {
        stop();
        std::unique_lock held(it_->lock);
        const bool over = it_->changed.wait_for(held, std::chrono::milliseconds(500), [&] { return it_->thread_over; });
        held.unlock();
        if (over) thread_.join(); else thread_.detach();
    }

    void permit(const InputPermit& permit) override {
        const std::scoped_lock held(it_->lock);
        auto& it = *it_;
        if (it.stopped) return;
        const bool same = it.allowed && it.allowed->stamp == permit.stamp;
        if (!permit.control || (it.allowed && !same)) it.close();
        if (!permit.control) return;
        if (same && it.clock() >= it.allowed->until) {
            it.lapse();
            if (it.ended) return;
        }
        if (!same) { // A new screen begins with nothing.
            it.sequence = it.elapsed = it.last_move = 0;
            it.pointer.reset();
            it.taps.clear();
            it.ended = false;
        }
        if (same && !it.alike(*it.allowed, permit)) ++it.grounds;
        it.allowed = permit;
        it.leave = permit.until;
    }

    void published(const InputPicture& picture) override {
        const std::scoped_lock held(it_->lock);
        auto& it = *it_;
        const auto now = it.clock();
        while (!it.pictures.empty() && (it.pictures.size() >= max_pictures || now - it.pictures.front().began_at >= visible_us)) it.pictures.pop_front();
        it.pictures.push_back(picture);
        it.last_picture_at = picture.began_at;
    }

    bool painted(const SignedAck& ack) override {
        const auto read = staff_console::read_proof(ack.proof);
        const std::scoped_lock held(it_->lock);
        auto& it = *it_;
        if (!read || read->message.op != staff_console::Op::ack || !it.open() || staff_console::Stamp{read->message.generation, read->message.mapping} != it.allowed->stamp ||
            !it.signed_by_viewer(*read, ack.proof)) return false;
        const auto found = std::find_if(it.pictures.begin(), it.pictures.end(), [&](const auto& picture) { return std::equal(picture.nonce.begin(), picture.nonce.end(), read->message.frame.begin() + 8); });
        // Really given out by this helper, not long ago, and of exactly what is allowed now.
        if (found == it.pictures.end() || it.clock() - found->began_at >= visible_us || !it.allows(*found)) return false;
        it.acknowledged = Acknowledged{*found, read->message.frame, it.clock()};
        it.pictures.erase(it.pictures.begin(), std::next(found)); // Neither this one nor one before it can be answered again.
        return true;
    }

    bool dispatch(const InputDispatch& event) override {
        const auto read = staff_console::read_proof(event.proof);
        const std::scoped_lock held(it_->lock);
        auto& it = *it_;
        it.account.last_dispatch = event.dispatch;
        Event made;
        made.dispatch = event.dispatch;
        if (read) made.stamp = {read->message.generation, read->message.mapping};
        const bool accepted = read && it.accept(made, *read, event);
        if (!accepted) made.outcome = InputOutcome::refused;
        made.last_move = it.last_move;
        if (!made.action || made.action->kind == Kind::move) it.last_move = event.dispatch; // Also one that is refused.
        if (!accepted) {
            if (it.leaves_down(made.action)) it.end_screen();
            else if (!made.action || made.action->kind != Kind::move) it.pause();
        }
        it.events.push_back(std::move(made));
        it.changed.notify_all();
        return accepted;
    }

    void withdraw() override {
        const std::scoped_lock held(it_->lock);
        it_->close();
    }
    void fence(const InputFence&) override { withdraw(); }

    std::optional<InputResult> completed() override {
        const std::scoped_lock held(it_->lock);
        auto& it = *it_;
        if (it.events.empty() || it.events.front().outcome == InputOutcome::none) return std::nullopt;
        const InputResult result{it.events.front().stamp, it.events.front().dispatch, it.events.front().outcome};
        it.events.pop_front();
        return result;
    }

    InputAccount account() const override {
        const std::scoped_lock held(it_->lock);
        const auto& it = *it_;
        auto account = it.account;
        account.started = it.started;
        account.work_settled = !it.executing && !it.waiting();
        account.held = static_cast<std::uint16_t>(std::min<std::size_t>(it.held.size(), 0xFFFF));
        account.inputs_released = !it.executing && it.held.empty();
        return account;
    }

    void stop() override {
        const std::scoped_lock held(it_->lock);
        it_->close();
        it_->stopped = true;
        it_->changed.notify_all();
    }

    bool ended() const override {
        const std::scoped_lock held(it_->lock);
        return it_->ended;
    }

private:
    static constexpr std::size_t max_pictures = 48, max_waiting = 32;
    static constexpr std::uint64_t visible_us = 4'000'000, acquired_us = 2'000'000, clock_step_us = 5'000;
    static constexpr std::uint64_t trip_us = 1'000'000; // For a picture on its way to the technician and an event on its way back, together.
    static constexpr std::uint64_t local_us = 250'000;  // From the arrival of an event here until Windows is asked.
    static constexpr int retry_ms = 20, retries = 10, answer_ms = 1'000; // Well within the time that a Stop has.

    struct Event {
        std::uint32_t dispatch = 0, last_move = 0; // The move before it, whatever became of that one.
        staff_console::Stamp stamp;
        std::uint64_t until = 0; // Decided when it came. No later permit or picture ever extends it. The permission of the moment counts as well.
        InputPicture picture;    // What the technician saw. No later one ever takes its place.
        std::optional<InputAction> action;
        InputOutcome outcome = InputOutcome::none;
    };
    struct Pointer { Pixel at; std::uint32_t dispatch = 0; };
    struct Acknowledged { InputPicture picture; staff_console::FrameId frame{}; std::uint64_t at = 0; };
    struct Held { Strokes release; staff_console::Stamp stamp; Desktop desktop{}; std::function<bool()> unbroken; bool given_up = false; };

    struct Shared {
        mutable std::mutex lock;
        std::condition_variable changed;
        std::function<std::uint64_t()> clock;
        Verify verify;

        std::optional<InputPermit> allowed; // While it is there, events may come.
        std::deque<InputPicture> pictures;
        std::uint64_t last_picture_at = 0;
        std::optional<Acknowledged> acknowledged;
        std::uint32_t sequence = 0, elapsed = 0, last_move = 0;
        staff_console::InputRate rate{32}; // The peer lets 24 through at once. The rest is for what comes closer together on its way here.
        std::deque<Event> events;
        Event* running = nullptr; // A deque never moves what is in it, and only finished ones are taken out.
        // These can be asked without the lock. So right before Windows is asked, nobody has to wait for anything any more.
        std::atomic<std::uint64_t> epoch = 0;   // Goes up with every withdrawal. Whatever began before that is over.
        std::atomic<std::uint64_t> grounds = 0; // Goes up when the same screen is allowed as something else than before, for example another page.
        std::atomic<std::uint64_t> leave = 0;   // Until when the permission of the moment lasts.
        std::atomic<std::uint32_t> started = 0; // Counted for the account.
        bool executing = false, ended = false, stopped = false, thread_over = false;
        InputAccount account;

        // Changed on the typing thread, and by a new screen.
        std::map<std::uint32_t, Held> held;
        std::set<std::uint32_t> taps; // Keys that were pressed and let go in one step. The viewer says later that they were let go, and that is done already.
        std::optional<Pointer> pointer; // Where our own last move on this screen has put it.

        // ---- under the lock

        bool open() const { return allowed && !stopped && !ended && clock() < allowed->until && !(allowed->cancelled && allowed->cancelled()); }
        std::size_t waiting() const { return static_cast<std::size_t>(std::count_if(events.begin(), events.end(), [](const auto& event) { return event.outcome == InputOutcome::none; })); }
        bool allows(const InputPicture& picture) const { // It is of exactly what is allowed now.
            const auto& ref = picture.ref;
            return allowed && ref.stamp == allowed->stamp && ref.session == allowed->session && ref.helper == allowed->helper && ref.desktop == allowed->desktop && ref.context == allowed->context &&
                ref.layout == allowed->layout && picture.page_revision == allowed->page_revision;
        }

        static bool alike(const InputPermit& one, const InputPermit& other) { // In all that a picture is compared with.
            return one.session == other.session && one.helper == other.helper && one.desktop == other.desktop && one.context == other.context && one.layout == other.layout &&
                one.page_revision == other.page_revision;
        }

        bool signed_by_viewer(const staff_console::ViewerProof& read, staff_console::Bytes proof) const {
            const staff_console::SignedText text(allowed->manifest, proof);
            return verify && records::any(allowed->viewer) && verify(allowed->viewer, text.view(), read.signature);
        }

        void close() {
            ++epoch;
            leave = 0;
            allowed.reset();
            acknowledged.reset();
            pictures.clear();
            for (auto& event : events)
                if (event.outcome == InputOutcome::none && &event != running) {
                    event.outcome = InputOutcome::refused;
                    event.action.reset();
                }
            changed.notify_all(); // Whatever is held is let go at once.
        }
        void end_screen() {
            ended = true;
            close();
        }
        // The permission had run out before the next one came, if only for a moment. Nothing that was waiting then is ever typed. A
        // key or a click among it is lost, so the screen ends with it.
        void lapse() {
            ++epoch;
            bool lost = false;
            for (auto& event : events) {
                if (event.outcome != InputOutcome::none) continue;
                lost = lost || event.action->kind != Kind::move;
                if (&event == running) continue;
                event.outcome = InputOutcome::refused;
                event.action.reset();
            }
            if (lost) end_screen();
        }
        // Something went wrong in the middle of typing. Nobody may go on with half a password, so on a lock or sign-in screen the
        // technician has to look at it again first. On a desktop a key that is not possible is only not possible.
        void pause() { if (allowed && allowed->kind != ScreenKind::ordinary) end_screen(); }

        // Whether something may stay down because this event is refused. Then nobody waits for another word about it, on any screen:
        // the screen ends, and everything that is held there is let go. What nobody can read may have been such a word too.
        bool leaves_down(const std::optional<InputAction>& action) const {
            const bool one = action && (action->kind == Kind::key || action->kind == Kind::button);
            if (action && !(one ? !action->down : action->kind == Kind::release)) return false;
            const auto meant = [&](std::uint32_t slot) { return !one || slot == action->slot(); };
            return std::any_of(held.begin(), held.end(), [&](const auto& down) { return meant(down.first); }) ||
                std::any_of(events.begin(), events.end(), [&](const auto& event) { // One that still waits, or is on its way right now. A character is never held.
                    return event.outcome == InputOutcome::none && event.action && event.action->down && !event.action->character && meant(event.action->slot());
                });
        }

        bool accept(Event& made, const staff_console::ViewerProof& read, const InputDispatch& event) {
            if (read.message.op != staff_console::Op::input || !open() || made.stamp != allowed->stamp || !signed_by_viewer(read, event.proof)) return false;
            const auto now = clock(), arrived = std::min(event.arrived, now); // Checking it has taken time, and that counts.
            if (read.message.input_sequence != sequence + 1) {
                if (read.message.input_sequence > sequence) end_screen(); // Something is missing in between. Nothing after that may count.
                return false;
            }
            ++sequence; // It is used up, whatever becomes of it.
            made.action = staff_console::read_action(read.message.body);
            if (!made.action || !acknowledged || read.message.frame != acknowledged->frame || read.message.elapsed_ms < elapsed) return false;
            elapsed = read.message.elapsed_ms;
            // The viewer says how long ago it painted the picture, and this helper knows when it took it. The difference is all the time
            // that the picture and the event have spent on their way together. A viewer alone cannot make an old event look young.
            // It can be a second for somebody far away. What is left of it says nothing about how long the event may wait here.
            if (arrived < acknowledged->picture.began_at) return false;
            const auto since = arrived - acknowledged->picture.began_at, painted = std::uint64_t{read.painted_ms} * 1'000;
            if (painted > since + clock_step_us || (painted < since && since - painted >= trip_us)) return false;
            if (waiting() >= max_waiting || !rate.take(*made.action, static_cast<double>(now) / 1'000)) {
                end_screen();
                return false;
            }
            made.picture = acknowledged->picture;
            made.until = std::min({arrived + local_us, acknowledged->at + visible_us, last_picture_at + acquired_us});
            return now < made.until;
        }

        // ---- the typing thread

        // Something is down that belongs to a screen which is over.
        bool owes(const Held& one) const { return !one.given_up && (!allowed || allowed->stamp != one.stamp); }
        bool owes() const { return std::any_of(held.begin(), held.end(), [&](const auto& one) { return owes(one.second); }); }

        void run(const MakeDesk& make) {
            const auto desk = make();
            int tries = 0;
            std::unique_lock hold(lock);
            while (true) {
                if (!waiting() && !owes()) {
                    if (stopped) break;
                    changed.wait(hold, [&] { return stopped || waiting() || owes(); });
                    continue;
                }
                if (owes()) { // Before anything else is typed.
                    std::vector<std::uint32_t> slots;
                    for (const auto& [slot, one] : held) if (owes(one)) slots.push_back(slot);
                    executing = true;
                    hold.unlock();
                    for (const auto slot : slots) if (desk) let_go(*desk, slot);
                    hold.lock();
                    executing = false;
                    ++tries;
                    // Windows will not take it. Then it stays in the account for good, and the attempt ends with that.
                    for (auto& [slot, one] : held) if (owes(one) && (tries >= retries || !desk)) one.given_up = account.delivery_doubted = true;
                    changed.notify_all();
                    if (owes()) changed.wait_for(hold, std::chrono::milliseconds(retry_ms)); else tries = 0;
                    continue;
                }
                running = &*std::find_if(events.begin(), events.end(), [](const auto& event) { return event.outcome == InputOutcome::none; });
                executing = true;
                const auto event = *running;
                const auto& action = *event.action;
                const auto began = epoch.load();
                const auto permit = allowed;
                hold.unlock();
                if (desk) desk->reached(InputStage::queued);
                const auto outcome = desk && permit ? deliver(*desk, event, began, *permit) : InputOutcome::refused;
                hold.lock();
                executing = false;
                running->outcome = outcome;
                running->action.reset();
                running = nullptr;
                if (outcome == InputOutcome::unknown) account.delivery_doubted = true;
                if (epoch == began) {
                    if (outcome == InputOutcome::unknown) end_screen();
                    else if (outcome == InputOutcome::refused && action.kind != Kind::move) pause();
                }
                changed.notify_all();
            }
            thread_over = true;
            changed.notify_all();
        }

        // ---- without the lock

        bool live(const Event& event, std::uint64_t began, const InputPermit& permit) {
            std::uint64_t ground = 0;
            {
                const std::scoped_lock hold(lock);
                if (epoch != began || stopped || !allows(event.picture)) return false;
                ground = grounds;
            }
            // What can wait comes first: Windows can take a while to say that its desktop has not changed, and the panel has a lock.
            const bool panel = permit.kind == ScreenKind::ordinary;
            if (panel && !(permit.panel_proof && permit.interruptions)) return false;
            if (!event.picture.unbroken || !event.picture.unbroken()) return false;
            const auto quiet = panel ? permit.panel_proof() : std::optional<std::uint64_t>(0); // A Stop can have been counted before its panel says so.
            if (!quiet) return false;
            // From here on nothing waits, also not for our own lock, because somebody who is withdrawing can have it. The order matters.
            // Whoever withdraws or lets a permission lapse counts that first, and only then gives a new one. So whoever sees the new
            // one here sees that count as well. Everything that somebody can do meanwhile is asked after the time.
            const auto until = std::min(event.until, leave.load());
            const auto now = clock();
            return now < until && !(permit.cancelled && permit.cancelled()) && (!panel || permit.interruptions() == *quiet) && grounds == ground && epoch == began;
        }

        bool holds(std::uint32_t slot) {
            const std::scoped_lock hold(lock);
            return held.contains(slot);
        }

        // Lets go of one key or button, on the desktop on which it went down and nowhere else. That counts only when this desktop was
        // in front before and after. Otherwise nobody knows where it arrived: it stays in the account for good and is never tried
        // again, because no other screen may get the end of a key that it never saw going down.
        bool let_go(InputDesk& desk, std::uint32_t slot) {
            Held one;
            {
                const std::scoped_lock hold(lock);
                const auto found = held.find(slot);
                if (found == held.end()) return true;
                if (found->second.given_up) return false;
                one = found->second;
            }
            const auto here = [&] { return one.unbroken && one.unbroken(); };
            const bool entered = here() && desk.enter(one.desktop);
            desk.reached(InputStage::after_validation);
            desk.reached(InputStage::before_delivery);
            const auto taken = entered && here() ? std::min(desk.send(one.release), one.release.size()) : 0;
            desk.reached(InputStage::after_delivery);
            const bool still = desk.enter(one.desktop) && here();
            const std::scoped_lock hold(lock);
            const auto found = held.find(slot);
            if (!still) {
                found->second.given_up = account.delivery_doubted = true;
                return false;
            }
            auto& left = found->second.release;
            left.erase(left.begin(), left.begin() + static_cast<std::ptrdiff_t>(taken));
            if (!left.empty()) return false;
            held.erase(found);
            return true;
        }

        // What Windows is to be asked for, when everything about the event is right at this moment. Nothing when it is not. The focus
        // takes the longest to ask for and matters most, so it is the last of what has to be asked, and then only what ends an event
        // in an instant is looked at once more.
        std::optional<Strokes> ready(InputDesk& desk, const Event& event, std::uint64_t began, const InputPermit& permit, bool& tap) {
            const auto& action = *event.action;
            if (!live(event, began, permit) || !desk.settled(permit)) return std::nullopt;
            auto strokes = plan(desk, event, permit, tap);
            if (!strokes || strokes->empty()) return std::nullopt;
            if (permit.kind == ScreenKind::sign_in) {
                const auto focus = desk.focus(permit.layout);
                if (!focus || !event.picture.focus || !same_focus(*focus, *event.picture.focus)) return std::nullopt;
                // A character goes into a box for passwords or PINs, and into nothing else.
                if (action.kind == Kind::key && action.character && !(focus->edit && focus->masked)) return std::nullopt;
            }
            // What somebody at the computer holds down is not ours to press, and above all not ours to let go.
            if (!holds(action.slot()))
                for (const auto& stroke : *strokes)
                    if (!stroke.up && (stroke.kind == Stroke::Kind::scan || stroke.kind == Stroke::Kind::button) && desk.is_down(stroke)) return std::nullopt;
            return desk.enter(permit.desktop) && live(event, began, permit) ? std::move(strokes) : std::nullopt;
        }

        // Whether a character has reached the box that it was meant for. When another box has the keyboard now, nobody knows which of
        // the two has got it. But a character can also end a page, for example the last one of a PIN. That has to be seen: the box
        // says that it is closed, another control of the same page has the keyboard, or Windows has gone on to the desktop. A question
        // without an answer says nothing. It is asked again for a while, and then nobody knows.
        bool arrived(InputDesk& desk, const Event& event, const InputPermit& permit) {
            const auto& box = *event.picture.focus;
            for (const auto end = GetTickCount64() + answer_ms;; Sleep(retry_ms)) {
                const auto now = desk.after(permit.layout);
                const bool same_page = now.shape && now.shape->process == box.process;
                if (now.shape && now.shape->edit && !now.shape->identity.empty()) return same_page && now.shape->identity == box.identity;
                if (now.closed || (same_page && now.answered && !now.shape->edit) || (permit.desktop != Desktop::standard && desk.enter(Desktop::standard))) return true;
                if (GetTickCount64() >= end) return false;
            }
        }

        InputOutcome deliver(InputDesk& desk, const Event& event, std::uint64_t began, const InputPermit& permit) {
            const auto& action = *event.action;
            desk.reached(InputStage::before_validation);
            const auto slot = action.slot();
            if (action.kind == Kind::release) {
                std::vector<std::uint32_t> all;
                {
                    const std::scoped_lock hold(lock);
                    taps.clear();
                    for (const auto& [each, one] : held) all.push_back(each);
                }
                bool done = true;
                for (const auto each : all) done = let_go(desk, each) && done;
                return done ? InputOutcome::delivered : InputOutcome::unknown; // With nothing down, everything is let go.
            }
            if ((action.kind == Kind::key || action.kind == Kind::button) && !action.down) {
                {
                    const std::scoped_lock hold(lock);
                    if (taps.erase(slot)) return InputOutcome::delivered; // Windows took its end together with its beginning.
                    if (!held.contains(slot)) return InputOutcome::refused;
                }
                return let_go(desk, slot) ? InputOutcome::delivered : InputOutcome::unknown;
            }

            bool tap = false;
            if (!ready(desk, event, began, permit, tap)) return InputOutcome::refused;
            desk.reached(InputStage::after_validation);
            desk.reached(InputStage::before_delivery);
            // Whatever was true a moment ago counts for nothing. After this nothing else happens before Windows is asked.
            const auto strokes = ready(desk, event, began, permit, tap);
            if (!strokes) return InputOutcome::refused;
            ++started; // Not under the lock. Waiting for it here would let something happen that nobody looks at any more.
            const auto taken = std::min(desk.send(*strokes), strokes->size());
            desk.reached(InputStage::after_delivery);
            bool still = desk.enter(permit.desktop) && event.picture.unbroken(); // The first one knows at once, the second one also knows what is over again.
            if (still && taken && permit.kind == ScreenKind::sign_in && action.character) still = arrived(desk, event, permit);
            const std::scoped_lock hold(lock);
            ++account.finished;
            if (!taken) return InputOutcome::refused; // Certainly none of it.
            keep(*strokes, taken, slot, permit, event.picture.unbroken);
            if (taken != strokes->size() || !still) return InputOutcome::unknown;
            if (tap) taps.insert(slot);
            if (action.kind == Kind::move && epoch == began) pointer = Pointer{{strokes->front().x, strokes->front().y}, event.dispatch};
            return InputOutcome::delivered;
        }

        // Under the lock. Whatever went down and not up again is ours, also when Windows took only a part.
        void keep(const Strokes& strokes, std::size_t taken, std::uint32_t slot, const InputPermit& permit, const std::function<bool()>& unbroken) {
            Strokes down;
            for (std::size_t at = 0; at < taken; ++at) {
                auto stroke = strokes[at];
                if (stroke.kind == Stroke::Kind::move || stroke.kind == Stroke::Kind::wheel) continue;
                const bool up = std::exchange(stroke.up, true);
                if (up) std::erase(down, stroke); else down.insert(down.begin(), stroke); // Let go in the opposite order.
            }
            if (down.empty()) return;
            held[slot] = Held{std::move(down), permit.stamp, permit.desktop, unbroken};
        }

        std::optional<Strokes> plan(InputDesk& desk, const Event& event, const InputPermit& permit, bool& tap) {
            const auto& action = *event.action;
            const bool ordinary = permit.kind == ScreenKind::ordinary;
            const auto& display = permit.layout;
            const auto inside = [&](const Pixel& at) {
                return at.x >= display.left && at.y >= display.top && std::int64_t{at.x} - display.left < display.width && std::int64_t{at.y} - display.top < display.height;
            };
            if (ordinary && action.kind != Kind::move && !desk.reachable(action.kind != Kind::key)) return std::nullopt; // Windows would take it and then drop it without a word.
            if (action.kind == Kind::move)
                return Strokes{Stroke{Stroke::Kind::move, 0, false, false, display.left + static_cast<std::int32_t>(primary_pixel(action.x, display.width)),
                                      display.top + static_cast<std::int32_t>(primary_pixel(action.y, display.height))}};
            if (action.kind == Kind::wheel) {
                const auto at = desk.cursor();
                if (!at || !inside(*at)) return std::nullopt;
                return Strokes{Stroke{Stroke::Kind::wheel, 0, false, false, action.wheel, 0}};
            }
            if (action.kind == Kind::button) {
                std::optional<Pointer> ours;
                {
                    const std::scoped_lock hold(lock);
                    if (held.contains(action.slot())) return std::nullopt;
                    ours = pointer;
                }
                // Only where the technician has pointed last. When that move did not arrive, the pointer is still at some place from before.
                // Somebody at the computer can have moved it since as well, and then the click would hit something else.
                const auto at = desk.cursor();
                if (!ours || ours->dispatch != event.last_move || !at || !inside(*at) || std::abs(at->x - ours->at.x) > 1 || std::abs(at->y - ours->at.y) > 1) return std::nullopt;
                return Strokes{Stroke{Stroke::Kind::button, action.button, false, false, 0, 0}};
            }

            // A key. On the lock and sign-in screens every one is pressed and let go in one step, so nothing is ever held there.
            tap = !ordinary || action.character != 0;
            if (desk.modifiers_down(!ordinary)) return std::nullopt; // Together with them it would be another key.
            if (action.character && action.character != U' ') {
                if (permit.kind == ScreenKind::locked) return std::nullopt; // The curtain takes no password, and nobody knows where one would end up.
                if (!ordinary) {
                    const auto keyboard = desk.keyboard();
                    return keyboard ? strokes_for(*keyboard, action.character) : std::nullopt;
                }
                Strokes all;
                const auto unit = [&](std::uint32_t code) { for (const bool up : {false, true}) all.push_back(Stroke{Stroke::Kind::unicode, static_cast<std::uint16_t>(code), false, up, 0, 0}); };
                if (action.character < 0x1'0000) unit(action.character);
                else {
                    unit(0xD800 + ((action.character - 0x1'0000) >> 10));
                    unit(0xDC00 + ((action.character - 0x1'0000) & 0x3FF));
                }
                return all;
            }
            const auto key = action.character ? space_key : action.key;
            if (key == shift_key && !ordinary) return std::nullopt; // Characters arrive complete there, so nobody needs it.
            const auto keyboard = desk.keyboard();
            const auto place = keyboard ? keyboard->scan(key) : std::uint16_t{0};
            if (!place) return std::nullopt;
            // The arrows and their neighbors are on the keypad as well, and only this says which ones are meant.
            const bool extended = (key >= 35 && key <= 40) || key == 46;
            Strokes all{Stroke{Stroke::Kind::scan, static_cast<std::uint16_t>(place & 0xFF), extended, false, 0, 0}};
            if (tap) all.push_back(Stroke{Stroke::Kind::scan, static_cast<std::uint16_t>(place & 0xFF), extended, true, 0, 0});
            return all;
        }
    };

    std::shared_ptr<Shared> it_;
    std::thread thread_;
};

} // namespace

std::unique_ptr<ConsoleInput> refusing_input() { return std::make_unique<Refusing>(); }

std::unique_ptr<ConsoleInput> console_input(MakeDesk make, std::function<std::uint64_t()> clock, Verify verify) {
    return std::make_unique<Typing>(std::move(make), std::move(clock), std::move(verify));
}

// The layout says which key makes the character. That is checked the other way round as well, with Caps Lock as it is right now,
// because nobody can see a wrong character in a password.
std::optional<Strokes> strokes_for(const Keyboard& keyboard, char32_t character) {
    if (character < 0x20 || character > 0xFFFF) return std::nullopt;
    const auto wanted = static_cast<wchar_t>(character);
    const auto place = keyboard.find(wanted);
    if (!place || !place->key || place->others) return std::nullopt;
    const auto scan = keyboard.scan(place->key), shift_scan = keyboard.scan(shift_key);
    if (!scan || (scan & 0xFF00)) return std::nullopt; // A character never comes from an extended key.
    std::optional<bool> shift;
    for (const bool with : {place->shift, !place->shift}) if (!shift && keyboard.gives(place->key, scan, with) == wanted) shift = with; // Caps Lock can turn the two around.
    if (!shift || (*shift && (!shift_scan || (shift_scan & 0xFF00)))) return std::nullopt;
    Strokes all;
    const auto press = [&](std::uint16_t code, bool up) { all.push_back(Stroke{Stroke::Kind::scan, code, false, up, 0, 0}); };
    if (*shift) press(shift_scan, false);
    press(scan, false);
    press(scan, true);
    if (*shift) press(shift_scan, true);
    return all;
}

// ---- behind the link to the media peer

InputLane::InputLane(std::unique_ptr<ConsoleInput> input, Say say) : input_(input ? std::move(input) : refusing_input()), say_(std::move(say)) {}

void InputLane::begin(staff_console::Stamp stamp) {
    open_ = stamp;
    last_mapping_ = stamp.mapping;
    closing_ = closed_told_ = fenced_ = false;
}

// No other screen gets input while the one before is not settled. The Agent says it again a moment later.
void InputLane::permit(const InputPermit& permit) {
    auto now = permit;
    if (stopped_ || (open_ ? closing_ || input_->ended() || *open_ != now.stamp : now.stamp.mapping <= last_mapping_)) now.control = false;
    if (now.control && !open_) begin(now.stamp);
    input_->permit(now);
}

bool InputLane::heard(const peer_link::Message& message, std::uint64_t now) {
    using peer_link::Op;
    switch (message.op) {
    case Op::paint:
        if (!open_ && message.stamp.mapping > last_mapping_) begin(message.stamp); // Allowed here or not, this screen is closed and settled like any other.
        input_->painted({message.proof});
        return true;
    case Op::dispatch:
        input_->dispatch({message.dispatch, message.proof, now}); // Until when the peer had leave says nothing here. The Agent tells this helper itself, and sooner.
        return true;
    case Op::fence:
        if (!open_ && message.stamp.mapping > last_mapping_) begin(message.stamp);
        if (!open_) return true;
        fenced_ = true;
        last_ = message.dispatch;
        withdraw(now); // The peer has left this screen, whatever the Agent still allows on it.
        input_->fence({message.stamp, message.dispatch});
        return true;
    default: return false;
    }
}

void InputLane::withdraw(std::uint64_t now) {
    input_->withdraw();
    if (open_ && !std::exchange(closing_, true)) closing_at_ = now;
}

// First what became of every event, then that the screen is closed, and at last that everything came back, or that it did not.
void InputLane::step(std::uint64_t now) {
    if (open_ && !closing_ && input_->ended()) withdraw(now);
    const auto account = input_->account(); // Before the results. Then an event that ends in between still counts as unfinished here.
    while (const auto result = input_->completed()) {
        peer_link::Message news;
        news.op = peer_link::Op::result;
        news.stamp = result->stamp;
        news.dispatch = result->dispatch;
        news.outcome = result->outcome;
        say_(news);
    }
    if (!open_ || !closing_) return;
    peer_link::Message news;
    news.stamp = *open_;
    if (!std::exchange(closed_told_, true)) {
        news.op = peer_link::Op::input_closed;
        say_(news);
    }
    // An event that never ends has no result, and then there is nothing to say here either. Both others give up on it by themselves.
    if (!fenced_ || !account.work_settled || (!account.inputs_released && !account.delivery_doubted && now - closing_at_ < settle_us)) return;
    news.op = peer_link::Op::released;
    news.dispatch = last_;
    news.work_settled = account.work_settled;
    news.inputs_released = account.inputs_released;
    news.delivery_doubted = account.delivery_doubted;
    say_(news);
    open_.reset();
}

void InputLane::stop(std::uint64_t now) {
    stopped_ = true;
    withdraw(now);
    input_->stop();
}

} // namespace frontera::secure_console
