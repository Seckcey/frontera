// Tests for the technician's keyboard and mouse inside the helper. Windows is played: it notes every stroke together with the
// screen that was in front, and nothing here ever reaches a real keyboard. The signatures are the test encryption's, or with
// FRONTERA_REAL the real ones.
// Usage: input_tests <proof_vectors.txt>

#include "../../../native/secure_console_input.hpp"
#include "../../../native/staff_peer_crypto.hpp"

#include <algorithm>
#include <atomic>
#include <deque>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>

using namespace frontera;
using namespace frontera::secure_console;
using staff_console::InputAction;
using staff_console::ScreenKind;
namespace crypto = frontera::staff_peer::crypto;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

// ---- a played Windows

struct Layout { // What each key makes: alone, and with Shift. Zero for a dead key or for nothing.
    std::map<std::uint16_t, std::pair<wchar_t, wchar_t>> keys;
    std::map<wchar_t, std::uint16_t> third; // Only together with Ctrl and Alt.
};
Layout american() {
    Layout it;
    for (wchar_t letter = L'a'; letter <= L'z'; ++letter) it.keys[static_cast<std::uint16_t>(letter - L'a' + 65)] = {letter, static_cast<wchar_t>(letter - 32)};
    const wchar_t above[] = L")!@#$%^&*(";
    for (int digit = 0; digit < 10; ++digit) it.keys[static_cast<std::uint16_t>(48 + digit)] = {static_cast<wchar_t>(L'0' + digit), above[digit]};
    it.keys[189] = {L'-', L'_'};
    it.keys[222] = {L'\'', L'"'};
    it.keys[32] = {L' ', L' '};
    return it;
}
Layout german() {
    auto it = american();
    std::swap(it.keys[89], it.keys[90]); // y and z.
    const wchar_t above[] = L"=!\"\u00A7$%&/()";
    for (int digit = 0; digit < 10; ++digit) it.keys[static_cast<std::uint16_t>(48 + digit)] = {static_cast<wchar_t>(L'0' + digit), above[digit]};
    it.keys[222] = {L'\u00E4', L'\u00C4'};
    it.keys[189] = {L'-', L'_'};
    it.keys[220] = {L'\0', L'\u00B0'}; // The dead circumflex.
    it.third = {{L'@', std::uint16_t{81}}, {L'\u20AC', std::uint16_t{69}}};
    return it;
}
Layout french() { // Digits only with Shift.
    auto it = american();
    const wchar_t alone[] = L"\u00E0&\u00E9\"'(-\u00E8_\u00E7";
    for (int digit = 0; digit < 10; ++digit) it.keys[static_cast<std::uint16_t>(48 + digit)] = {alone[digit], static_cast<wchar_t>(L'0' + digit)};
    std::swap(it.keys[65], it.keys[81]);
    return it;
}

struct PlayedKeyboard final : Keyboard {
    Layout layout;
    bool caps, lies;
    PlayedKeyboard(Layout on, bool locked, bool wrong) : layout(std::move(on)), caps(locked), lies(wrong) {}
    std::optional<Place> find(wchar_t character) const override {
        for (const auto& [key, made] : layout.keys) {
            if (made.first == character) return Place{key, false, false};
            if (made.second == character) return Place{key, true, false};
        }
        if (const auto third = layout.third.find(character); third != layout.third.end()) return Place{third->second, false, true};
        return std::nullopt;
    }
    std::uint16_t scan(std::uint16_t key) const override { return key == 16 ? 0x2A : key >= 35 && key <= 46 ? static_cast<std::uint16_t>(0xE000 | key) : key; } // Easy to read back.
    std::optional<wchar_t> gives(std::uint16_t key, std::uint16_t, bool shift) const override {
        const auto found = layout.keys.find(key);
        if (found == layout.keys.end()) return std::nullopt;
        const bool letter = (found->second.first >= L'a' && found->second.first <= L'z') || found->second.first == L'\u00E4';
        const auto made = shift != (letter && caps) ? found->second.second : found->second.first;
        return made && !lies ? std::optional(made) : std::nullopt;
    }
};

struct Stage {
    std::mutex lock;
    std::atomic<int> screen{1};           // What has the input. Another number is another desktop, also when it looks the same.
    std::atomic<bool> facts{true};        // Console, session, lock and display are as they were.
    std::atomic<bool> late_news{false};   // Nobody has heard of the switch yet, and only who asks for the desktop in front sees it.
    std::atomic<bool> signed_in{false}, signs_in{false}; // Windows has gone on to the desktop, or does that while somebody asks.
    std::atomic<int> silent{0};           // So many times nobody says what has the keyboard.
    std::atomic<bool> answered{true}, closed{false}; // The page is there to answer, and the box says that it is gone.
    std::atomic<bool> mute{false}, mute_first{false}, muted{false}; // The next question after a character, or before any key, does not come back until somebody lets it. Its answer is the one of when it was asked.
    std::atomic<int> questions{0};        // After a character.
    HANDLE speak = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Desktop desktop = Desktop::winlogon;
    std::atomic<bool> panel{true}, cancelled{false}, taken_over{false}, modifiers{false}, shift{false}, lies{false}, caps{false}, hangs{false}, hung{false};
    std::atomic<std::uint64_t> interruptions{0}; // Of the panel.
    std::atomic<int> takes{1'000};        // How many strokes Windows takes at once.
    std::optional<FocusShape> focus = FocusShape{7, {42}, 50004, true, true, {10, 10, 300, 40}};
    Layout layout = american();
    bool keyboard = true;
    std::optional<Pixel> cursor = Pixel{0, 0};
    std::vector<Stroke> down;             // By somebody at the computer.
    std::vector<std::pair<int, Stroke>> landed; // Every stroke, and the screen that got it.
    std::function<void(InputStage)> at = [](InputStage) {};
    std::function<void()> timed = [] {};  // Whenever somebody asks for the time, from any thread.
    std::function<void()> comparing = [] {}; // While Windows says whether its desktop has changed.
    std::function<void()> checking = [] {}; // While a signature is checked.
    std::function<void()> amid = [] {};   // After the last look at the screen, and before Windows has taken anything.
    HANDLE go_on = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ~Stage() { CloseHandle(go_on); CloseHandle(speak); }
};

struct PlayedDesk final : InputDesk {
    std::shared_ptr<Stage> it;
    int own = 0;
    explicit PlayedDesk(std::shared_ptr<Stage> on) : it(std::move(on)) {}
    bool enter(Desktop wanted) override { own = it->screen; return it->signed_in ? wanted == Desktop::standard : wanted == it->desktop && (!it->late_news || own == 1); }
    bool settled(const InputPermit& permit) override { return enter(permit.desktop) && it->facts; }
    std::unique_ptr<Keyboard> keyboard() override { const std::scoped_lock held(it->lock); return it->keyboard ? std::make_unique<PlayedKeyboard>(it->layout, it->caps, it->lies) : nullptr; }
    bool reachable(bool) override { return !it->taken_over; }
    bool modifiers_down(bool shift_too) override { return it->modifiers || (shift_too && it->shift); }
    bool is_down(const Stroke& stroke) override { const std::scoped_lock held(it->lock); return std::find(it->down.begin(), it->down.end(), stroke) != it->down.end(); }
    std::optional<Pixel> cursor() override { const std::scoped_lock held(it->lock); return it->cursor; }
    std::size_t send(std::span<const Stroke> strokes) override {
        if (it->hangs) { it->hung = true; WaitForSingleObject(it->go_on, INFINITE); }
        it->amid();
        const std::scoped_lock held(it->lock);
        const auto count = std::min<std::size_t>(strokes.size(), static_cast<std::size_t>(it->takes.load()));
        for (std::size_t at = 0; at < count; ++at) {
            it->landed.emplace_back(it->screen.load(), strokes[at]); // Like Windows, it reaches whatever is in front now.
            if (strokes[at].kind == Stroke::Kind::move) it->cursor = Pixel{strokes[at].x, strokes[at].y};
        }
        return count;
    }
    void reached(InputStage stage) override { it->at(stage); }
};

struct PlayedFocus final : FocusSource { // On a thread of its own, as in the helper.
    std::shared_ptr<Stage> it;
    explicit PlayedFocus(std::shared_ptr<Stage> on) : it(std::move(on)) {}
    std::optional<FocusShape> read(Desktop, const LayoutIdentity&) override {
        if (it->mute_first.exchange(false)) { it->muted = true; WaitForSingleObject(it->speak, INFINITE); }
        const std::scoped_lock held(it->lock);
        return it->focus;
    }
    FocusReading after(Desktop, const LayoutIdentity&) override {
        ++it->questions;
        FocusReading now;
        {
            const std::scoped_lock held(it->lock);
            if (it->signs_in) it->signed_in = true;
            if (it->silent > 0) { --it->silent; now = {std::nullopt, false, it->closed}; }
            else now = {it->focus, it->answered, it->closed};
        }
        if (it->mute.exchange(false)) { it->muted = true; WaitForSingleObject(it->speak, INFINITE); }
        return now;
    }
};

std::string spell(const std::vector<std::pair<int, Stroke>>& landed) { // "+65 -65" for a key, "U" for a character, "m10,20", "w-120", "b0".
    std::string all;
    for (const auto& [screen, stroke] : landed) {
        all += all.empty() ? "" : " ";
        if (stroke.kind == Stroke::Kind::move) all += "m" + std::to_string(stroke.x) + "," + std::to_string(stroke.y);
        else if (stroke.kind == Stroke::Kind::wheel) all += "w" + std::to_string(stroke.x);
        else all += std::string(stroke.up ? "-" : "+") + (stroke.kind == Stroke::Kind::unicode ? "U" : stroke.kind == Stroke::Kind::button ? "b" : stroke.extended ? "x" : "") + std::to_string(stroke.code);
    }
    return all;
}

// ---- one helper, one screen and one technician

struct World {
    std::shared_ptr<Stage> stage = std::make_shared<Stage>();
    std::shared_ptr<std::atomic<std::uint64_t>> now = std::make_shared<std::atomic<std::uint64_t>>(10'000'000);
    crypto::SigningPair viewer, stranger;
    staff_console::Key32 manifest{5};
    std::unique_ptr<ConsoleInput> input;
    InputPermit permission;
    staff_console::FrameId frame{};
    std::uint64_t taken_at = 0;
    std::uint32_t dispatches = 0, sequence = 0, elapsed = 0;
    std::uint8_t pictures = 0;
    std::vector<InputResult> results;

    explicit World(ScreenKind kind = ScreenKind::sign_in, bool ready = true) {
        crypto::make(viewer);
        crypto::make(stranger);
#ifdef FRONTERA_REAL
        const Verify real = signed_by; // Exactly what the product uses.
#else
        const Verify real = [](const staff_console::Key32& key, staff_console::Bytes text, const std::array<std::uint8_t, 64>& signature) { return crypto::verify(signature, text, key); };
#endif
        const Verify verify = [real, on = stage](const staff_console::Key32& key, staff_console::Bytes text, const std::array<std::uint8_t, 64>& signature) { on->checking(); return real(key, text, signature); };
        input = console_input([on = stage] { return std::make_unique<PlayedDesk>(on); }, [on = stage] { return std::make_unique<PlayedFocus>(on); }, [clock = now, on = stage] { on->timed(); return clock->load(); }, verify);
        permission.stamp = {1, 1};
        permission.kind = kind;
        permission.control = true;
        permission.session = 2;
        permission.helper = 5;
        permission.context = kind == ScreenKind::sign_in ? 3u : 0u;
        permission.page_revision = kind == ScreenKind::sign_in ? 1u : 0u;
        permission.desktop = stage->desktop = kind == ScreenKind::sign_in ? Desktop::winlogon : Desktop::standard;
        permission.layout = {1, 0, 1, L"monitor", 0, 0, 1920, 1080, 1, 96};
        permission.manifest = manifest;
        permission.viewer = viewer.open;
        permission.cancelled = [on = stage] { return on->cancelled.load(); };
        if (kind == ScreenKind::ordinary) {
            permission.panel_proof = [on = stage] { return on->panel ? std::optional<std::uint64_t>(0) : std::nullopt; };
            permission.interruptions = [on = stage] { return on->interruptions.load(); };
        }
        if (ready) { permit(); check(show(), "the technician sees the first picture"); }
    }
    ~World() { SetEvent(stage->go_on); SetEvent(stage->speak); }

    void permit(std::uint64_t lasts = 250'000) { permission.until = *now + lasts; input->permit(permission); }
    InputPicture picture() {
        InputPicture made;
        made.ref.session = permission.session;
        made.ref.helper = permission.helper;
        made.ref.desktop = permission.desktop;
        made.ref.stamp = permission.stamp;
        made.ref.context = permission.context;
        made.ref.layout = permission.layout;
        made.nonce.fill(++pictures);
        made.began_at = *now;
        made.page_revision = permission.page_revision;
        if (permission.kind == ScreenKind::sign_in) { const std::scoped_lock held(stage->lock); made.focus = stage->focus; }
        made.unbroken = [on = stage, was = stage->screen.load()] { on->comparing(); return on->late_news || on->screen == was; };
        return made;
    }
    static staff_console::FrameId id_of(const LinkId& nonce, std::uint8_t number) {
        staff_console::FrameId id{};
        id[7] = number;
        std::copy(nonce.begin(), nonce.end(), id.begin() + 8);
        return id;
    }
    std::vector<std::uint8_t> sign(staff_console::Message message, std::uint32_t painted = 0, const crypto::SigningPair* by = nullptr, const staff_console::Key32* of = nullptr) {
        const auto inner = staff_console::encode(message, staff_console::Direction::viewer_to_host);
        check(inner.has_value(), "the viewer writes only what it may");
        std::vector<std::uint8_t> proof(staff_console::proof_magic.begin(), staff_console::proof_magic.end());
        staff_console::detail::write32(proof, painted);
        proof.insert(proof.end(), inner->begin(), inner->end());
        proof.resize(proof.size() + 64);
        const staff_console::SignedText text(of ? *of : manifest, proof);
        crypto::Signature signature{};
        check(crypto::sign(signature, text.view(), (by ? *by : viewer).secret), "and signs it");
        std::copy(signature.begin(), signature.end(), proof.end() - 64);
        return proof;
    }
    staff_console::Message message(staff_console::Op op) const {
        staff_console::Message made;
        made.op = op;
        made.generation = permission.stamp.generation;
        made.mapping = permission.stamp.mapping;
        made.frame = frame;
        return made;
    }
    bool show() { // A picture goes out, is painted, and the answer comes back.
        const auto made = picture();
        taken_at = made.began_at;
        input->published(made);
        frame = id_of(made.nonce, pictures);
        return input->painted({sign(message(staff_console::Op::ack))});
    }
    std::vector<std::uint8_t> event(const std::string& text, std::uint32_t number, std::optional<std::uint32_t> painted = std::nullopt) {
        auto made = message(staff_console::Op::input);
        made.input_sequence = number;
        made.elapsed_ms = elapsed;
        made.body.assign(text.begin(), text.end());
        return sign(made, painted.value_or(static_cast<std::uint32_t>((*now - taken_at) / 1'000)));
    }
    bool give(const std::vector<std::uint8_t>& proof) { return input->dispatch({++dispatches, proof, *now}); }
    // One whose times cannot be right, so it is refused as soon as it is here: painted before the picture was taken.
    std::vector<std::uint8_t> untimely(const std::string& text) { return event(text, ++sequence, static_cast<std::uint32_t>((*now - taken_at) / 1'000) + 6); }
    void pass(std::uint64_t us) { // The Agent renews its leave all the time.
        for (std::uint64_t step; us; us -= step) { step = std::min<std::uint64_t>(us, 80'000); *now += step; permit(); }
    }
    bool say(const std::string& text) { return give(event(text, ++sequence)); }
    static std::string key(const std::string& name, int code, bool down = true) { return "{\"type\":\"key\",\"key\":\"" + name + "\",\"vk\":" + std::to_string(code) + ",\"down\":" + (down ? "true}" : "false}"); }
    static std::string button(int number, bool down) { return "{\"type\":\"button\",\"button\":" + std::to_string(number) + ",\"down\":" + (down ? "true}" : "false}"); }
    static std::string move(int x, int y) { return "{\"type\":\"move\",\"x\":" + std::to_string(x) + ",\"y\":" + std::to_string(y) + "}"; }

    template <class F> bool until(F done, int limit_ms = 5'000) {
        for (const auto end = GetTickCount64() + static_cast<ULONGLONG>(limit_ms); GetTickCount64() < end;) {
            while (const auto result = input->completed()) results.push_back(*result);
            if (done()) return true;
            Sleep(0);
        }
        return false;
    }
    InputOutcome outcome() { // Of the event that was said last.
        check(until([&] { return results.size() >= dispatches; }), "every event has a result");
        check(results.back().dispatch == dispatches, "in their order");
        return results.back().outcome;
    }
    InputPlacement placement() { static_cast<void>(outcome()); return results.back().placement; } // Of the same one.
    bool took(InputPlacement where) { return outcome() == InputOutcome::delivered && placement() == where; }
    std::string typed() { const std::scoped_lock held(stage->lock); return spell(stage->landed); }
    void clear() { const std::scoped_lock held(stage->lock); stage->landed.clear(); }
    bool only_here(int screen = 1) { const std::scoped_lock held(stage->lock); return std::all_of(stage->landed.begin(), stage->landed.end(), [&](const auto& it) { return it.first == screen; }); }
    InputAccount settled() {
        check(until([&] { const auto it = input->account(); return it.work_settled && (it.inputs_released || it.delivery_doubted); }), "everything ends");
        return input->account();
    }
};

// ---- what a key becomes

void layouts() {
    const auto typed = [](Layout layout, bool caps, const std::string& name, int code) {
        World it;
        it.stage->layout = std::move(layout);
        it.stage->caps = caps;
        const bool accepted = it.say(World::key(name, code));
        const auto outcome = it.outcome();
        check((outcome == InputOutcome::delivered) == !it.typed().empty() && (accepted || outcome == InputOutcome::refused), "what is delivered was typed, and nothing else");
        return it.typed();
    };
    check(typed(american(), false, "a", 65) == "+65 -65", "a letter");
    check(typed(american(), false, "A", 65) == "+42 +65 -65 -42", "a capital letter brings its own Shift");
    check(typed(american(), true, "a", 65) == "+42 +65 -65 -42" && typed(american(), true, "A", 65) == "+65 -65", "Caps Lock turns the two around");
    check(typed(american(), true, "1", 49) == "+49 -49" && typed(american(), true, "!", 49) == "+42 +49 -49 -42", "but not for digits");
    check(typed(american(), false, "\\\"", 222) == "+42 +222 -222 -42" && typed(american(), false, "_", 189) == "+42 +189 -189 -42", "punctuation with Shift");
    check(typed(american(), false, "5", 101) == "+53 -53", "a digit from the keypad is the digit");
    check(typed(german(), false, "z", 90) == "+89 -89" && typed(german(), false, "y", 89) == "+90 -90", "the character counts, not where the technician's own key is");
    check(typed(german(), false, "\xC3\xA4", 222) == "+222 -222" && typed(german(), true, "\xC3\xA4", 222) == "+42 +222 -222 -42", "a letter that only this layout has");
    check(typed(german(), false, "/", 191) == "+42 +55 -55 -42", "punctuation is somewhere else");
    check(typed(french(), false, "7", 55) == "+42 +55 -55 -42" && typed(french(), false, "a", 65) == "+81 -81", "digits that need Shift");
    for (const auto& [name, code] : {std::pair<std::string, int>{"@", 50}, {"\xE2\x82\xAC", 69}, {"\xC3\xB1", 78}, {"\xF0\x9F\x98\x80", 65}, {"^", 220}})
        check(typed(german(), false, name, code).empty(), "a character that this layout cannot make with one key and Shift: " + name);
    for (const auto& name : {"Dead", "Process", "Unidentified", "Enter"}) check(typed(american(), false, name, 65).empty(), std::string("a name that says nothing about the character: ") + name);
    {
        World it;
        it.stage->lies = true;
        it.say(World::key("a", 65));
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "a key that does not give this character after all");
    }
    {
        World it;
        it.stage->keyboard = false;
        it.say(World::key("a", 65));
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "nobody knows the layout");
    }
    check(!strokes_for(PlayedKeyboard(american(), false, false), 0x1F) && !strokes_for(PlayedKeyboard(american(), false, false), 0x1F600), "no control characters, and nothing beyond one unit");
}

// What can still happen at the very last moment.
thread_local bool somebody_else = false;
void last_moment() {
    int looks = 0;
    for (const bool in_time : {true, false}) { // Checking the signature takes nearly all of the time that a key has here, or all of it.
        World it;
        it.permit(900'000);
        it.stage->checking = [&, once = false]() mutable { if (!std::exchange(once, true)) *it.now += in_time ? 249'999 : 250'000; };
        check(it.say(World::key("a", 65)) == in_time, "a key counts from when it came, not from when it was checked");
        check((it.outcome() == InputOutcome::delivered) == in_time && it.typed().empty() != in_time, "and is typed only within that time");
    }
    for (const std::string what : {"a withdrawal", "another page", "the end of the permission", "a gap in the permission"}) {
        int moments = 0;
        const bool gap = what == "a gap in the permission"; // It ends the screen of a key. Only a move is lost alone.
        for (int at = 1;; ++at) { // At each single time that the typing thread asks for the time.
            World it;
            const auto own = std::this_thread::get_id();
            std::atomic<int> asked{0};
            std::atomic<bool> happened{false}, went_through{false};
            std::thread other;
            it.stage->timed = [&] {
                if (std::this_thread::get_id() == own || somebody_else || ++asked != at) return;
                happened = true;
                if (what == "the end of the permission") { *it.now += 250'000; went_through = true; return; }
                auto next = it.permission;
                if (what == "another page") next.page_revision = 2;
                if (gap) next.until = (*it.now += 100'000) + 250'000; // The old one has just ended. The move itself would still have time.
                other = std::thread([&, next] { somebody_else = true; if (what == "a withdrawal") it.input->withdraw(); else it.input->permit(next); went_through = true; });
                for (const auto end = GetTickCount64() + 200; !went_through && GetTickCount64() < end;) Sleep(0); // Nobody may hold it up now.
            };
            if (gap) it.permit(100'000);
            it.say(gap ? World::move(65'535, 65'535) : World::key("a", 65));
            const auto outcome = it.outcome();
            if (other.joinable()) other.join();
            if (!happened) { check(outcome == InputOutcome::delivered && it.typed() == (gap ? "m1919,1079" : "+65 -65"), "nothing happened, so it is typed"); break; }
            ++moments;
            check(outcome == InputOutcome::refused && it.typed().empty(), "nothing is typed after " + what + ", at moment " + std::to_string(at));
            const auto account = it.settled();
            check(account.started == 0 && account.finished == 0 && account.inputs_released, "and Windows was never asked");
        }
        check(moments >= 4, "before each of the two looks: " + std::to_string(moments));
        looks = moments;
    }
    // The Agent cancels while the panel is asked, which can wait for a lock of its own. Or somebody presses Stop on the panel while Windows
    // takes its time to say that the desktop is the same. Or either of them while the time is asked, which comes after both. At each
    // single time that it is asked.
    for (const auto& [stop, late] : {std::pair{false, false}, {true, false}, {false, true}, {true, true}}) {
        int moments = 0;
        for (int at = 1;; ++at) {
            World it(ScreenKind::ordinary);
            const auto own = std::this_thread::get_id();
            auto asked = std::make_shared<std::atomic<int>>(0);
            auto happened = std::make_shared<std::atomic<bool>>(false);
            const auto meanwhile = [=, stop = stop, on = it.stage.get()] {
                if (std::this_thread::get_id() == own || ++*asked != at) return;
                *happened = true;
                if (stop) ++on->interruptions; else on->cancelled = true; // The panel itself has not got any further than that, and still says that all is well.
            };
            if (late) it.stage->timed = meanwhile;
            else if (stop) it.stage->comparing = meanwhile;
            else it.permission.panel_proof = [=, on = it.stage] { meanwhile(); return on->panel ? std::optional<std::uint64_t>(0) : std::nullopt; };
            it.permit();
            it.say(World::key("a", 65));
            const auto outcome = it.outcome();
            if (!it.typed().empty() && at > 4) { check(outcome == InputOutcome::delivered || stop, "nothing happened before it, so it is typed"); break; }
            ++moments;
            check(*happened && outcome == InputOutcome::refused && it.typed().empty(), std::string("nothing is typed once ") + (stop ? "Stop was pressed" : "the Agent has cancelled") + ", at moment " + std::to_string(at));
        }
        check(moments >= 4, "before each of the two looks, on a desktop too: " + std::to_string(moments));
    }
    { // Somebody has the lock from the last look on. The key waits for nothing any more, so nothing can happen unseen.
        World it;
        const auto own = std::this_thread::get_id();
        std::atomic<int> asked{0};
        std::atomic<bool> has_it{false}, gives_it{false};
        std::thread other;
        const auto next = it.picture();
        it.stage->timed = [&] {
            if (somebody_else) { has_it = true; while (!gives_it) Sleep(0); return; }
            if (std::this_thread::get_id() == own || ++asked != looks) return;
            other = std::thread([&] { somebody_else = true; it.input->published(next); });
            while (!has_it) Sleep(0);
        };
        it.say(World::key("a", 65));
        for (const auto end = GetTickCount64() + 2'000; it.typed().empty() && GetTickCount64() < end;) Sleep(0);
        const bool typed = has_it && it.typed() == "+65 -65";
        gives_it = true;
        const auto outcome = it.outcome();
        if (other.joinable()) other.join();
        check(typed && outcome == InputOutcome::delivered, "between the last look and Windows there is no waiting");
    }
}

void sign_in() {
    World it;
    const auto press = [&](const std::string& name, int code) {
        it.clear();
        it.say(World::key(name, code));
        check(it.outcome() == InputOutcome::delivered, name + " is delivered");
        const auto typed = it.typed();
        it.say(World::key(name, code, false));
        check(it.outcome() == InputOutcome::delivered && it.typed() == typed, "letting go is done already");
        check(it.input->account().held == 0, "and nothing is ever held there");
        return typed;
    };
    check(press("Backspace", 8) == "+8 -8" && press("Enter", 13) == "+13 -13" && press(" ", 32) == "+32 -32", "the keys of a password box");
    check(press("ArrowLeft", 37) == "+x37 -x37" && press("Delete", 46) == "+x46 -x46" && press("Home", 36) == "+x36 -x36", "the ones that the keypad has as well");
    it.clear();
    for (const auto& name : {"c", "a", "n", "a", "r", "y"}) it.say(World::key(name, name[0] - 32));
    check(it.outcome() == InputOutcome::delivered && it.typed() == "+67 -67 +65 -65 +78 -78 +65 -65 +82 -82 +89 -89", "a word, in order");
    const auto account = it.settled();
    check(account.started == account.finished && account.last_dispatch == it.dispatches && account.started == 12 && !account.delivery_doubted, "the account counts what Windows was asked for");

    World button;
    button.say(World::move(32'768, 32'768));
    button.say(World::button(0, true));
    button.say(World::button(0, false));
    check(button.outcome() == InputOutcome::delivered && button.typed() == "m960,540 +b0 -b0", "a click on the page");

    World away; // Somebody opened the sign-in options. The technician's Enter was meant for something else.
    { const std::scoped_lock held(away.stage->lock); away.stage->focus->identity = {43}; }
    away.say(World::key("Enter", 13));
    check(away.outcome() == InputOutcome::refused && away.typed().empty() && away.input->ended(), "another box has the keyboard now");
    away.say(World::key("a", 65));
    check(away.outcome() == InputOutcome::refused && away.typed().empty(), "and the rest of the password goes nowhere");

    World open(ScreenKind::sign_in, false);
    open.stage->focus->masked = false;
    open.permit();
    check(open.show(), "a box that shows what is typed");
    open.say(World::key("a", 65));
    check(open.outcome() == InputOutcome::refused && open.typed().empty(), "gets no characters");

    World list(ScreenKind::sign_in, false);
    list.stage->focus = FocusShape{7, {}, 50000, false, false, {10, 10, 300, 40}};
    list.permit();
    list.show();
    list.say(World::key("Enter", 13));
    check(list.outcome() == InputOutcome::delivered, "a button of the page takes Enter");
    list.say(World::key(" ", 32));
    check(list.outcome() == InputOutcome::refused, "but no space, which is a character");
}

void curtain() {
    World it(ScreenKind::locked);
    it.say(World::key("Enter", 13));
    check(it.outcome() == InputOutcome::delivered && it.typed() == "+13 -13", "a key opens the curtain");
    it.say(World::move(0, 65'535));
    it.say(World::button(0, true));
    it.say(World::button(0, false));
    check(it.outcome() == InputOutcome::delivered && it.typed() == "+13 -13 m0,1079 +b0 -b0", "or a click");
    it.clear();
    it.say(World::key("a", 65));
    check(it.outcome() == InputOutcome::refused && it.typed().empty() && it.input->ended(), "but a password has no business there");
}

void desktop() {
    World it(ScreenKind::ordinary);
    it.say(World::key("Shift", 16));
    it.say(World::key("ArrowLeft", 37));
    it.say(World::key("ArrowLeft", 37));
    check(it.outcome() == InputOutcome::delivered && it.typed() == "+42 +x37 +x37" && it.input->account().held == 2 && !it.input->account().inputs_released, "keys are really held there, and repeat");
    it.say(World::key("ArrowLeft", 37, false));
    it.say(World::key("Shift", 16, false));
    check(it.outcome() == InputOutcome::delivered && it.typed() == "+42 +x37 +x37 -x37 -42" && it.settled().held == 0, "until they are let go");
    it.clear();
    it.say(World::key("\xE6\xBC\xA2", 65));
    it.say(World::key("\xF0\x9F\x98\x80", 65));
    check(it.outcome() == InputOutcome::delivered && it.typed() == "+U28450 -U28450 +U55357 -U55357 +U56832 -U56832", "any character, whatever the layout");
    it.clear();
    it.say(World::move(0, 0));
    it.say(World::move(65'535, 65'535));
    it.say(World::button(2, true));
    it.say(World::move(32'768, 0));
    it.say(World::button(2, false));
    it.say("{\"type\":\"wheel\",\"delta\":-240}");
    check(it.outcome() == InputOutcome::delivered && it.typed() == "m0,0 m1919,1079 +b2 m960,0 -b2 w-240", "the corners, a drag and the wheel");
    it.say(World::key("Shift", 16));
    it.say(World::button(0, true));
    it.clear();
    it.say("{\"type\":\"release\"}");
    check(it.outcome() == InputOutcome::delivered && it.settled().held == 0, "one word lets go of everything");
    it.say(World::key("Shift", 16, false));
    check(it.outcome() == InputOutcome::refused, "and then nothing is left to let go");
    it.say(World::key("Dead", 222));
    check(it.outcome() == InputOutcome::refused && !it.input->ended(), "a key that is not possible does not stop the others");
    it.say(World::key("a", 65));
    check(it.outcome() == InputOutcome::delivered, "which go on");

    World second(ScreenKind::ordinary, false); // A display to the left, turned by a quarter.
    second.permission.layout = {1, 0, 2, L"second", -1080, -200, 1080, 1920, 2, 144};
    second.permit();
    second.show();
    second.say(World::move(65'535, 0));
    second.say(World::move(0, 65'535));
    check(second.outcome() == InputOutcome::delivered && second.typed() == "m-1,-200 m-1080,1719", "real places on the display that the picture was of");

    World moved(ScreenKind::ordinary);
    moved.say(World::button(0, true));
    check(moved.outcome() == InputOutcome::refused, "no click before the technician has pointed somewhere");
    moved.say(World::move(100, 100));
    check(moved.outcome() == InputOutcome::delivered, "now it has");
    { const std::scoped_lock held(moved.stage->lock); moved.stage->cursor = Pixel{500, 500}; }
    moved.clear();
    moved.say(World::button(0, true));
    check(moved.outcome() == InputOutcome::refused && moved.typed().empty(), "somebody at the computer moved the pointer, so the click would hit something else");
    { const std::scoped_lock held(moved.stage->lock); moved.stage->cursor = Pixel{5'000, 500}; }
    moved.say("{\"type\":\"wheel\",\"delta\":120}");
    check(moved.outcome() == InputOutcome::refused && moved.typed().empty(), "and the wheel turns only on this display");
}

// ---- everything that has to be refused. Nothing of any of these may ever land.

void tab_requests() {
    using staff_console::Op;
    World it(ScreenKind::ordinary);
    std::function<bool()> pending;
    it.permission.move_tab = [&](bool down, std::function<bool()> allowed) {
        check(down, "the signed direction reached the panel");
        pending = std::move(allowed);
    };
    it.permit();
    auto move = it.message(Op::move_tab);
    move.down = true;
    auto proof = it.sign(move);
    auto altered = proof;
    altered[staff_console::signed_ack_bytes - staff_console::signature_bytes] ^= 1;
    const staff_console::Key32 other{6};
    check(!it.input->move_tab({altered}) && !it.input->move_tab({it.sign(move, 0, &it.stranger)}) &&
          !it.input->move_tab({it.sign(move, 0, nullptr, &other)}) && !it.input->move_tab({it.sign(it.message(Op::ack))}) && !pending,
          "neither a forged or foreign move nor a receipt can move Stop");
    it.stage->panel = false;
    check(!it.input->move_tab({proof}), "no current proof");
    it.stage->panel = true;
    it.permit(900'000);
    it.stage->checking = [&] { *it.now += 250'000; };
    check(!it.input->move_tab({proof}) && !pending, "signature checking counts against the local movement deadline");
    it.stage->checking = [] {};
    check(it.input->move_tab({proof}) && pending && pending() && !it.input->move_tab({proof}), "one signed move on a painted desktop");
    ++it.stage->interruptions;
    check(!pending(), "a local change wins over a queued request");
    it.stage->interruptions = 0;
    check(it.show() && !it.input->move_tab({proof}), "never on an old picture");
    move.frame = it.frame;
    it.permit(3'000'000);
    *it.now += 2'000'000;
    check(!it.input->move_tab({it.sign(move)}), "never on a stale capture");
    for (const auto age : {900'000, 1'000'000, 1'100'000, 1'999'999}) {
        it.permit(3'000'000);
        check(it.show(), "a resting desktop");
        *it.now += age;
        move.frame = it.frame;
        check(it.input->move_tab({it.sign(move)}) && pending(), "movement uses the same acquisition limit as typing");
        std::future<bool> checking;
        bool immediate = false;
        it.stage->checking = [&] {
            checking = std::async(std::launch::async, pending);
            immediate = checking.wait_for(std::chrono::milliseconds(500)) == std::future_status::ready;
        };
        check(it.show(), "a newer picture crossed the request");
        it.stage->checking = [] {};
        check(immediate && !checking.get(), "the panel declines instead of waiting for the input lock");
        check(pending(), "a crossing receipt alone does not cancel the move");
        *it.now += std::min(250'000, 2'000'000 - age);
        check(!pending(), "a crossing receipt never extends the original local or acquisition deadline");
    }
    World locked;
    locked.permission.move_tab = it.permission.move_tab;
    locked.permit();
    check(!locked.input->move_tab({locked.sign(locked.message(Op::move_tab))}), "no signed movement on a protected screen");
}

void refusals() {
    const auto refused = [](const std::string& what, const std::function<void(World&)>& change, ScreenKind kind = ScreenKind::sign_in, bool counts = true) {
        World it(kind);
        change(it);
        if (counts) it.say(kind == ScreenKind::locked ? World::key("Enter", 13) : World::key("a", 65));
        check(it.outcome() == InputOutcome::refused && it.typed().empty() && it.input->account().held == 0 && !it.input->account().delivery_doubted, "refused: " + what);
    };
    // Who the technician is.
    refused("a signature of somebody else", [](World& it) { auto made = it.message(staff_console::Op::input); made.input_sequence = 1; const auto text = World::key("a", 65); made.body.assign(text.begin(), text.end()); it.give(it.sign(made, 0, &it.stranger)); }, ScreenKind::sign_in, false);
    refused("a signature for another connection", [](World& it) { const staff_console::Key32 other{6}; auto made = it.message(staff_console::Op::input); made.input_sequence = 1; const auto text = World::key("a", 65); made.body.assign(text.begin(), text.end()); it.give(it.sign(made, 0, nullptr, &other)); }, ScreenKind::sign_in, false);
    refused("another key than the Agent has named", [](World& it) { it.permission.viewer = it.stranger.open; it.permit(); });
    refused("no key at all", [](World& it) { it.permission.viewer = {}; it.permit(); });
    for (const std::size_t place : {std::size_t{5}, std::size_t{30}, std::size_t{60}, std::size_t{90}, std::size_t{0}}) // The time, the picture, the number, the key, the signature.
        refused("one bit changed on the way, at " + std::to_string(place), [place](World& it) { auto proof = it.event(World::key("a", 65), 1); proof[place ? place : proof.size() - 1] ^= 1; it.give(proof); }, ScreenKind::sign_in, false);
    refused("an acknowledgment instead of an event", [](World& it) { it.give(it.sign(it.message(staff_console::Op::ack))); }, ScreenKind::sign_in, false);
    refused("something that is no record", [](World& it) { it.give(std::vector<std::uint8_t>(150, 7)); }, ScreenKind::sign_in, false);
    // Which picture.
    refused("a picture that this helper never gave out", [](World& it) { it.frame = World::id_of(LinkId{9, 9}, 1); });
    refused("a picture that nobody has painted yet", [](World& it) { const auto made = it.picture(); it.input->published(made); it.frame = World::id_of(made.nonce, it.pictures); });
    refused("the right number under another count", [](World& it) { it.frame[7] = 77; });
    refused("another screen", [](World& it) { ++it.permission.stamp.mapping; });
    refused("an earlier screen", [](World& it) { it.permission.stamp = {2, 2}; it.permit(); it.show(); it.permission.stamp = {1, 1}; });
    refused("a picture from four seconds ago", [](World& it) { for (int at = 0; at < 40; ++at) { *it.now += 100'000; it.permit(); it.input->published(it.picture()); } });
    refused("no new picture for two seconds", [](World& it) { *it.now += 2'000'000; it.permit(); });
    // When.
    refused("a permission that has run out", [](World& it) { *it.now += 250'000; });
    refused("an event that took a second", [](World& it) { const auto proof = it.event(World::key("a", 65), 1); it.pass(1'000'000); it.give(proof); }, ScreenKind::sign_in, false);
    refused("a picture and an event that took a second together", [](World& it) { it.pass(1'400'000); it.give(it.event(World::key("a", 65), 1, 400)); }, ScreenKind::sign_in, false);
    refused("a paint before the picture was taken", [](World& it) { it.give(it.event(World::key("a", 65), 1, 6)); }, ScreenKind::sign_in, false);
    refused("time that goes back", [](World& it) { it.elapsed = 500; it.say(World::key("Enter", 13)); check(it.outcome() == InputOutcome::delivered, "the first one"); it.clear(); it.elapsed = 499; });
    // What is allowed.
    refused("the Agent has taken it back", [](World& it) { it.stage->cancelled = true; });
    refused("a withdrawal", [](World& it) { it.input->withdraw(); });
    refused("only looking is allowed", [](World& it) { it.permission.control = false; it.permit(); });
    refused("after the end", [](World& it) { it.input->stop(); it.permit(); });
    refused("a Stop panel that nobody can see", [](World& it) { it.stage->panel = false; }, ScreenKind::ordinary);
    refused("a desktop without any panel", [](World& it) { it.permission.panel_proof = nullptr; it.permit(); }, ScreenKind::ordinary);
    // What Windows shows.
    for (const auto kind : {ScreenKind::sign_in, ScreenKind::locked, ScreenKind::ordinary}) {
        refused("another session, lock, desktop or display", [](World& it) { it.stage->facts = false; }, kind);
        refused("the input was away and came back", [](World& it) { it.stage->screen = 2; }, kind);
        refused("somebody holds Ctrl, Alt or the Windows key", [](World& it) { it.stage->modifiers = true; }, kind);
    }
    refused("somebody holds Shift", [](World& it) { it.stage->shift = true; });
    refused("somebody holds this very key", [](World& it) { it.stage->down.push_back({Stroke::Kind::scan, 65, false, false, 0, 0}); });
    refused("nothing has the keyboard", [](World& it) { const std::scoped_lock held(it.stage->lock); it.stage->focus.reset(); });
    refused("a window that stands higher", [](World& it) { it.stage->taken_over = true; }, ScreenKind::ordinary);

    { // A picture has to be of exactly what is allowed, or its answer counts for nothing.
        const std::pair<const char*, std::function<void(InputPicture&)>> bends[] = {
            {"another session", [](auto& it) { ++it.ref.session; }}, {"another helper", [](auto& it) { ++it.ref.helper; }}, {"another desktop", [](auto& it) { it.ref.desktop = Desktop::standard; }}, {"another page", [](auto& it) { ++it.ref.context; }},
            {"another display of the same size", [](auto& it) { it.ref.layout.target = 9; }}, {"another comparison", [](auto& it) { ++it.page_revision; }}, {"another screen", [](auto& it) { ++it.ref.stamp.mapping; }}};
        for (const auto& [what, bend] : bends) {
            World it(ScreenKind::sign_in, false);
            it.permit();
            auto made = it.picture();
            bend(made);
            it.input->published(made);
            it.frame = World::id_of(made.nonce, it.pictures);
            check(!it.input->painted({it.sign(it.message(staff_console::Op::ack))}), std::string("a picture of ") + what);
            it.say(World::key("a", 65));
            check(it.outcome() == InputOutcome::refused && it.typed().empty(), "and nothing is typed for it");
        }
        World it;
        const auto again = it.sign(it.message(staff_console::Op::ack));
        check(!it.input->painted({again}), "an answer counts once");
        const auto older = it.picture(), newer = it.picture();
        it.input->published(older);
        it.input->published(newer);
        it.frame = World::id_of(newer.nonce, it.pictures);
        check(!it.input->painted({it.sign(it.message(staff_console::Op::ack), 0, &it.stranger)}), "and only with the technician's signature");
        check(it.input->painted({it.sign(it.message(staff_console::Op::ack))}), "the newer picture is painted");
        it.frame = World::id_of(older.nonce, it.pictures);
        check(!it.input->painted({it.sign(it.message(staff_console::Op::ack))}), "never again one from before");
    }
    { // Repeated, missing and turned around.
        World it(ScreenKind::ordinary);
        const auto first = it.event(World::key("a", 65), 1), second = it.event(World::key("b", 66), 2), fourth = it.event(World::key("d", 68), 4), third = it.event(World::key("c", 67), 3);
        it.give(first);
        it.give(first);
        check(it.outcome() == InputOutcome::refused && it.typed() == "+U97 -U97", "an event counts once");
        it.give(second);
        it.give(fourth);
        check(it.outcome() == InputOutcome::refused && it.input->ended(), "one is missing, so this screen is over");
        it.give(third);
        check(it.outcome() == InputOutcome::refused && it.only_here() && it.typed().find("99") == std::string::npos && it.typed().find("100") == std::string::npos, "and nothing after the gap is typed");
    }
}

void limits() {
    {
        World it(ScreenKind::ordinary);
        int sent = 0;
        while (it.say(World::move(sent, sent)) && sent < 200) { check(it.outcome() == InputOutcome::delivered, "in order"); ++sent; }
        check(sent == 32 && it.input->ended(), "a flood ends the screen: " + std::to_string(sent));
        check(it.outcome() == InputOutcome::refused, "and what was too much is refused");
    }
    {
        World it(ScreenKind::ordinary);
        for (int at = 0; at < 300; ++at) { *it.now += 8'400; it.permit(); if (at % 40 == 39) it.show(); check(it.say(World::move(at, at)) && it.outcome() == InputOutcome::delivered, "a hundred and nineteen in a second go on for ever"); } // Each one arrives first. How busy this PC is says nothing here.
    }
    {
        World it(ScreenKind::ordinary);
        it.stage->hangs = true;
        it.say(World::key("Shift", 16));
        check(it.until([&] { return it.stage->hung.load(); }), "Windows does not come back");
        it.say(World::key("Shift", 16, false));
        for (int at = 0; at < 40; ++at) it.say("{\"type\":\"release\"}"); // Letting go never counts, but it cannot pile up for ever either.
        check(it.input->ended() && !it.input->account().work_settled, "what waits has a limit too");
        const auto began = GetTickCount64();
        it.input->stop();
        check(GetTickCount64() - began < 100, "Stop never waits for it");
        it.stage->hangs = false;
        SetEvent(it.stage->go_on);
        const auto account = it.settled();
        check(account.held == 0 && it.typed() == "+42 -42", "and the key is let go as soon as Windows is back");
    }
    {
        auto it = std::make_unique<World>(ScreenKind::ordinary);
        it->stage->hangs = true;
        it->say(World::key("a", 65));
        check(it->until([&] { return it->stage->hung.load(); }), "Windows hangs");
        const auto began = GetTickCount64();
        it->input.reset();
        check(GetTickCount64() - began < 1'500, "also the end does not wait for ever");
    }
}

// ---- the screen changes, or leave ends, at every single point of an event

void show_other_box(Stage& stage) { const std::scoped_lock held(stage.lock); stage.focus->identity = {43}; }

void barriers() {
    const InputStage stages[] = {InputStage::queued, InputStage::before_validation, InputStage::after_validation, InputStage::before_delivery, InputStage::after_delivery};
    const std::pair<const char*, std::function<void(World&)>> changes[] = {
        {"another desktop", [](World& it) { it.stage->screen = 2; }},
        {"a withdrawal", [](World& it) { it.input->withdraw(); }},
        {"a Stop", [](World& it) { it.input->stop(); }},
        {"the Agent's word", [](World& it) { it.stage->cancelled = true; }},
        {"the end of the permission", [](World& it) { *it.now += 250'000; }},
        {"a covered panel", [](World& it) { it.stage->panel = false; }},
        {"another page or session", [](World& it) { it.stage->facts = false; }},
        {"another box on the same page", [](World& it) { show_other_box(*it.stage); }},
    };
    int landed = 0, stopped = 0;
    for (const auto kind : {ScreenKind::sign_in, ScreenKind::ordinary})
        for (const auto stage : stages)
            for (const auto& [what, change] : changes)
                for (const bool tap : {true, false}) {
                    const bool box = what == std::string("another box on the same page");
                    if ((kind == ScreenKind::sign_in && what == std::string("a covered panel")) || (kind == ScreenKind::ordinary && box)) continue;
                    World it(kind);
                    it.stage->at = [&it, stage, change = change, done = false](InputStage here) mutable { if (here == stage && !std::exchange(done, true)) change(it); };
                    it.say(kind == ScreenKind::sign_in ? World::key(tap ? "a" : "Enter", tap ? 65 : 13) : tap ? World::key("a", 65) : World::key("Shift", 16));
                    const auto outcome = it.outcome();
                    const auto name = std::string(what) + " at " + std::to_string(static_cast<int>(stage));
                    const bool early = stage < InputStage::after_delivery, moved = what == std::string("another desktop");
                    const bool page = kind == ScreenKind::sign_in, stays_down = !page && !tap, back = what == std::string("a withdrawal") || what == std::string("a Stop");
                    if (early) check(outcome == InputOutcome::refused && it.placement() == InputPlacement::same && it.typed().empty(), "nothing is typed after " + name);
                    else if (moved && stays_down) check(outcome == InputOutcome::unknown, "a key that went down may still be down after " + name);
                    else {
                        const auto where = moved ? InputPlacement::closed : page && tap && back ? InputPlacement::withdrawn : page && tap && box ? InputPlacement::changed : InputPlacement::same;
                        check(it.took(where) && it.only_here(), "Windows had taken all of it, and where it ended up is told apart from that, with " + name);
                        if (where != InputPlacement::same && !back) check(it.input->ended(), "and the technician looks again after " + name);
                    }
                    (it.typed().empty() ? stopped : landed) += 1;
                    it.input->withdraw();
                    const auto account = it.settled();
                    if (moved && !early && stays_down) {
                        check(account.delivery_doubted && account.held == 1 && !account.inputs_released, "a key that was held there is not let go on another desktop, and that stays in the account");
                        const std::scoped_lock lock(it.stage->lock);
                        check(std::none_of(it.stage->landed.begin(), it.stage->landed.end(), [&](const auto& one) { return one.second.up; }), "nothing is let go that the other desktop never saw going down");
                    } else check(account.held == 0 && account.inputs_released && !account.delivery_doubted && it.only_here(), "and nothing is down or in doubt, after " + name);
                    check(account.started == account.finished && account.started == (early ? 0u : 1u), "every event that Windows was asked for has an end, and no other one counts");
                }
    check(landed == 28 && stopped == 112, "both sides were tried: " + std::to_string(landed) + ", " + std::to_string(stopped));
}

// Letting go at every possible moment of a switch. The end of a key arrives at most once, and when nobody can say where, the
// account says that.
void releases() {
    const auto ups = [](World& it) { const std::scoped_lock lock(it.stage->lock); return std::count_if(it.stage->landed.begin(), it.stage->landed.end(), [](const auto& one) { return one.second.up; }); };
    const std::pair<const char*, std::function<void(World&)>> ways[] = {
        {"its own end", [](World& it) { it.say(World::key("Shift", 16, false)); }},
        {"one word for everything", [](World& it) { it.say("{\"type\":\"release\"}"); }},
        {"a withdrawal", [](World& it) { it.input->withdraw(); }},
    };
    for (const auto& [way, let_go] : ways)
        for (const auto moment : {-1, static_cast<int>(InputStage::queued), static_cast<int>(InputStage::before_validation), static_cast<int>(InputStage::after_validation), static_cast<int>(InputStage::before_delivery), static_cast<int>(InputStage::after_delivery)}) {
            if (way == std::string("a withdrawal") && (moment == 0 || moment == 1)) continue; // That is no event, so it passes neither.
            World it(ScreenKind::ordinary);
            it.say(World::key("Shift", 16));
            check(it.outcome() == InputOutcome::delivered && it.input->account().held == 1, "a key is held");
            const std::function<void()> away = [&it, done = false]() mutable { if (!std::exchange(done, true)) it.stage->screen = 2; };
            if (moment < 0) it.stage->amid = away; else it.stage->at = [away, moment](InputStage here) { if (static_cast<int>(here) == moment) away(); };
            let_go(it);
            const auto name = std::string(way) + " at " + std::to_string(moment);
            if (way != std::string("a withdrawal")) check(it.outcome() == InputOutcome::unknown, "nobody vouches for " + name);
            const bool asked = moment < 0 || moment == static_cast<int>(InputStage::after_delivery);
            check(it.until([&] { return it.input->account().delivery_doubted; }) && it.input->account().held == 1 && !it.input->account().inputs_released, "the key stays in the account after " + name);
            check(ups(it) == (asked ? 1 : 0), "Windows was asked once or never");
            it.stage->screen = 1; // It looks just like before.
            it.input->withdraw();
            Sleep(50);
            const auto account = it.settled();
            check(account.held == 1 && !account.inputs_released && account.delivery_doubted && ups(it) == (asked ? 1 : 0), "and nobody tries again after " + name);
        }
    for (const bool press : {true, false}) { // The news of a switch can take a moment.
        World it(ScreenKind::ordinary);
        it.stage->late_news = true;
        if (!press) { it.say(World::key("Shift", 16)); check(it.outcome() == InputOutcome::delivered, "a key is held"); }
        it.stage->amid = [&it] { it.stage->screen = 2; };
        it.say(World::key("Shift", 16, press));
        check(it.outcome() == InputOutcome::unknown && it.input->account().delivery_doubted && it.input->account().held == 1, "nobody vouches for it before the news is there");
    }
    { // Windows does not take the end of a key at first. It is asked again, and only then anybody hears what became of it.
        for (const bool ever : {true, false}) {
            World it(ScreenKind::ordinary);
            it.say(World::key("Shift", 16));
            check(it.outcome() == InputOutcome::delivered, "a key is held");
            int asked = 0;
            it.stage->amid = [&] { if (ever && ++asked == 4) it.stage->takes = 1'000; };
            it.stage->takes = 0;
            it.say(World::key("Shift", 16, false));
            check(it.outcome() == (ever ? InputOutcome::delivered : InputOutcome::unknown), "the result is final");
            const auto account = it.settled();
            check(account.held == (ever ? 0 : 1) && account.inputs_released == ever && account.delivery_doubted == !ever && it.input->ended() == !ever, "and the account says the same");
        }
    }
}

// The end of a key or of a click that is refused. Nothing may stay down because of that, on no screen.
void late_releases() {
    const auto shift = World::key("Shift", 16, false), word = std::string("{\"type\":\"release\"}");
    const auto gone = [](World& it, const std::string& typed, const std::string& what) {
        check(it.input->ended(), what + " ends the screen");
        const auto account = it.settled();
        check(account.held == 0 && account.inputs_released && !account.delivery_doubted && it.typed() == typed, "and what was held is let go at once: " + it.typed());
        it.permit();
    };
    const std::pair<const char*, std::function<void(World&)>> ways[] = {
        {"an end that took too long", [=](World& it) { const auto late = it.event(shift, ++it.sequence); it.pass(1'000'000); it.give(late); }},
        {"an end whose times cannot be right", [=](World& it) { it.give(it.untimely(shift)); }},
        {"an end for a picture from before", [=](World& it) { const auto late = it.event(shift, ++it.sequence); it.show(); it.give(late); }},
        {"a late word for everything", [=](World& it) { it.give(it.untimely(word)); }},
        {"something that nobody can read", [](World& it) { it.say(World::key("Dead", 222, false)); }},
    };
    for (const auto& [what, late] : ways) {
        World it(ScreenKind::ordinary);
        it.say(World::key("Shift", 16));
        check(it.outcome() == InputOutcome::delivered, "held");
        late(it);
        check(it.outcome() == InputOutcome::refused, std::string("refused: ") + what);
        gone(it, "+42 -42", what);
    }
    {
        World it(ScreenKind::ordinary);
        it.say(World::move(0, 0));
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::delivered, "a button is down");
        it.give(it.untimely(World::button(0, false)));
        gone(it, "m0,0 +b0 -b0", "the late end of a click");
    }
    { // The beginning is still under way. Nobody knows yet whether it arrives.
        World it(ScreenKind::ordinary);
        it.stage->hangs = true;
        it.say(World::key("Shift", 16));
        check(it.until([&] { return it.stage->hung.load(); }), "Windows takes its time");
        it.give(it.untimely(shift));
        check(it.input->ended(), "the screen ends all the same");
        it.stage->hangs = false;
        SetEvent(it.stage->go_on);
        check(it.settled().held == 0 && it.typed() == "+42 -42", "and the key is let go as soon as it is down");
    }
    { // Nothing of these was ever down.
        World it(ScreenKind::ordinary);
        it.say(World::key("Shift", 16));
        it.give(it.untimely(World::key("Enter", 13, false)));
        it.say(World::key("a", 65));
        it.give(it.untimely(World::key("a", 65, false)));
        check(it.outcome() == InputOutcome::refused && !it.input->ended() && it.input->account().held == 1, "the end of another key, or of a character, changes nothing");
        it.say(shift);
        check(it.outcome() == InputOutcome::delivered && it.settled().held == 0, "and the desktop goes on");
    }
}

// A waiting event expires at its original permit or 250 ms, whichever arrives first. Continuous renewal never extends it.
void waiting() {
    const auto permit = [](World& it, std::uint64_t lasts) { it.permit(lasts); };
    struct Case { const char* what; std::function<void(World&)> happens; bool typed, goes_on; std::uint64_t initial = 100'000; };
    const Case cases[] = { // What happens meanwhile, whether the letter is typed, and whether the screen goes on.
        {"nothing", [](World&) {}, true, true},
        {"another box, and the technician sees that", [](World& it) { show_other_box(*it.stage); check(it.show(), "the new picture is painted"); }, false, false},
        {"almost a quarter of a second, with leave all the time", [](World& it) { it.pass(249'999); }, true, true, 300'000},
        {"a quarter of a second, with leave all the time", [](World& it) { it.pass(250'000); }, false, false, 300'000},
        {"renewed, before the original cutoff", [=](World& it) { *it.now += 99'999; permit(it, 100'000); }, true, true},
        {"renewed, at the original cutoff", [=](World& it) { *it.now += 99'999; permit(it, 100'000); ++*it.now; }, false, false},
        {"leave ends", [](World& it) { *it.now += 100'000; }, false, false},
        {"leave ends, and new leave comes at the same moment", [=](World& it) { *it.now += 100'000; permit(it, 100'000); }, false, false},
        {"a withdrawal, and then leave for the next screen", [=](World& it) { it.input->withdraw(); it.permission.stamp = {2, 2}; permit(it, 250'000); }, false, true},
    };
    for (const bool at_the_end : {false, true}) // The letter waits for its turn, or it is the one that is about to be typed.
        for (const auto& [what, happens, typed, goes_on, initial] : cases) {
            World it;
            permit(it, initial);
            std::atomic<bool> there{false}, go{false};
            it.stage->at = [&, at_the_end, done = false](InputStage here) mutable { if (here == (at_the_end ? InputStage::before_delivery : InputStage::queued) && !std::exchange(done, true)) { there = true; while (!go) Sleep(0); } };
            if (!at_the_end) it.say(World::move(10, 10)); // Nobody misses this one when it is refused.
            if (at_the_end) it.say(World::key("a", 65));
            check(it.until([&] { return there.load(); }), "one is on its way");
            if (!at_the_end) check(it.say(World::key("a", 65)), "in time when it came");
            happens(it);
            go = true;
            const auto name = std::string(at_the_end ? "at the last moment: " : "in the queue: ") + what;
            check(it.outcome() == (typed ? InputOutcome::delivered : InputOutcome::refused) && (it.typed().find("+65 -65") != std::string::npos) == typed, name);
            check(it.input->ended() == !goes_on, "and the technician looks again if something is missing, " + name);
            check(!it.input->account().delivery_doubted && it.settled().held == 0, "without any doubt, " + name);
        }
    { // A gap with only a move in it costs nothing but the move, and one without anything nothing at all.
        World it(ScreenKind::ordinary);
        std::atomic<bool> there{false}, go{false};
        it.stage->at = [&, done = false](InputStage here) mutable { if (here == InputStage::queued && !std::exchange(done, true)) { there = true; while (!go) Sleep(0); } };
        it.say(World::move(10, 10));
        check(it.until([&] { return there.load(); }), "a move is on its way");
        *it.now += 250'000;
        it.permit();
        go = true;
        check(it.outcome() == InputOutcome::refused && it.typed().empty() && !it.input->ended(), "it goes nowhere");
        *it.now += 300'000;
        it.permit();
        it.say(World::key("a", 65));
        check(it.outcome() == InputOutcome::delivered, "and the screen goes on");
    }
}

// The way of a picture to the technician and of an event back may take a second, for somebody who is far away. The Agent's leave is
// for a quarter of a second at most and has nothing to do with that.
void far_away() {
    const std::tuple<std::uint64_t, std::uint32_t, bool> trips[] = {{0, 0, true}, {222'000, 0, true}, {999'000, 0, true}, {1'000'000, 0, false}, {1'499'000, 500, true}, {1'500'000, 500, false}};
    for (const auto kind : {ScreenKind::sign_in, ScreenKind::ordinary})
        for (const auto& [since, painted, good] : trips) {
            World it(kind);
            it.pass(since);
            it.give(it.event(World::key("a", 65), ++it.sequence, painted));
            check(it.outcome() == (good ? InputOutcome::delivered : InputOutcome::refused) && it.typed().empty() == !good, std::to_string(since / 1'000 - painted) + " ms on the way");
        }
    { // All of that was before it came. Here it still has its own quarter of a second.
        World it;
        it.stage->at = [&it, done = false](InputStage here) mutable { if (here == InputStage::before_delivery && !std::exchange(done, true)) it.pass(249'000); };
        it.pass(999'000);
        it.give(it.event(World::key("a", 65), ++it.sequence, 0));
        check(it.outcome() == InputOutcome::delivered, "a long way and a wait");
    }
    { // A password of twenty letters, one every sixty milliseconds, with the trips that were measured and more.
        World it;
        for (int at = 0; at < 20; ++at) {
            it.pass(60'000);
            if (at % 3 == 0) check(it.show(), "pictures go on");
            it.pass(40'000 + at * 5'000);
            const std::string letter(1, static_cast<char>('a' + at));
            it.give(it.event(World::key(letter, 65 + at), ++it.sequence, 0));
            check(it.outcome() == InputOutcome::delivered, "letter " + std::to_string(at + 1));
        }
    }
}

// After a character. Windows has taken all of it, so no key is in doubt whatever anybody finds out. Where it went is another question, and
// only what was really seen says that the box still has the keyboard.
void last_character() {
    const auto set = [](World& it, const FocusShape& shape) { const std::scoped_lock held(it.stage->lock); it.stage->focus = shape; };
    const FocusShape button{7, {50}, 50000, false, false, {10, 60, 60, 80}}, desktop{1, {}, 50033, false, false, {0, 0, 1920, 1080}}, other{7, {43}, 50004, true, true, {10, 10, 300, 40}};
    auto nameless = FocusShape{7, {}, 50004, true, true, {10, 10, 300, 40}};
    constexpr int for_ever = 1'000'000;
    using Where = InputPlacement;
    const std::tuple<const char*, std::function<void(World&)>, Where> cases[] = {
        {"nothing has changed", [](World&) {}, Where::same},
        {"nobody ever says what has the keyboard", [](World& it) { it.stage->silent = for_ever; }, Where::unanswered},
        {"it takes three questions, and then the box still has it", [](World& it) { it.stage->silent = 3; }, Where::same},
        {"it takes three questions, and then another box has it", [=](World& it) { set(it, other); it.stage->silent = 3; }, Where::changed},
        {"another box has it at once", [=](World& it) { set(it, other); }, Where::changed},
        {"the box is gone, and nobody says more", [](World& it) { it.stage->closed = true; it.stage->silent = for_ever; }, Where::closed},
        {"the box is gone, and another one has the keyboard", [=](World& it) { it.stage->closed = true; set(it, other); }, Where::changed},
        {"another control of the page has the keyboard", [=](World& it) { set(it, button); }, Where::changed},
        {"Windows names a control for a page that does not answer", [=](World& it) { set(it, button); it.stage->answered = false; }, Where::unanswered},
        {"Windows names only its own desktop window", [=](World& it) { set(it, desktop); }, Where::unanswered},
        {"a box that will not say which one it is", [=](World& it) { set(it, nameless); }, Where::unanswered},
        {"Windows has gone on to the desktop", [](World& it) { it.stage->silent = for_ever; it.stage->signs_in = true; }, Where::closed},
        {"the desktop changes before anybody could ask", [](World& it) { it.stage->signed_in = true; }, Where::closed},
        {"the input was away and is back", [](World& it) { it.stage->silent = for_ever; it.stage->screen = 2; }, Where::closed},
        {"the question never comes back", [](World& it) { it.stage->mute = true; }, Where::unanswered},
        {"the question never comes back, and Windows goes on to the desktop", [](World& it) { it.stage->mute = it.stage->signs_in = true; }, Where::closed},
        {"somebody takes it back before anybody asks", [](World& it) { it.input->withdraw(); }, Where::withdrawn},
        {"this helper is asked to leave", [](World& it) { it.input->stop(); }, Where::withdrawn},
    };
    for (const auto& [name, keys] : {std::pair<const char*, const char*>{"7", "+55 -55"}, {"A", "+42 +65 -65 -42"}}) // Shift belongs to a character that needs it.
        for (const auto& [what, happens, where] : cases) {
            World it;
            InputAccount books;
            ULONGLONG began = 0;
            it.stage->at = [&, happens = happens](InputStage here) {
                if (here != InputStage::after_delivery) return;
                books = it.input->account(); // Before anybody has asked anything.
                began = GetTickCount64();
                happens(it);
            };
            it.say(World::key(name, name[0] == '7' ? 55 : 65));
            check(it.outcome() == InputOutcome::delivered && it.typed() == keys, std::string("Windows has taken the whole character: ") + what);
            const auto took = GetTickCount64() - began;
            check(it.placement() == where, std::string("and where it went is told apart from that: ") + what + ", not " + std::to_string(static_cast<int>(it.placement())));
            check(books.started == 1 && books.finished == 1 && books.held == 0 && !books.delivery_doubted, std::string("the books were written before anybody asked: ") + what);
            check(where == Where::unanswered ? took >= 280 && took < 1'000 : took < 280, std::string("the question has its time and no more: ") + what + ", " + std::to_string(took) + " ms");
            const auto account = it.settled();
            check(!account.delivery_doubted && account.held == 0 && account.inputs_released && account.started == account.finished, std::string("no key is in doubt: ") + what);
            check(it.input->ended() == (where != Where::same && where != Where::withdrawn), std::string("and only a page that is certainly the same goes on: ") + what);
        }
    { // Only a character is followed. Every other key ends with its desktop or not at all.
        World it;
        it.say(World::key("Enter", 13));
        check(it.took(Where::same) && it.stage->questions == 0, "nobody asks after Enter");
        World gone;
        gone.stage->at = [&](InputStage here) { if (here == InputStage::after_delivery) gone.stage->signed_in = true; };
        gone.say(World::key("Enter", 13));
        check(gone.took(Where::closed) && gone.input->ended() && !gone.settled().delivery_doubted, "but a desktop that has gone is seen");
        World curtain(ScreenKind::locked); // Enter opens the curtain, and the sign-in page can be there before anybody looks again.
        curtain.stage->at = [&](InputStage here) { if (here == InputStage::after_delivery) curtain.stage->screen = 2; };
        curtain.say(World::key("Enter", 13));
        check(curtain.took(Where::closed) && curtain.input->ended() && !curtain.settled().delivery_doubted, "also behind the curtain");
    }
}

// A question that does not come back holds nobody up, and its late answer counts for nothing.
void questions() {
    const auto asked = [](World& it) {
        it.stage->mute = true;
        it.say(World::key("7", 55));
        check(it.until([&] { return it.stage->muted.load(); }), "somebody asks, and no answer comes");
    };
    for (const std::string what : {"a Stop", "a withdrawal", "a silent line"}) {
        World it;
        asked(it);
        const auto began = GetTickCount64();
        if (what == "a Stop") it.input->stop(); else if (what == "a withdrawal") it.input->withdraw(); else it.input->suspend();
        const auto account = it.settled();
        check(GetTickCount64() - began < 100 && account.inputs_released && !account.delivery_doubted && account.held == 0, what + " waits for nothing, and the account is there at once");
        check(account.stuck, "and the first one already says that a question is still out");
        SetEvent(it.stage->speak);
        check(it.until([&] { return !it.input->account().stuck; }) && it.typed() == "+55 -55", "which is over once it is back. Nobody hears what it says");
        check(it.took(InputPlacement::withdrawn) && it.typed() == "+55 -55", "the character was taken, and nobody looks for it after " + what);
        if (what == "a silent line") check(it.input->ended(), "nobody goes on with a password whose last letter was lost sight of");
    }
    for (const bool withdrawn : {true, false}) { // It does not even come back before the key.
        World it;
        it.stage->mute_first = true;
        it.say(World::key("7", 55));
        check(it.until([&] { return it.stage->muted.load(); }), "somebody asks which box has the keyboard, and no answer comes");
        const auto began = GetTickCount64();
        if (withdrawn) it.input->withdraw();
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "nothing is typed into a box that nobody can name");
        const auto took = GetTickCount64() - began;
        check(took < (withdrawn ? 100u : 600u), "and nobody waits long for that: " + std::to_string(took) + " ms");
        const auto account = it.settled();
        check(account.started == 0 && account.inputs_released && !account.delivery_doubted && it.input->ended() == !withdrawn, "Windows was never asked for a key");
        check(account.stuck, "the first account already says that the question is still out, whoever has given it up");
        SetEvent(it.stage->speak);
        check(it.until([&] { return !it.input->account().stuck; }) && it.outcome() == InputOutcome::refused && it.typed().empty(), "and its late answer types nothing");
    }
    { // The next digit is there already.
        World it;
        asked(it);
        const auto began = GetTickCount64();
        it.say(World::key("8", 56));
        check(it.outcome() == InputOutcome::refused && it.typed() == "+55 -55" && GetTickCount64() - began < 600, "it waits no longer than the question may, and then goes nowhere");
        check(it.results.front().outcome == InputOutcome::delivered && it.results.front().placement == InputPlacement::unanswered, "after the first one, which nobody could follow");
    }
    { // The next screen. The answer from before says that another box has the keyboard, and comes only now.
        World it;
        it.stage->at = [&, done = false](InputStage here) mutable {
            if (here != InputStage::after_delivery || std::exchange(done, true)) return;
            { const std::scoped_lock held(it.stage->lock); it.stage->focus->identity = {43}; }
            it.stage->mute = true;
        };
        it.say(World::key("7", 55));
        check(it.took(InputPlacement::unanswered), "a character that nobody could follow");
        { const std::scoped_lock held(it.stage->lock); it.stage->focus->identity = {42}; }
        it.permission.stamp = {2, 2};
        it.sequence = 0;
        it.permit();
        check(it.show() && !it.input->ended(), "the next screen begins");
        it.clear();
        it.say(World::key("8", 56));
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "one question at a time, so nothing is typed while that one is out");
        it.permission.stamp = {3, 3};
        it.sequence = 0;
        it.permit();
        check(it.show(), "and the one after that");
        it.say(World::key("9", 57));
        Sleep(50); // The key waits for its own question by now.
        SetEvent(it.stage->speak);
        check(it.took(InputPlacement::same) && it.typed() == "+57 -57" && !it.input->ended(), "the late answer is thrown away, and the key has one of its own");
        check(!it.settled().delivery_doubted && !it.input->account().stuck, "with nothing in doubt");
    }
    for (const bool desktop : {false, true}) { // Somebody knows more before the answer is there: the page is gone, or the answer comes in time after all.
        World it;
        it.stage->mute = true;
        if (desktop) it.stage->signs_in = true;
        it.say(World::key("7", 55));
        check(it.until([&] { return it.stage->muted.load(); }), "somebody asks");
        if (!desktop) SetEvent(it.stage->speak);
        check(it.took(desktop ? InputPlacement::closed : InputPlacement::same) && it.settled().stuck == desktop, "a question that nobody needs any more is still out, and one that was answered is not");
    }
    { // It never comes back. That says nothing about any key, but this helper is of no more use.
        World it;
        asked(it);
        check(!it.input->account().stuck, "somebody still waits for it");
        check(it.took(InputPlacement::unanswered) && it.input->account().stuck, "and then nobody does any more");
        it.input->withdraw();
        const auto account = it.settled();
        check(account.work_settled && account.inputs_released && !account.delivery_doubted && account.held == 0, "the keys are accounted for all the same");
        const auto began = GetTickCount64();
        it.input.reset();
        check(GetTickCount64() - began < 1'500, "and the end does not wait for it for ever");
    }
}

// The line is silent. Everything is let go, and only a picture that begins afterwards counts again.
void silence() {
    const auto shift = World::key("Shift", 16, false);
    {
        World it(ScreenKind::ordinary);
        it.input->resume(); // Nobody was silent. This changes nothing.
        it.say(World::key("Shift", 16));
        it.say(World::move(0, 0));
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::delivered && it.input->account().held == 2, "a key and a button are held");
        const auto travelling = it.picture(); // On its way to the technician.
        it.input->published(travelling);
        it.input->suspend();
        const auto account = it.settled();
        check(account.held == 0 && account.inputs_released && !account.delivery_doubted && !it.input->ended(), "both are let go, and the screen stays");
        const auto ended = it.typed();
        check(ended == "+42 m0,0 +b0 -42 -b0", "in full: " + ended);
        it.clear();
        for (const auto& late : {shift, World::button(0, false), World::key("a", 65), World::move(5, 5)}) {
            it.say(late);
            check(it.outcome() == InputOutcome::refused && it.typed().empty() && !it.input->ended(), "what was on its way has a result and goes nowhere");
        }
        it.frame = World::id_of(travelling.nonce, it.pictures);
        check(!it.input->painted({it.sign(it.message(staff_console::Op::ack))}), "a picture from before can be painted, but it counts for nothing here");
        it.say(World::key("a", 65));
        check(it.outcome() == InputOutcome::refused, "so nothing is typed on it");
        check(!it.show(), "nor one that was begun in the same moment");
        it.input->resume(); // The peer knows now.
        it.say(World::key("a", 65));
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "that alone is not enough either");
        *it.now += 1;
        it.permit();
        check(it.show(), "one that was begun after that counts");
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "no click before the technician has pointed somewhere again");
        it.say(World::key("b", 66));
        it.say(World::move(0, 0));
        it.say(World::button(0, true));
        it.say(World::button(0, false));
        check(it.outcome() == InputOutcome::delivered && it.typed() == "+U98 -U98 m0,0 +b0 -b0" && !it.input->ended(), "and then everything goes on, with the numbers of before");
        it.say(shift);
        check(it.outcome() == InputOutcome::refused && !it.input->ended(), "the end of a key that is up already changes nothing");
        it.input->suspend();
        check(it.settled().inputs_released && !it.input->ended(), "the line can fall silent again, also with nothing to let go");
    }
    { // A lock or sign-in page with nothing lost stays as well. One with a key missing does not.
        World it;
        it.say(World::key("a", 65));
        check(it.outcome() == InputOutcome::delivered, "a letter of a password");
        it.input->suspend();
        check(it.settled().inputs_released && !it.input->ended(), "nothing was lost");
        it.input->resume();
        *it.now += 1;
        it.permit();
        check(it.show(), "the same page again");
        it.say(World::key("a", 65, false));
        it.say(World::key("b", 66));
        check(it.took(InputPlacement::same) && it.typed() == "+65 -65 +66 -66", "and the word goes on");
        it.input->suspend();
        it.say(World::key("c", 67));
        check(it.outcome() == InputOutcome::refused && it.input->ended(), "a letter that is lost ends the page, as always");
    }
    { // The technician's own pointer can be anywhere by now. No move has come since then.
        World it(ScreenKind::ordinary);
        it.say(World::move(0, 0));
        check(it.outcome() == InputOutcome::delivered, "the technician points somewhere");
        it.input->suspend();
        *it.now += 1;
        it.permit();
        check(it.settled().inputs_released && it.show(), "the line is back");
        it.input->resume();
        it.clear();
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "a click needs a new place");
        it.say(World::move(0, 0));
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::delivered && it.typed() == "m0,0 +b0", "and then it works");
    }
    for (const auto kind : {ScreenKind::sign_in, ScreenKind::ordinary}) // One waits for its turn while another one is on its way. Nobody misses a move, but everybody a letter.
        for (const auto& first : {World::key("a", 65), World::move(0, 0)}) {
            World it(kind);
            std::atomic<bool> there{false}, go{false};
            it.stage->at = [&, done = false](InputStage here) mutable { if (here == InputStage::before_delivery && !std::exchange(done, true)) { there = true; while (!go) Sleep(0); } };
            it.say(first);
            it.say(World::key("b", 66));
            check(it.until([&] { return there.load(); }), "one is about to be typed");
            it.input->suspend();
            check(it.input->ended() == (kind == ScreenKind::sign_in), "a letter is lost, and only a password ends with that");
            go = true;
            check(it.outcome() == InputOutcome::refused && it.results.front().outcome == InputOutcome::refused && it.typed().empty(), "neither of them arrives");
            check(it.settled().inputs_released && it.input->ended() == (kind == ScreenKind::sign_in), "and nothing else changes");
        }
    { // Windows has the beginning of a key in its hands.
        World it(ScreenKind::ordinary);
        it.stage->hangs = true;
        it.say(World::key("Shift", 16));
        check(it.until([&] { return it.stage->hung.load(); }), "Windows takes its time");
        it.input->suspend();
        check(!it.input->account().work_settled && it.input->account().delivery_doubted, "nobody says that everything is let go");
        it.say(World::key("a", 65));
        it.stage->hangs = false;
        SetEvent(it.stage->go_on);
        const auto account = it.settled();
        check(account.held == 0 && !account.delivery_doubted && it.typed() == "+42 -42" && !it.input->ended(), "until the key is up again");
    }
    for (const bool ever : {true, false}) { // Windows does not let go at first, or never. A new picture is there meanwhile.
        World it(ScreenKind::ordinary);
        it.say(World::key("Shift", 16));
        check(it.outcome() == InputOutcome::delivered, "held");
        std::atomic<bool> stubborn{true};
        it.stage->takes = 0;
        if (ever) it.stage->amid = [&] { while (stubborn) Sleep(0); it.stage->takes = 1'000; };
        it.input->suspend();
        if (ever) {
            *it.now += 1;
            it.permit();
            check(it.show(), "painted");
            for (const auto& late : {World::key("a", 65), shift, std::string("{\"type\":\"release\"}")}) {
                it.say(late);
                check(it.outcome() == InputOutcome::refused && !it.input->ended(), "nothing is typed while a key is still down from before, and its own late end does not end the screen");
            }
            stubborn = false;
        }
        const auto account = it.settled();
        check(account.inputs_released == ever && account.delivery_doubted == !ever && account.held == (ever ? 0 : 1), "what became of the key is said truthfully");
        if (!ever) continue;
        it.say(World::key("c", 67));
        check(it.outcome() == InputOutcome::refused && !it.input->ended(), "the key is up and a new picture is painted, but the peer has not been told yet");
        it.input->resume();
        it.clear();
        it.say(World::key("b", 66));
        check(it.outcome() == InputOutcome::delivered && it.typed() == "+U98 -U98", "then it goes on");
    }
    { // It gives nobody leave, and takes none away.
        World it(ScreenKind::ordinary);
        it.input->withdraw();
        it.input->suspend();
        *it.now += 1;
        check(!it.show(), "a screen that is over stays over");
        World none(ScreenKind::ordinary);
        none.input->stop();
        none.input->suspend();
        check(none.settled().inputs_released, "also after the end");
    }
}

// A slow line may take up to twelve seconds to say that a picture was painted. Typing has much shorter limits, and they stay.
void receipts() {
    const std::tuple<std::uint64_t, bool, bool> trips[] = {{0, true, true}, {3'999'000, true, true}, {4'000'000, true, false}, {11'999'000, true, false}, {12'000'000, false, false}}; // The age of the picture, whether its receipt counts, and whether anybody may type on it.
    for (const auto kind : {ScreenKind::sign_in, ScreenKind::ordinary})
        for (const auto& [age, counts, types] : trips) {
            World it(kind, false);
            it.permit();
            const auto made = it.picture();
            const auto number = it.pictures;
            it.taken_at = made.began_at;
            it.input->published(made);
            for (std::uint64_t at = 100'000; at <= age; at += 100'000) { it.pass(100'000); it.input->published(it.picture()); } // Others go out all the while.
            it.pass(age - (*it.now - made.began_at));
            it.frame = World::id_of(made.nonce, number);
            const auto name = std::to_string(age / 1'000) + " ms";
            check(it.input->painted({it.sign(it.message(staff_console::Op::ack))}) == counts, "a receipt after " + name);
            it.say(World::key("a", 65)); // The technician has had it on the screen nearly all the time, so the way was short.
            check((it.outcome() == InputOutcome::delivered) == types && it.typed().empty() == !types, "and a key on that picture after " + name);
            if (types || kind == ScreenKind::sign_in) continue;
            it.pass(50'000);
            check(it.show(), "the next picture is quick");
            it.say(World::key("b", 66));
            check(it.outcome() == InputOutcome::delivered && it.typed() == "+U98 -U98", "and everything goes on with it");
        }
    for (const auto& [painted, good] : {std::pair<std::uint32_t, bool>{0, false}, {2'900, true}}) { // The receipt came quickly. The key says how long ago the picture was painted.
        World it(ScreenKind::ordinary);
        it.pass(3'000'000);
        it.give(it.event(World::key("a", 65), ++it.sequence, painted));
        check(it.outcome() == InputOutcome::refused, "no picture was taken for two seconds");
        it.input->published(it.picture());
        it.give(it.event(World::key("b", 66), ++it.sequence, painted));
        check((it.outcome() == InputOutcome::delivered) == good, "and the round trip still has its second");
    }
}

// Whether anything is down at all. Nothing else is ever said about it.
void watching() {
    using agent_link::Keys;
    struct Seen { Keys keys; int asked; };
    const KeyAccess good{true, true, true, 700, 70, 5};
    // Like Windows: what it will not speak of looks exactly like a key that is up, and the last error stays as it was. `change` happens
    // before the key with that number is asked, and whoever has no access then hears nothing but zero.
    const auto look = [&](const std::set<int>& down, const std::function<void(KeyAccess&)>& change = {}, int when = 0) {
        auto real = good;
        int asked = 0;
        if (change && when == 0) change(real);
        SetLastError(ERROR_SUCCESS);
        const auto keys = keys_held([&] { return real; }, [&](int key) {
            ++asked;
            if (change && key == when) change(real);
            return real.here && real.granted && real.beneath && down.contains(key);
        });
        check(GetLastError() == ERROR_SUCCESS, "nothing but these facts says that Windows has refused");
        return Seen{keys, asked};
    };
    const auto nothing = look({});
    check(nothing.keys == Keys::clear && nothing.asked == 254, "every key that Windows has is asked");
    for (int key = 1; key < 255; ++key) { // 1, 2, 4, 5 and 6 are the mouse buttons, whichever of them is the first one for this person.
        const auto one = look({key});
        check(one.keys == Keys::down && one.asked == 254, "one key is enough, and nothing shows which one");
    }
    const std::pair<const char*, std::function<void(KeyAccess&)>> losses[] = {
        {"this thread is not on the desktop in front", [](auto& it) { it.here = false; }}, {"without the right to watch", [](auto& it) { it.granted = false; }},
        {"a program in front that stands higher", [](auto& it) { it.beneath = false; }}, {"no window in front", [](auto& it) { it.process = it.thread = 0; }},
        {"nobody knows whose thread that is", [](auto& it) { it.thread = 0; }}, {"nobody can say whether anything has changed", [](auto& it) { it.interruptions.reset(); }}};
    const std::pair<const char*, std::function<void(KeyAccess&)>> changes[] = {
        {"another program", [](auto& it) { ++it.process; }}, {"another thread of it", [](auto& it) { ++it.thread; }}, {"away and back again", [](auto& it) { ++*it.interruptions; }}};
    for (const auto& down : {std::set<int>{}, {254}}) {
        for (const auto& [what, lose] : losses) {
            const auto never = look(down, lose);
            check(never.keys == Keys::unknown && never.asked == 0, std::string("Windows would not tell, so nobody asks: ") + what);
            for (const int when : {1, 100, 254}) check(look(down, lose, when).keys == Keys::unknown, std::string("and what it said until then is worth nothing: ") + what);
        }
        for (const auto& [what, change] : changes)
            for (const int when : {1, 100, 254}) check(look(down, change, when).keys == Keys::unknown, std::string("a scan that was interrupted is none: ") + what);
    }
}

// Two looks count as two only when there was time between them. The clock of a look does not show that, because the keyboard is asked
// last, and Windows can take its time with everything before it.
void pace() {
    using agent_link::Keys;
    struct Asked final : KeyWatch {
        std::uint64_t* now;
        std::uint64_t takes = 0;
        Keys says = Keys::clear;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> scans; // From and to.
        explicit Asked(std::uint64_t* clock) : now(clock) {}
        Keys read(Desktop) override { const auto began = *now; *now += takes; scans.emplace_back(began, *now); return says; }
    };
    std::uint64_t now = 5'000'000;
    auto made = std::make_unique<Asked>(&now);
    auto& asked = *made;
    const auto keyboard = paced_keys(std::move(made), [&] { return now; });
    for (const auto says : {Keys::clear, Keys::down, Keys::unknown}) // Whatever it has said, the next one waits.
        for (const std::uint64_t takes : {std::uint64_t{0}, std::uint64_t{300}, std::uint64_t{180'000}}) {
            now += 1'000'000;
            asked.says = says;
            asked.takes = takes;
            const auto before = asked.scans.size();
            const auto name = std::to_string(static_cast<int>(says)) + " after " + std::to_string(takes) + " us";
            check(keyboard->read(Desktop::winlogon) == says && asked.scans.size() == before + 1, "the keyboard is asked, " + name);
            const auto over = now;
            for (const std::uint64_t later : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{60'000}, std::uint64_t{99'999}}) {
                now = over + later;
                check(keyboard->read(Desktop::winlogon) == Keys::not_read && asked.scans.size() == before + 1 && now == over + later, "nobody asks so soon again, and the look says so, " + name);
            }
            check(keyboard->read(Desktop::other) == Keys::unknown && asked.scans.size() == before + 1, "on no desktop of ours nobody can say it, and that needs no question, " + name);
            now = over + 100'000;
            check(keyboard->read(Desktop::standard) == says && asked.scans.size() == before + 2, "a tenth of a second after the last one was over it is asked again, also on another desktop, " + name);
        }
    std::mt19937 random(52); // Looks at any pace, each with any delay.
    asked.scans.clear();
    for (int at = 0; at < 3'000; ++at) {
        now += random() % 90'000;
        asked.takes = random() % 4 ? random() % 400 : random() % 250'000;
        static_cast<void>(keyboard->read(random() % 9 ? Desktop::standard : Desktop::other));
    }
    bool apart = true;
    for (std::size_t at = 1; at < asked.scans.size(); ++at) apart = apart && asked.scans[at].first - asked.scans[at - 1].second >= 100'000;
    check(apart && asked.scans.size() > 300, "never two within a tenth of a second, and still often: " + std::to_string(asked.scans.size()));
}

// On a lock or sign-in screen a click goes down and up in one step, like a key. Windows can open another page or desktop at any moment
// of it, and then nobody could let go of a button that is still down: the session ended in doubt with the very first click.
void clicks() {
    for (const auto kind : {ScreenKind::sign_in, ScreenKind::locked})
        for (int button = 0; button < 3; ++button) {
            const auto down = "+b" + std::to_string(button), up = "-b" + std::to_string(button), both = down + " " + up;
            const auto name = std::string(kind == ScreenKind::locked ? "the curtain" : "the sign-in page") + ", button " + std::to_string(button);
            const auto point = [&](World& it) { // Where the click will be. Only the click itself is looked at after this.
                it.say(World::move(0, 0));
                check(it.outcome() == InputOutcome::delivered, "the technician points somewhere, " + name);
                it.clear();
            };
            const auto clean = [&](World& it, const std::string& what) {
                const auto account = it.settled();
                check(account.held == 0 && account.inputs_released && !account.delivery_doubted && account.started == account.finished, what + ": nothing is down and nothing is in doubt, " + name);
            };
            {
                World it(kind);
                point(it);
                for (int round = 0; round < 3; ++round) {
                    it.clear();
                    it.say(World::button(button, true));
                    check(it.took(InputPlacement::same) && it.typed() == both && it.input->account().held == 0, "down and up in one step, " + name);
                    it.say(World::move(0, 0)); // A hand is never quite still.
                    it.say(World::button(button, false));
                    check(it.took(InputPlacement::same) && it.typed() == both + " m0,0" && !it.input->ended(), "its end comes later and is used up, without a second one for Windows, " + name);
                }
                check(it.input->account().started == 7, "the account counts each click once, " + name);
                clean(it, "three clicks");
                it.say(World::button(button, true));
                it.say("{\"type\":\"release\"}");
                check(it.outcome() == InputOutcome::delivered && it.typed().ends_with(both) && !it.input->ended(), "there is nothing to let go of, " + name);
            }
            for (const auto moment : {InputStage::after_delivery, InputStage::queued}) { // Windows opens the next page with the click itself, or before its end has come.
                World it(kind);
                point(it);
                const bool at_once = moment == InputStage::after_delivery;
                if (at_once) it.stage->at = [&](InputStage here) { if (here == InputStage::after_delivery) it.stage->screen = 2; };
                it.say(World::button(button, true));
                check(it.took(at_once ? InputPlacement::closed : InputPlacement::same) && it.typed() == both, "Windows has taken the whole click, " + name);
                if (!at_once) it.stage->screen = 2;
                it.say(World::button(button, false));
                check(it.outcome() == (at_once ? InputOutcome::refused : InputOutcome::delivered) && it.typed() == both && it.only_here(), "and nothing of it ever reaches the next one, " + name);
                check(it.input->ended() == at_once, "a page that is gone is over, " + name);
                clean(it, at_once ? "a click that opens the next page" : "a page that changes under a click");
            }
            for (const std::string then : {"all", "nothing", "gone"}) { // Windows takes only its beginning. Then it takes the rest, nothing more, or its desktop goes away.
                World it(kind);
                point(it);
                it.stage->takes = 1;
                it.stage->at = [&](InputStage here) { if (here == InputStage::after_delivery) { if (then == "gone") it.stage->screen = 2; else it.stage->takes = then == "all" ? 1'000 : 0; } };
                it.say(World::button(button, true));
                if (then == "all") {
                    check(it.took(InputPlacement::unanswered) && it.typed() == both, "half a click is let go at once, " + name);
                    clean(it, "half a click");
                } else {
                    check(it.outcome() == InputOutcome::unknown && it.typed() == down, "a button that is still down is never called up, " + then + ", " + name);
                    const auto account = it.settled();
                    check(account.held == 1 && !account.inputs_released && account.delivery_doubted, "and stays in the account, " + then + ", " + name);
                }
                check(it.input->ended(), "and the technician looks again, " + name);
            }
            {
                World it(kind);
                point(it);
                it.stage->takes = 0;
                it.say(World::button(button, true));
                check(it.outcome() == InputOutcome::refused && it.typed().empty() && it.input->ended(), "none of it is a clear no, " + name);
                clean(it, "no click");
                World held(kind);
                point(held);
                held.stage->down.push_back({Stroke::Kind::button, static_cast<std::uint16_t>(button), false, false, 0, 0});
                held.say(World::button(button, true));
                check(held.outcome() == InputOutcome::refused && held.typed().empty(), "somebody at the computer holds this very button, " + name);
            }
        }
    { // On a desktop it is held as before, because that is how things are dragged. Nothing is assumed about a button whose desktop is gone.
        World it(ScreenKind::ordinary);
        it.say(World::move(0, 0));
        it.say(World::button(0, true));
        it.say(World::move(65'535, 65'535));
        check(it.outcome() == InputOutcome::delivered && it.typed() == "m0,0 +b0 m1919,1079" && it.input->account().held == 1, "a button is held while something is dragged");
        it.say(World::button(0, false));
        check(it.outcome() == InputOutcome::delivered && it.typed() == "m0,0 +b0 m1919,1079 -b0" && it.settled().inputs_released, "until it is let go there");
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::delivered, "held again");
        it.stage->screen = 2;
        it.say(World::button(0, false));
        check(it.outcome() == InputOutcome::unknown && it.settled().delivery_doubted && it.input->account().held == 1, "and when its desktop is gone, nobody says that it is up");
    }
}

// The media peer keeps its own books about what is held, by the same rule as this helper. It asks the action, and never the helper.
void same_books() {
    for (const auto kind : {ScreenKind::sign_in, ScreenKind::locked, ScreenKind::ordinary}) {
        const bool ordinary = kind == ScreenKind::ordinary;
        std::vector<std::string> presses{World::button(0, true), World::button(1, true), World::button(2, true), World::key("Enter", 13), World::key("Backspace", 8), World::key("ArrowLeft", 37), World::key(" ", 32)};
        if (kind != ScreenKind::locked) presses.push_back(World::key("a", 65));
        if (ordinary) presses.push_back(World::key("Shift", 16));
        for (const auto& press : presses) {
            World it(kind);
            it.say(World::move(0, 0));
            it.say(press);
            check(it.outcome() == InputOutcome::delivered, "pressed: " + press);
            const auto action = staff_console::read_action({reinterpret_cast<const std::uint8_t*>(press.data()), press.size()});
            check(action && action->tap(ordinary) == (it.input->account().held == 0), std::string("both sides agree whether this is held, ") + (ordinary ? "on a desktop: " : "on a lock or sign-in screen: ") + press);
        }
    }
}

// A click belongs to the place where the technician has pointed last, and to no other one.
void pointing() {
    for (const auto kind : {ScreenKind::ordinary, ScreenKind::locked}) {
        World it(kind);
        it.say(World::move(0, 0));
        check(it.outcome() == InputOutcome::delivered, "the pointer is somewhere");
        it.stage->takes = 0;
        it.say(World::move(32'768, 32'768));
        check(it.outcome() == InputOutcome::refused, "Windows does not take the next move");
        it.stage->takes = 1'000;
        it.clear();
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::refused && it.typed().empty(), "so nothing is clicked at the place from before");
        if (kind != ScreenKind::ordinary) { check(it.input->ended(), "and the technician looks again"); continue; }
        it.say(World::move(32'768, 32'768));
        it.say(World::button(0, true));
        it.say(World::button(0, false));
        check(it.outcome() == InputOutcome::delivered && it.typed() == "m960,540 +b0 -b0", "a move that arrives makes it good");
    }
    { // The second move is refused at once, while the first one still waits.
        World it(ScreenKind::ordinary);
        std::atomic<bool> there{false}, go{false};
        it.stage->at = [&, done = false](InputStage here) mutable { if (here == InputStage::queued && !std::exchange(done, true)) { there = true; while (!go) Sleep(0); } };
        it.say(World::move(0, 0));
        check(it.until([&] { return there.load(); }), "a move is on its way");
        check(!it.give(it.untimely(World::move(32'768, 32'768))), "the next one is refused");
        it.say(World::button(0, true));
        go = true;
        check(it.outcome() == InputOutcome::refused && it.typed() == "m0,0", "and its click never hits where the first one went");
    }
}

void cleanup() {
    // Windows takes only a part of Shift, A, A and Shift. Then it takes the rest of it, nothing more, or its desktop goes away.
    for (int takes = 0; takes < 4; ++takes)
        for (const std::string then : {"all", "nothing", "gone"}) {
            World it;
            it.stage->takes = takes;
            it.stage->at = [&](InputStage here) {
                if (here != InputStage::after_delivery) return;
                if (then == "gone") it.stage->screen = 2; else it.stage->takes = then == "all" ? 1'000 : 0;
            };
            it.say(World::key("A", 65));
            const auto name = std::to_string(takes) + " of four, and then " + then;
            if (!takes) check(it.outcome() == InputOutcome::refused, "none of it is a clear no, " + name);
            else if (then == "all") check(it.took(InputPlacement::unanswered), "what went down is up again, and nobody can say what the page made of it, " + name);
            else check(it.outcome() == InputOutcome::unknown, "something is still down, " + name);
            check(it.input->ended(), "and nobody goes on typing a password after that, " + name);
            const auto account = it.settled();
            const bool down = takes && then != "all";
            check(account.held == (down ? 1 : 0) && account.inputs_released == !down && account.delivery_doubted == down && account.started == account.finished, "the account says the same, " + name);
            const std::string whole[] = {"", "+42 -42", "+42 +65 -65 -42", "+42 +65 -65 -42"}, part[] = {"", "+42", "+42 +65", "+42 +65 -65"};
            check(it.typed() == (down ? part : whole)[takes], "let go in the opposite order, or not at all: " + it.typed() + ", " + name);
        }
    { // Half of a character that comes in two parts. Nothing of it is down.
        World it(ScreenKind::ordinary);
        it.stage->takes = 2;
        it.say(World::key("\xF0\x9F\x98\x80", 65));
        check(it.took(InputPlacement::unanswered) && it.typed() == "+U55357 -U55357" && it.input->ended(), "nobody knows what that has become, so the technician looks again");
        check(!it.settled().delivery_doubted && it.settled().held == 0, "and no key is in doubt");
    }
    { // Windows has not come back from a whole tap yet. Then it does.
        World it;
        it.stage->hangs = true;
        it.say(World::key("a", 65));
        check(it.until([&] { return it.stage->hung.load(); }), "Windows does not come back");
        it.input->withdraw();
        auto account = it.input->account();
        check(!account.work_settled && !account.inputs_released && account.delivery_doubted && account.started == 1 && account.finished == 0, "nobody makes up an end for it");
        SetEvent(it.stage->go_on);
        account = it.settled();
        check(account.inputs_released && !account.delivery_doubted && account.finished == 1 && it.took(InputPlacement::withdrawn), "once it is back, it was a whole tap like any other");
    }
    { // Windows refuses to let go for a while, and then does it.
        World it(ScreenKind::ordinary);
        it.say(World::key("Shift", 16));
        it.say(World::move(10, 10));
        it.say(World::button(0, true));
        check(it.outcome() == InputOutcome::delivered && it.input->account().held == 2, "a key and a button are held");
        it.stage->takes = 0;
        it.input->withdraw();
        check(it.until([&] { return !it.input->account().inputs_released; }), "not yet");
        it.stage->takes = 1'000;
        const auto account = it.settled();
        check(account.held == 0 && !account.delivery_doubted && it.only_here(), "the next attempt works");
    }
    { // It never does.
        World it(ScreenKind::ordinary);
        it.say(World::key("Shift", 16));
        check(it.outcome() == InputOutcome::delivered, "held");
        it.stage->takes = 0;
        it.input->withdraw();
        const auto account = it.settled();
        check(account.held == 1 && !account.inputs_released && account.delivery_doubted, "then the account says so");
        it.stage->takes = 1'000;
        it.permission.stamp = {2, 2};
        it.permit();
        it.show();
        it.say(World::key("a", 65));
        static_cast<void>(it.outcome());
        check(it.input->account().delivery_doubted, "and nothing later makes that good");
    }
    { // Two screens one after the other. The second one knows nothing of the first.
        World it(ScreenKind::ordinary);
        it.say(World::key("Shift", 16));
        check(it.outcome() == InputOutcome::delivered, "held on the first");
        it.permission.stamp = {2, 2};
        it.permit();
        check(it.settled().held == 0 && it.typed() == "+42 -42", "let go before the next one begins");
        check(!it.input->ended(), "which is open");
        it.sequence = 0; // Every screen counts from one.
        it.say(World::key("a", 65));
        check(it.outcome() == InputOutcome::refused, "but the picture from before does not count there");
        it.show();
        it.say(World::key("b", 66));
        check(it.outcome() == InputOutcome::delivered && it.typed() == "+42 -42 +U98 -U98", "a new one does");
    }
}

// ---- the way to the media peer, with the order that both ends hold each other to

struct Lane {
    World it;
    peer_link::Order order;
    std::vector<peer_link::Message> said;
    std::unique_ptr<InputLane> lane;
    std::uint32_t dispatched = 0;
    bool cut = false; // The peer cannot be told that everything is let go.

    explicit Lane(ScreenKind kind) : it(kind, false) {
        const CaptureAsk ask{{1, 1}, 1, 1, 1, 64, 48, Desktop::winlogon, true};
        peer_link::Message one;
        one.ask = ask;
        one.publication = 1;
        for (const auto op : {peer_link::Op::ask, peer_link::Op::answer, peer_link::Op::give_back, peer_link::Op::wiped}) { one.op = op; check(order.next(one), "a picture came before"); }
        lane = std::make_unique<InputLane>(std::move(it.input), [this](const peer_link::Message& news) {
            if (cut && news.op == peer_link::Op::suspended) return false;
            check(peer_link::encode(news, LinkId{1}, 1).has_value() && order.next(news), "the helper says only what follows: " + std::to_string(static_cast<int>(news.op)));
            said.push_back(news);
            return true;
        });
    }
    peer_link::Message made(peer_link::Op op, const std::vector<std::uint8_t>& proof = {}) const {
        peer_link::Message message;
        message.op = op;
        message.stamp = it.permission.stamp;
        message.proof.assign(proof.begin(), proof.end());
        return message;
    }
    void hear(peer_link::Message message) {
        check(order.next(message), "the peer says only what follows: " + std::to_string(static_cast<int>(message.op)));
        check(lane->heard(message, *it.now), "and that is about input");
    }
    void permit() { it.permission.until = *it.now + 250'000; lane->permit(it.permission); }
    void show() {
        const auto picture = it.picture();
        it.taken_at = picture.began_at;
        lane->published(picture);
        it.frame = World::id_of(picture.nonce, it.pictures);
        hear(made(peer_link::Op::paint, it.sign(it.message(staff_console::Op::ack))));
    }
    void say(const std::string& text) {
        auto message = made(peer_link::Op::dispatch, it.event(text, ++it.sequence));
        message.dispatch = ++dispatched;
        message.until = *it.now + 200'000;
        hear(std::move(message));
    }
    void fence() { auto message = made(peer_link::Op::fence); message.dispatch = dispatched; hear(std::move(message)); }
    void suspend() { auto message = made(peer_link::Op::suspend); message.dispatch = dispatched; hear(std::move(message)); }
    template <class F> bool until(F done) {
        for (const auto end = GetTickCount64() + 5'000; GetTickCount64() < end; Sleep(0)) { lane->step(*it.now); if (done()) return true; }
        return false;
    }
    void next_screen() {
        it.permission.stamp = {it.permission.stamp.generation + 1, it.permission.stamp.mapping + 1};
        it.sequence = 0;
        permit();
        show();
    }
    int count(peer_link::Op op) const { return static_cast<int>(std::count_if(said.begin(), said.end(), [&](const auto& one) { return one.op == op; })); }
};

void lanes() {
    using Op = peer_link::Op;
    const auto last = [](const Lane& it) { return it.said.back(); };
    {
        Lane it(ScreenKind::ordinary);
        std::function<bool()> valid;
        it.it.permission.move_tab = [&](bool down, std::function<bool()> allowed) {
            check(!down, "the original direction reaches the helper");
            valid = std::move(allowed);
        };
        it.permit();
        it.show();
        auto request = it.made(Op::move_tab, it.it.sign(it.it.message(staff_console::Op::move_tab)));
        const auto bytes = peer_link::encode(request, LinkId{1}, 1);
        check(bytes.has_value(), "a step can cross the private link");
        auto decoded = peer_link::decode(*bytes, LinkId{1}, 1);
        check(decoded && decoded->stamp == request.stamp && decoded->proof == request.proof, "signed bytes are unchanged");
        it.hear(std::move(*decoded));
        check(valid && valid() && !it.dispatched && it.said.empty(), "neither a dispatch nor a receipt");
        it.suspend();
        check(!valid(), "a queued move dies on suspension");
        it.fence();
        check(!it.order.next(request), "no more movement after a fence");
    }
    {
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.say(World::key("Shift", 16));
        it.say(World::key("a", 65));
        check(it.until([&] { return it.count(Op::result) == 2; }) && last(it).outcome == InputOutcome::delivered, "results come back");
        it.lane->withdraw(*it.it.now);
        check(it.until([&] { return it.count(Op::input_closed) == 1; }) && it.until([&] { return it.lane->account().held == 0; }), "the helper closes the screen and lets go at once, and waits for nobody");
        check(!it.lane->settled() && !it.count(Op::released), "the peer has not said yet what its last event was");
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && last(it).op == Op::released && last(it).dispatch == 2 && last(it).work_settled && last(it).inputs_released && !last(it).delivery_doubted, "then everything is settled");
        it.next_screen();
        it.say(World::key("b", 66));
        check(it.until([&] { return it.count(Op::result) == 3; }) && last(it).outcome == InputOutcome::delivered && it.it.typed() == "+42 +U97 -U97 -42 +U98 -U98", "the next screen works like the first");
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && it.count(Op::input_closed) == 2 && it.count(Op::released) == 2, "the peer can leave a screen first as well");
    }
    {
        Lane it(ScreenKind::sign_in);
        it.permit();
        it.show();
        it.say(World::key("Dead", 222));
        it.say(World::key("a", 65));
        check(it.until([&] { return it.count(Op::input_closed) == 1; }) && it.count(Op::result) == 2 && it.it.typed().empty(), "after a key that could not be typed, the page is closed and the next key goes nowhere");
        it.permit();
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && last(it).inputs_released, "and settled like any other");
        it.permit();
        it.lane->step(*it.it.now);
        check(it.lane->settled(), "the same screen never opens again");
    }
    { // The Agent repeats its word before it has heard that the screen is over.
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.say(World::key("Shift", 16));
        check(it.until([&] { return it.count(Op::result) == 1; }), "a key is held");
        auto late = it.made(Op::dispatch, it.it.untimely(World::key("Shift", 16, false)));
        late.dispatch = ++it.dispatched;
        late.until = *it.it.now + 200'000;
        it.hear(std::move(late));
        it.permit();
        check(it.until([&] { return it.lane->account().held == 0; }) && it.it.typed() == "+42 -42", "the key is let go all the same");
        it.say(World::key("a", 65));
        check(it.until([&] { return it.count(Op::input_closed) == 1; }) && it.it.typed() == "+42 -42", "and nothing more is typed on that screen");
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && last(it).inputs_released && !last(it).delivery_doubted, "which settles like any other");
    }
    { // The leave that the peer had when it sent a key has run out. This helper's own has not.
        Lane it(ScreenKind::sign_in);
        it.permit();
        it.show();
        auto message = it.made(Op::dispatch, it.it.event(World::key("a", 65), ++it.it.sequence));
        message.dispatch = ++it.dispatched;
        message.until = *it.it.now - 9'000;
        it.hear(std::move(message));
        check(it.until([&] { return it.count(Op::result) == 1; }) && it.said.front().op == Op::result &&
              it.said.front().outcome == InputOutcome::refused && it.count(Op::input_closed) == 1 && it.it.typed().empty(),
              "an expired peer cutoff shortens the helper permission and ends sensitive typing");
    }
    {
        Lane it(ScreenKind::sign_in);
        it.it.permission.control = false;
        it.permit();
        it.show();
        it.say(World::key("a", 65));
        check(it.until([&] { return it.count(Op::result) == 1; }) && last(it).outcome == InputOutcome::refused && it.it.typed().empty(), "a technician who may only look types nothing");
        it.lane->withdraw(*it.it.now);
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && last(it).work_settled && last(it).inputs_released, "and leaves nothing behind");
    }
    {
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.say(World::key("Shift", 16));
        check(it.until([&] { return it.count(Op::result) == 1; }), "a key is held");
        it.it.stage->screen = 2;
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && !last(it).inputs_released && last(it).delivery_doubted, "its desktop is gone, and the peer hears that nobody let go");
    }
    { // The last digit of a PIN. Windows signs in at once.
        Lane it(ScreenKind::sign_in);
        it.permit();
        it.show();
        it.it.stage->at = [&](InputStage here) { if (here == InputStage::after_delivery) it.it.stage->signed_in = true; };
        it.say(World::key("7", 55));
        check(it.until([&] { return it.count(Op::input_closed) == 1; }) && it.count(Op::result) == 1 && it.said[0].op == Op::result && it.said[0].outcome == InputOutcome::delivered && it.said[0].placement == InputPlacement::closed,
              "the digit is delivered, its page is closed, and the helper leaves the screen by itself");
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && last(it).work_settled && last(it).inputs_released && !last(it).delivery_doubted && !it.lane->account().delivery_doubted, "which settles without any doubt");
    }
    { // The first click on the curtain. Windows opens the sign-in page before the technician's finger is up again.
        Lane it(ScreenKind::locked);
        it.permit();
        it.show();
        it.say(World::move(0, 0));
        it.say(World::button(0, true));
        check(it.until([&] { return it.count(Op::result) == 2; }) && last(it).outcome == InputOutcome::delivered && last(it).placement == InputPlacement::same, "the click is delivered");
        it.it.stage->screen = 2;
        it.lane->withdraw(*it.it.now); // The helper has seen the other desktop.
        it.say(World::button(0, false)); // The peer has not.
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && last(it).op == Op::released && last(it).work_settled && last(it).inputs_released && !last(it).delivery_doubted, "the screen settles, and no button is in doubt");
        check(it.it.typed() == "m0,0 +b0 -b0" && it.it.only_here(), "which went up where it went down");
    }
    { // The line is silent, two times on one screen.
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.say(World::key("Shift", 16));
        for (const std::uint32_t round : {1u, 2u}) {
            check(it.until([&] { return it.lane->account().held == 1; }), "a key is held");
            it.suspend();
            it.say(World::key("a", 65)); // It did not know yet.
            check(it.until([&] { return it.count(Op::suspended) == static_cast<int>(round); }) && last(it).dispatch == it.dispatched - 1 && last(it).inputs_released && !last(it).delivery_doubted, "the peer hears that everything is let go, once and under its own number");
            check(it.count(Op::result) == static_cast<int>(it.dispatched) && it.lane->account().held == 0 && !it.count(Op::input_closed) && !it.lane->settled(), "every event has its result, and the screen stays");
            *it.it.now += 1;
            it.permit();
            it.show();
            it.say(World::key("Shift", 16));
        }
        check(it.until([&] { return it.count(Op::result) == 5; }) && last(it).outcome == InputOutcome::delivered && it.it.typed() == "+42 -42 +42 -42 +42", "and goes on with a new picture");
        it.suspend();
        it.fence();
        check(it.until([&] { return it.lane->settled(); }) && it.count(Op::suspended) == 3 && it.count(Op::input_closed) == 1 && last(it).op == Op::released && last(it).inputs_released, "leaving the screen waits for no answer, and still both are said");
    }
    for (const auto kind : {ScreenKind::ordinary, ScreenKind::sign_in}) // Everything is let go, and a fresh picture is painted. Only the peer has not been told yet, or cannot be told at all.
        for (const bool cut : {false, true}) {
            Lane it(kind);
            it.cut = cut;
            it.permit();
            it.show();
            it.say(kind == ScreenKind::ordinary ? World::key("Shift", 16) : World::key("a", 65));
            check(it.until([&] { return it.count(Op::result) == 1; }), "one key before");
            it.suspend();
            for (const auto end = GetTickCount64() + 2'000; !it.lane->account().inputs_released && GetTickCount64() < end;) Sleep(0);
            check(it.lane->account().inputs_released && it.lane->account().work_settled && !it.count(Op::suspended), "nothing is down any more, and nobody has said so");
            *it.it.now += 1;
            it.permit();
            it.show();
            it.it.clear();
            it.say(World::key("b", 66));
            check(it.until([&] { return it.count(Op::result) == 2 && it.count(Op::suspended) == !cut; }), "it has its result");
            const auto early = std::find_if(it.said.begin(), it.said.end(), [](const auto& one) { return one.op == Op::result && one.dispatch == 2; });
            const auto word = std::find_if(it.said.begin(), it.said.end(), [](const auto& one) { return one.op == Op::suspended; });
            check(early < word && early->outcome == InputOutcome::refused && it.it.typed().empty(), "it came before that word, so it is used up and refused");
            if (kind == ScreenKind::sign_in) {
                check(it.until([&] { return it.count(Op::input_closed) == 1; }), "and a page with a letter missing ends, as always");
                continue;
            }
            it.say(World::key("c", 67));
            check(it.until([&] { return it.count(Op::result) == 3; }) && it.it.typed() == (cut ? "" : "+U99 -U99") && it.count(Op::suspended) == !cut, cut ? "nothing is ever typed again without that word" : "after that word the next one counts, with the same picture");
        }
    { // The helper has closed the screen already, and the peer does not know that yet.
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.lane->withdraw(*it.it.now);
        check(it.until([&] { return it.count(Op::input_closed) == 1; }), "closed");
        it.suspend();
        check(it.until([&] { return it.count(Op::suspended) == 1; }), "every one is answered");
        it.fence();
        check(it.until([&] { return it.lane->settled(); }), "and it settles");
        it.next_screen();
        it.suspend();
        check(it.until([&] { return it.count(Op::suspended) == 2; }) && !it.lane->settled(), "the next screen has its own");
    }
    { // Before anybody has painted anything of a screen.
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.suspend();
        check(it.until([&] { return it.count(Op::suspended) == 1; }) && last(it).dispatch == 0 && last(it).inputs_released, "there is nothing to let go");
        it.fence();
        check(it.until([&] { return it.lane->settled(); }), "and it is left like any other");
    }
    { // Windows never lets go.
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.say(World::key("Shift", 16));
        check(it.until([&] { return it.count(Op::result) == 1; }), "a key is held");
        it.it.stage->takes = 0;
        it.suspend();
        check(it.until([&] { return it.count(Op::suspended) == 1; }) && !last(it).inputs_released && last(it).delivery_doubted, "and the peer hears that too");
    }
    {
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.it.stage->hangs = true;
        it.say(World::key("a", 65));
        check(it.until([&] { return it.it.stage->hung.load(); }), "Windows does not come back");
        it.suspend();
        it.fence();
        *it.it.now += InputLane::settle_us * 2;
        for (int at = 0; at < 50; ++at) { it.lane->step(*it.it.now); Sleep(1); }
        check(!it.lane->settled() && !it.count(Op::result) && !it.count(Op::released), "an event without an end has no result, and nobody says that everything came back");
        check(!it.count(Op::suspended), "nor that anything was let go");
        it.it.stage->hangs = false;
        SetEvent(it.it.stage->go_on);
        check(it.until([&] { return it.lane->settled(); }), "until it has ended after all");
    }
}

// Both ends at once. Every message takes its time, so they cross, and each end holds the other one to the order for itself.
void crossing() {
    using Op = peer_link::Op;
    std::mt19937 random(20'261'219);
    const auto roll = [&](unsigned below) { return random() % below; };
    int screens = 0, events = 0, crossed = 0, silences = 0;
    const auto often = [&] { return screens > 300 && events > 2'000 && crossed > 200 && silences > 300; };
    for (int round = 0; round < 120 || (round < 2'000 && !often()); ++round) { // On a busy PC the typing thread gets fewer turns, and then it takes more rounds.
        Lane it(ScreenKind::ordinary);
        peer_link::Order peer = it.order; // The helper's own view goes on in `it`.
        std::deque<peer_link::Message> to_helper, to_peer;
        std::optional<staff_console::Stamp> open;
        bool fenced = false, allowed = true, painted = false, silent = false;
        std::size_t forwarded = 0;
        std::uint32_t sent = 0, answered = 0;
        const auto speak = [&](peer_link::Message message) { check(peer.next(message), "the peer holds itself to the order"); to_helper.push_back(std::move(message)); };
        const auto leave = [&] { if (open && !std::exchange(fenced, true)) { auto word = it.made(Op::fence); word.stamp = *open; word.dispatch = sent; speak(word); } };
        for (int at = 0; at < 150; ++at) {
            *it.it.now += 1'000 + roll(9'000);
            if (allowed) it.permit();
            switch (roll(8)) {
            case 0: if (roll(3) == 0) { it.lane->withdraw(*it.it.now); allowed = false; } break;
            case 1:
                if (roll(3) == 0) leave();
                else if (open && !fenced && !std::exchange(silent, true)) { auto word = it.made(Op::suspend); word.stamp = *open; word.dispatch = sent; speak(word); ++silences; }
                break;
            case 2:
            case 3:
                if (!fenced && (!open || *open == it.it.permission.stamp)) {
                    const auto picture = it.it.picture();
                    it.it.taken_at = picture.began_at;
                    it.lane->published(picture);
                    it.it.frame = World::id_of(picture.nonce, it.it.pictures);
                    open = it.it.permission.stamp;
                    painted = true;
                    speak(it.made(Op::paint, it.it.sign(it.it.message(staff_console::Op::ack))));
                }
                break;
            default:
                if (open && !fenced && painted && sent - answered < 16) {
                    auto word = it.made(Op::dispatch, it.it.event(World::move(static_cast<int>(roll(60'000)), 5), ++it.it.sequence));
                    word.dispatch = ++sent;
                    word.until = *it.it.now + 200'000;
                    speak(std::move(word));
                    ++events;
                }
            }
            while (!to_helper.empty() && roll(3)) { if (!to_peer.empty()) ++crossed; it.hear(to_helper.front()); to_helper.pop_front(); }
            it.lane->step(*it.it.now);
            for (; forwarded < it.said.size(); ++forwarded) to_peer.push_back(it.said[forwarded]);
            while (!to_peer.empty() && roll(3)) {
                const auto news = to_peer.front();
                to_peer.pop_front();
                check(peer.next(news), "the peer hears only what follows: " + std::to_string(static_cast<int>(news.op)));
                if (news.op == Op::result) answered = news.dispatch;
                if (news.op == Op::suspended) { check(silent && answered >= news.dispatch && news.inputs_released, "everything is let go, and everything before it has its result"); silent = false; }
                if (news.op == Op::input_closed) { if (!open) { open = news.stamp; fenced = false; } leave(); }
                if (news.op == Op::released) {
                    check(news.dispatch == sent && answered == sent && news.inputs_released && !silent, "everything came back, and every silence was answered");
                    open.reset();
                    fenced = painted = false;
                    it.it.permission.stamp = {it.it.permission.stamp.generation + 1, it.it.permission.stamp.mapping + 1};
                    it.it.sequence = 0;
                    allowed = true;
                    ++screens;
                }
            }
        }
    }
    check(often(), "everything happened often: " + std::to_string(screens) + ", " + std::to_string(events) + ", " + std::to_string(crossed) + ", " + std::to_string(silences));
}

// What a viewer signs, with the cases that the browser runs too. Only the real encryption can tell who has signed them.
void proofs(const char* path) {
    const auto unhex = [](const std::string& text) {
        std::vector<std::uint8_t> bytes;
        if (text != "-") for (std::size_t at = 0; at < text.size(); at += 2) bytes.push_back(static_cast<std::uint8_t>(std::stoi(text.substr(at, 2), nullptr, 16)));
        return bytes;
    };
    std::ifstream file(path);
    staff_console::Key32 signer{}, manifest{};
    int good = 0, bad = 0, unreadable = 0;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream words(line);
        std::string kind, name, result, data, painted, inner;
        words >> kind >> name >> result >> data >> painted >> inner;
        const auto take = [&](staff_console::Key32& into) { const auto bytes = unhex(name); check(bytes.size() == 32, "a key"); std::copy(bytes.begin(), bytes.end(), into.begin()); };
        if (kind == "signer") take(signer);
        if (kind == "manifest") take(manifest);
        if (kind != "proof") continue;
        const auto proof = unhex(data);
        const auto read = staff_console::read_proof(proof);
        if (result == "ok") {
            check(read && std::to_string(read->painted_ms) == painted && staff_console::encode(read->message, staff_console::Direction::viewer_to_host) == unhex(inner), name + " says what it has to");
            ++good;
        } else ++bad;
        if (!read) { ++unreadable; check(result == "bad", name + " should be readable"); continue; }
#ifdef FRONTERA_REAL
        check(signed_by(signer, staff_console::SignedText(manifest, proof).view(), read->signature) == (result == "ok"), name + " should be " + result);
#endif
    }
    check(good == 9 && bad == 29 && unreadable >= 17, "the shared cases were read: " + std::to_string(good) + ", " + std::to_string(bad) + ", " + std::to_string(unreadable));
}

} // namespace

int main(int count, char** values) {
    try {
        crypto::ready();
        if (count != 2) throw std::runtime_error("Give the shared cases");
        proofs(values[1]);
        layouts();
        last_moment();
        sign_in();
        curtain();
        desktop();
        tab_requests();
        refusals();
        limits();
        barriers();
        releases();
        late_releases();
        waiting();
        far_away();
        last_character();
        questions();
        silence();
        receipts();
        watching();
        pace();
        clicks();
        same_books();
        pointing();
        cleanup();
        lanes();
        crossing();
        std::cout << "Frontera input (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera input (native) failed: " << error.what() << '\n';
        return 1;
    }
}
