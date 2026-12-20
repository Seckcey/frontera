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
#include <iostream>
#include <map>
#include <random>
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
    ~Stage() { CloseHandle(go_on); }
};

struct PlayedDesk final : InputDesk {
    std::shared_ptr<Stage> it;
    int own = 0;
    explicit PlayedDesk(std::shared_ptr<Stage> on) : it(std::move(on)) {}
    bool enter(Desktop wanted) override { own = it->screen; return it->signed_in ? wanted == Desktop::standard : wanted == it->desktop && (!it->late_news || own == 1); }
    bool settled(const InputPermit& permit) override { return enter(permit.desktop) && it->facts; }
    std::optional<FocusShape> focus(const LayoutIdentity&) override { const std::scoped_lock held(it->lock); return it->focus; }
    FocusReading after(const LayoutIdentity&) override {
        const std::scoped_lock held(it->lock);
        if (it->signs_in) it->signed_in = true;
        if (it->silent > 0) { --it->silent; return {std::nullopt, false, it->closed}; }
        return {it->focus, it->answered, it->closed};
    }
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
        input = console_input([on = stage] { return std::make_unique<PlayedDesk>(on); }, [clock = now, on = stage] { on->timed(); return clock->load(); }, verify);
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
    ~World() { SetEvent(stage->go_on); }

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
                    if (early) check(outcome == InputOutcome::refused && it.typed().empty(), "nothing is typed after " + name);
                    else if (moved || (box && tap)) check(outcome == InputOutcome::unknown, "nobody vouches for an event after " + name);
                    else check(outcome == InputOutcome::delivered && it.only_here(), "an event that was already on its way arrived where it belongs, with " + name);
                    (it.typed().empty() ? stopped : landed) += 1;
                    it.input->withdraw();
                    const auto account = it.settled();
                    if (moved && !early) {
                        check(account.delivery_doubted, "and that stays in the account");
                        const bool held = kind == ScreenKind::ordinary && !tap;
                        check(account.held == (held ? 1 : 0) && account.inputs_released == !held, "a key that was held there is not let go on another desktop");
                        const std::scoped_lock lock(it.stage->lock);
                        check(std::none_of(it.stage->landed.begin(), it.stage->landed.end(), [&](const auto& one) { return held && one.second.up; }), "nothing is let go that the other desktop never saw going down");
                    } else check(account.held == 0 && account.inputs_released && account.delivery_doubted == (box && tap && !early) && it.only_here(), "and whatever was held is let go, after " + name);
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

// An event that waits keeps what it came with: its picture, and the moment at which it is too late. Leave has to be there without
// any gap, and then a newer one is as good as the one that it came under.
void waiting() {
    const auto permit = [](World& it, std::uint64_t lasts) { it.permit(lasts); };
    const std::tuple<const char*, std::function<void(World&)>, bool, bool> cases[] = { // What happens meanwhile, whether the letter is typed, and whether the screen goes on.
        {"nothing", [](World&) {}, true, true},
        {"another box, and the technician sees that", [](World& it) { show_other_box(*it.stage); check(it.show(), "the new picture is painted"); }, false, false},
        {"almost a quarter of a second, with leave all the time", [](World& it) { it.pass(249'999); }, true, true},
        {"a quarter of a second, with leave all the time", [](World& it) { it.pass(250'000); }, false, false},
        {"leave is renewed just before it ends", [=](World& it) { *it.now += 99'999; permit(it, 100'000); *it.now += 99'999; permit(it, 100'000); }, true, true},
        {"leave ends", [](World& it) { *it.now += 100'000; }, false, false},
        {"leave ends, and new leave comes at the same moment", [=](World& it) { *it.now += 100'000; permit(it, 100'000); }, false, false},
        {"a withdrawal, and then leave for the next screen", [=](World& it) { it.input->withdraw(); it.permission.stamp = {2, 2}; permit(it, 250'000); }, false, true},
    };
    for (const bool at_the_end : {false, true}) // The letter waits for its turn, or it is the one that is about to be typed.
        for (const auto& [what, happens, typed, goes_on] : cases) {
            World it;
            permit(it, 100'000);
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

// After a character. Only what was really seen says that the box has got it, and a question without an answer says nothing.
void last_character() {
    const auto set = [](World& it, const FocusShape& shape) { const std::scoped_lock held(it.stage->lock); it.stage->focus = shape; };
    const FocusShape button{7, {50}, 50000, false, false, {10, 60, 60, 80}}, desktop{1, {}, 50033, false, false, {0, 0, 1920, 1080}}, other{7, {43}, 50004, true, true, {10, 10, 300, 40}};
    auto nameless = FocusShape{7, {}, 50004, true, true, {10, 10, 300, 40}};
    constexpr int for_ever = 1'000'000;
    const std::tuple<const char*, std::function<void(World&)>, bool> cases[] = {
        {"nothing has changed", [](World&) {}, true},
        {"nobody ever says what has the keyboard", [](World& it) { it.stage->silent = for_ever; }, false},
        {"it takes three questions, and then the box still has it", [](World& it) { it.stage->silent = 3; }, true},
        {"it takes three questions, and then another box has it", [=](World& it) { set(it, other); it.stage->silent = 3; }, false},
        {"another box has it at once", [=](World& it) { set(it, other); }, false},
        {"the box is gone, and nobody says more", [](World& it) { it.stage->closed = true; it.stage->silent = for_ever; }, true},
        {"the box is gone, and another one has the keyboard", [=](World& it) { it.stage->closed = true; set(it, other); }, false},
        {"another control of the page has the keyboard", [=](World& it) { set(it, button); }, true},
        {"Windows names a control for a page that does not answer", [=](World& it) { set(it, button); it.stage->answered = false; }, false},
        {"Windows names only its own desktop window", [=](World& it) { set(it, desktop); }, false},
        {"a box that will not say which one it is", [=](World& it) { set(it, nameless); }, false},
        {"Windows has gone on to the desktop", [](World& it) { it.stage->silent = for_ever; it.stage->signs_in = true; }, true},
        {"the desktop changes before anybody could ask", [](World& it) { it.stage->signed_in = true; }, false},
    };
    for (const auto& [what, happens, known] : cases) {
        World it;
        it.stage->at = [&it, happens = happens](InputStage here) { if (here == InputStage::after_delivery) happens(it); };
        it.say(World::key("7", 55));
        const auto outcome = it.outcome();
        check(it.typed() == "+55 -55" && outcome == (known ? InputOutcome::delivered : InputOutcome::unknown), std::string(known ? "the character has arrived: " : "nobody knows where it went: ") + what);
        check(it.input->account().delivery_doubted == !known && it.input->account().held == 0 && it.input->ended() == !known, "and the account says the same");
    }
    { // A Stop while nobody answers.
        World it;
        std::atomic<bool> there{false};
        it.stage->at = [&](InputStage here) { if (here == InputStage::after_delivery) { it.stage->silent = for_ever; there = true; } };
        it.say(World::key("7", 55));
        check(it.until([&] { return there.load(); }), "a character is typed");
        const auto began = GetTickCount64();
        it.input->stop();
        check(GetTickCount64() - began < 100 && it.settled().delivery_doubted && GetTickCount64() - began < 2'000, "a Stop waits for nothing, and the account is there in time");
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
    for (int takes = 0; takes < 4; ++takes) { // Windows takes only a part of Shift, A, A and Shift.
        World it;
        it.stage->takes = takes;
        it.say(World::key("A", 65));
        check(it.outcome() == (takes ? InputOutcome::unknown : InputOutcome::refused), "a part of it is neither yes nor no");
        check(it.input->ended(), "and nobody goes on typing a password after that");
        it.stage->takes = 1'000;
        const auto account = it.settled();
        check(account.held == 0 && account.delivery_doubted == (takes != 0), "whatever went down is let go");
        const std::string whole[] = {"", "+42 -42", "+42 +65 -65 -42", "+42 +65 -65 -42"};
        check(it.typed() == whole[takes], "in the opposite order: " + it.typed());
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

    explicit Lane(ScreenKind kind) : it(kind, false) {
        const CaptureAsk ask{{1, 1}, 1, 1, 1, 64, 48, Desktop::winlogon, true};
        peer_link::Message one;
        one.ask = ask;
        one.publication = 1;
        for (const auto op : {peer_link::Op::ask, peer_link::Op::answer, peer_link::Op::give_back, peer_link::Op::wiped}) { one.op = op; check(order.next(one), "a picture came before"); }
        lane = std::make_unique<InputLane>(std::move(it.input), [this](const peer_link::Message& news) {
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
        check(it.until([&] { return it.count(Op::result) == 1; }) && last(it).outcome == InputOutcome::delivered && it.it.typed() == "+65 -65", "only the Agent's own word to this helper counts");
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
    {
        Lane it(ScreenKind::ordinary);
        it.permit();
        it.show();
        it.it.stage->hangs = true;
        it.say(World::key("a", 65));
        check(it.until([&] { return it.it.stage->hung.load(); }), "Windows does not come back");
        it.fence();
        *it.it.now += InputLane::settle_us * 2;
        for (int at = 0; at < 50; ++at) { it.lane->step(*it.it.now); Sleep(1); }
        check(!it.lane->settled() && !it.count(Op::result) && !it.count(Op::released), "an event without an end has no result, and nobody says that everything came back");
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
    int screens = 0, events = 0, crossed = 0;
    for (int round = 0; round < 120; ++round) {
        Lane it(ScreenKind::ordinary);
        peer_link::Order peer = it.order; // The helper's own view goes on in `it`.
        std::deque<peer_link::Message> to_helper, to_peer;
        std::optional<staff_console::Stamp> open;
        bool fenced = false, allowed = true, painted = false;
        std::size_t forwarded = 0;
        std::uint32_t sent = 0, answered = 0;
        const auto speak = [&](peer_link::Message message) { check(peer.next(message), "the peer holds itself to the order"); to_helper.push_back(std::move(message)); };
        const auto leave = [&] { if (open && !std::exchange(fenced, true)) { auto word = it.made(Op::fence); word.stamp = *open; word.dispatch = sent; speak(word); } };
        for (int at = 0; at < 150; ++at) {
            *it.it.now += 1'000 + roll(9'000);
            if (allowed) it.permit();
            switch (roll(8)) {
            case 0: if (roll(3) == 0) { it.lane->withdraw(*it.it.now); allowed = false; } break;
            case 1: if (roll(3) == 0) leave(); break;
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
                if (news.op == Op::input_closed) { if (!open) { open = news.stamp; fenced = false; } leave(); }
                if (news.op == Op::released) {
                    check(news.dispatch == sent && answered == sent && news.inputs_released, "everything came back");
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
    check(screens > 300 && events > 2'000 && crossed > 200, "everything happened often: " + std::to_string(screens) + ", " + std::to_string(events) + ", " + std::to_string(crossed));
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
        refusals();
        limits();
        barriers();
        releases();
        late_releases();
        waiting();
        far_away();
        last_character();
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
