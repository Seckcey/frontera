// What the input thread really asks Windows, and, only when somebody asks for that, real keys and clicks.
//
//   input_windows_tests                    Reads only: the layout, the displays, the session. Nothing is typed, nothing moves and
//                                          no window appears. This is part of the normal tests.
//   input_windows_tests --focus <rounds>   FOR THE ISOLATED TEST MACHINE. Opens two small windows of its own, one of them on a desktop
//                                          of its own, types harmless letters into them, clicks, and switches the desktop in the middle
//                                          of every single step of pressing and of letting go, so many times for each. A round only
//                                          counts when Windows has really switched and the window over there gets a key of its own.
//                                          Whoever sits there loses the keyboard meanwhile.

#include "../../../native/secure_console_input.hpp"

#include <atomic>
#include <exception>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>

using namespace frontera;
using namespace frontera::secure_console;
using staff_console::ScreenKind;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what + " (Windows says " + std::to_string(GetLastError()) + ")");
    ++checks;
}

std::uint64_t now_us() {
    LARGE_INTEGER frequency{}, ticks{};
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&ticks);
    return static_cast<std::uint64_t>(ticks.QuadPart / frequency.QuadPart * 1'000'000 + ticks.QuadPart % frequency.QuadPart * 1'000'000 / frequency.QuadPart);
}
DWORD own_session() { DWORD session = 0; ProcessIdToSessionId(GetCurrentProcessId(), &session); return session; }

// ---- without touching anything

void reading() {
    std::thread([] { // The desk belongs to a thread of its own, like in the helper.
        const auto desk = windows_input_desk();
        const bool here = desk->enter(Desktop::standard);
        std::cout << "this desktop has the input: " << (here ? "yes" : "no") << '\n';
        check(!desk->send({}), "nothing to send is nothing sent");
        const std::vector<Stroke> many(9, Stroke{Stroke::Kind::scan, 30, false, false, 0, 0});
        check(!desk->send(many), "nobody sends more than one character at a time");
        for (const auto& [x, y] : {std::pair<int, int>{-2'000'000, 0}, {0, 2'000'000}}) {
            const Stroke far_away{Stroke::Kind::move, 0, false, false, x, y};
            check(!desk->send({&far_away, 1}), "a place beyond every display is refused before Windows is asked");
        }
        const Stroke unknown{Stroke::Kind::button, 3, false, false, 0, 0};
        check(!desk->send({&unknown, 1}), "there is no fourth button");
        const auto nothing = windows_focus()->after(Desktop::standard, {});
        check(!nothing.shape && !nothing.answered && !nothing.closed, "and nothing is known about a box that nobody has looked at");

        const auto facts = SurfaceObserver(5).read();
        check(facts.has_value(), "Windows says which session this is");
        if (facts->layout) {
            InputPermit permit;
            permit.kind = ScreenKind::ordinary;
            permit.session = facts->session;
            permit.helper = 5;
            permit.desktop = facts->desktop;
            permit.layout = *facts->layout;
            std::cout << "this screen could take input: " << (desk->settled(permit) ? "yes" : "no, it is locked, remote or not in front") << '\n';
            const std::pair<const char*, std::function<void(InputPermit&)>> wrongs[] = {
                {"another session", [](auto& it) { ++it.session; }}, {"a lock curtain", [](auto& it) { it.kind = ScreenKind::locked; }}, {"nobody signed in", [](auto& it) { it.kind = ScreenKind::sign_in; it.prelogon = true; }},
                {"another desktop", [](auto& it) { it.desktop = it.desktop == Desktop::winlogon ? Desktop::standard : Desktop::winlogon; }}, {"another display", [](auto& it) { ++it.layout.target; }},
                {"another size", [](auto& it) { --it.layout.width; }}, {"another rotation", [](auto& it) { it.layout.rotation = it.layout.rotation % 4 + 1; }}};
            for (const auto& [what, change] : wrongs) {
                auto wrong = permit;
                change(wrong);
                if (wrong.kind != ScreenKind::ordinary && !desk->settled(permit)) continue; // It could really be locked.
                check(!desk->settled(wrong), std::string("never settled: ") + what);
            }
            const auto at = desk->cursor();
            check(!at || (at->x >= GetSystemMetrics(SM_XVIRTUALSCREEN) && at->y >= GetSystemMetrics(SM_YVIRTUALSCREEN)), "the pointer is on a display");
        } else std::cout << "more than one display, so nobody could type here\n";

        const auto keyboard = desk->keyboard();
        if (!keyboard) { std::cout << "no window has the keyboard\n"; return; }
        int possible = 0;
        for (wchar_t character = 0x20; character < 0x17F; ++character) {
            if (character == 0x7F) character = 0xA0;
            const auto strokes = strokes_for(*keyboard, character);
            if (!strokes) continue;
            ++possible;
            const auto place = keyboard->find(character);
            const bool shift = strokes->size() == 4;
            const auto& key = (*strokes)[shift ? 1 : 0];
            check((strokes->size() == 2 || shift) && place && key.code == keyboard->scan(place->key) && keyboard->gives(place->key, key.code, shift) == character, "the same key gives the same character in both directions");
            check(std::count_if(strokes->begin(), strokes->end(), [](const auto& stroke) { return stroke.up; }) * 2 == static_cast<std::ptrdiff_t>(strokes->size()) && strokes->back().up && !strokes->front().up, "whatever goes down comes up");
        }
        for (wchar_t digit = L'0'; digit <= L'9'; ++digit) check(strokes_for(*keyboard, digit).has_value(), "every layout has the digits of a PIN");
        for (const int named : {8, 13, 16, 32, 35, 36, 37, 38, 39, 40, 46}) check((keyboard->scan(static_cast<std::uint16_t>(named)) & 0xFF) != 0, "and the keys without a character");
        std::cout << "this layout makes " << possible << " characters with one key and Shift\n";
        check(possible >= 60, "enough for a password");
    }).join();
}

// Whether anything is down on this keyboard, as the helper asks it with every look. What it says stays here: nobody hears that from a test.
void watching() {
    std::thread([] {
        const auto facts = SurfaceObserver(5).read();
        check(facts.has_value(), "Windows says what is in front");
        const auto keyboard = windows_keys();
        for (const auto elsewhere : {Desktop::other, Desktop::standard, Desktop::winlogon})
            if (elsewhere == Desktop::other || elsewhere != facts->desktop) check(keyboard->read(elsewhere) == agent_link::Keys::unknown, "nobody can say anything about another desktop");
        constexpr int rounds = 200;
        int told = 0;
        std::uint64_t slowest = 0, all = 0;
        for (int round = 0; round < rounds; ++round) {
            const auto began = now_us();
            if (keyboard->read(facts->desktop) != agent_link::Keys::unknown) ++told;
            const auto took = now_us() - began;
            all += took;
            slowest = std::max(slowest, took);
        }
        std::cout << "the keyboard could be watched in " << told << " of " << rounds << " looks, " << all / rounds << " us each, the slowest " << slowest << " us\n";
        check(all / rounds < 10'000, "and a look at it takes a small part of the pace of the looks");
        const auto paced = paced_keys(windows_keys(), now_us); // As the helper has it.
        check(paced->read(facts->desktop) != agent_link::Keys::not_read && paced->read(facts->desktop) == agent_link::Keys::not_read, "and it is not asked two times in a row");
    }).join();
}

// ---- windows of our own

struct Window { // Notes what arrives, and nothing else. It lives on a thread and a desktop of its own.
    std::atomic<int> downs{0}, ups{0}, clicks{0}, releases{0};
    std::mutex lock;
    std::wstring text;
    HWND handle = nullptr;
    HDESK desktop;
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread thread;

    Window(HDESK on, int left) : desktop(on), thread([this, left] { run(left); }) { WaitForSingleObject(ready, 5'000); }
    ~Window() {
        if (handle) PostMessageW(handle, WM_CLOSE, 0, 0);
        thread.join();
        CloseHandle(ready);
    }
    void run(int left) {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        if (!SetThreadDesktop(desktop)) { SetEvent(ready); return; }
        WNDCLASSW kind{};
        kind.lpfnWndProc = [](HWND window, UINT message, WPARAM first, LPARAM second) -> LRESULT {
            auto* it = reinterpret_cast<Window*>(GetWindowLongPtrW(window, GWLP_USERDATA));
            if (it) switch (message) {
            case WM_KEYDOWN: case WM_SYSKEYDOWN: ++it->downs; return 0;
            case WM_KEYUP: case WM_SYSKEYUP: ++it->ups; return 0;
            case WM_CHAR: { const std::scoped_lock held(it->lock); it->text += static_cast<wchar_t>(first); return 0; }
            case WM_LBUTTONDOWN: ++it->clicks; return 0;
            case WM_LBUTTONUP: ++it->releases; return 0;
            case WM_DESTROY: PostQuitMessage(0); return 0;
            }
            return DefWindowProcW(window, message, first, second);
        };
        kind.hInstance = GetModuleHandleW(nullptr);
        kind.lpszClassName = L"FronteraInputTest";
        kind.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        RegisterClassW(&kind);
        handle = CreateWindowExW(WS_EX_TOPMOST, kind.lpszClassName, L"Frontera input test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, left, 100, 320, 200, nullptr, nullptr, kind.hInstance, nullptr);
        if (handle) {
            SetWindowLongPtrW(handle, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
            SetForegroundWindow(handle);
            SetFocus(handle);
        }
        SetEvent(ready);
        for (MSG message{}; handle && GetMessageW(&message, nullptr, 0, 0) > 0;) { TranslateMessage(&message); DispatchMessageW(&message); }
    }
    void clear() { downs = ups = clicks = releases = 0; const std::scoped_lock held(lock); text.clear(); }
    bool empty() { const std::scoped_lock held(lock); return !downs && !ups && !clicks && !releases && text.empty(); }
    std::wstring read() { const std::scoped_lock held(lock); return text; }
};

struct Hooks { std::function<void(InputStage)> at = [](InputStage) {}; std::mutex lock; };
struct HookedDesk final : InputDesk { // The real one, held up where the test wants.
    std::unique_ptr<InputDesk> real = windows_input_desk();
    std::shared_ptr<Hooks> hooks;
    explicit HookedDesk(std::shared_ptr<Hooks> on) : hooks(std::move(on)) {}
    bool enter(Desktop desktop) override { return real->enter(desktop); }
    bool settled(const InputPermit& permit) override { return real->settled(permit); }
    std::unique_ptr<Keyboard> keyboard() override { return real->keyboard(); }
    bool reachable(bool pointer) override { return real->reachable(pointer); }
    bool modifiers_down(bool shift_too) override { return real->modifiers_down(shift_too); }
    bool is_down(const Stroke& stroke) override { return real->is_down(stroke); }
    std::optional<Pixel> cursor() override { return real->cursor(); }
    std::size_t send(std::span<const Stroke> strokes) override { return real->send(strokes); }
    void reached(InputStage stage) override { std::function<void(InputStage)> at; { const std::scoped_lock held(hooks->lock); at = hooks->at; } at(stage); }
};

// One screen after another on the real desktop, with real pictures, so that the witness of each one is the real one too. Who
// signed is not the question here.
struct Session {
    std::shared_ptr<Hooks> hooks = std::make_shared<Hooks>();
    std::unique_ptr<ConsoleInput> input = console_input([on = hooks] { return std::make_unique<HookedDesk>(on); }, windows_focus, now_us, [](const auto&, auto, const auto&) { return true; });
    ProtectedCapture capture{windows_screen_source(), [](const CaptureRef&) { return true; }};
    InputPermit permission;
    staff_console::FrameId frame{};
    std::uint32_t number = 0, sequence = 0, dispatches = 0;
    std::uint64_t taken_at = 0;
    InputPlacement placement{}; // Of the last event.

    void next_screen() {
        const auto facts = SurfaceObserver(5).read();
        check(facts && facts->layout && facts->desktop == Desktop::standard, "exactly one display, and the ordinary desktop in front");
        ++permission.stamp.generation;
        ++permission.stamp.mapping;
        permission.kind = ScreenKind::ordinary;
        permission.control = true;
        permission.session = own_session();
        permission.helper = 5;
        permission.desktop = Desktop::standard;
        permission.layout = *facts->layout;
        permission.manifest.fill(1);
        permission.viewer.fill(2);
        permission.panel_proof = [] { return std::optional<std::uint64_t>(0); };
        permission.interruptions = [] { return std::uint64_t{0}; };
        sequence = 0;
        renew();
        InputPicture picture;
        picture.began_at = taken_at = now_us();
        picture.ref = {{}, permission.session, 5, Desktop::standard, permission.stamp, 0, permission.layout, ++number, GetTickCount64(), 0};
        check(capture.begin(picture.ref, false), "a picture begins");
        std::optional<CaptureResult> result;
        for (const auto end = GetTickCount64() + 3'000; !result && GetTickCount64() < end; Sleep(1)) result = capture.finished();
        check(result && result->taken, "and is taken");
        CaptureWitness witness;
        check(capture.hand_over(picture.ref, &witness).has_value() && witness.unbroken, "with a witness for its desktop");
        picture.unbroken = witness.unbroken;
        picture.nonce.fill(static_cast<std::uint8_t>(number % 255 + 1));
        renew(); // The first picture can take longer than leave lasts.
        input->published(picture);
        frame = {};
        frame[7] = static_cast<std::uint8_t>(number);
        frame[6] = static_cast<std::uint8_t>(number >> 8);
        std::copy(picture.nonce.begin(), picture.nonce.end(), frame.begin() + 8);
        check(input->painted({proof(staff_console::Op::ack, {})}), "which counts as painted");
    }
    void renew() { permission.until = now_us() + 250'000; input->permit(permission); }
    std::vector<std::uint8_t> proof(staff_console::Op op, const std::string& text) {
        staff_console::Message message;
        message.op = op;
        message.generation = permission.stamp.generation;
        message.mapping = permission.stamp.mapping;
        message.frame = frame;
        if (op == staff_console::Op::input) message.input_sequence = ++sequence;
        message.body.assign(text.begin(), text.end());
        const auto inner = staff_console::encode(message, staff_console::Direction::viewer_to_host);
        check(inner.has_value(), "a record that a viewer could write");
        std::vector<std::uint8_t> all(staff_console::proof_magic.begin(), staff_console::proof_magic.end());
        staff_console::detail::write32(all, op == staff_console::Op::input ? static_cast<std::uint32_t>((now_us() - taken_at) / 1'000) : 0);
        all.insert(all.end(), inner->begin(), inner->end());
        all.resize(all.size() + staff_console::signature_bytes, 1);
        return all;
    }
    InputOutcome say(const std::string& text) {
        renew();
        input->dispatch({++dispatches, proof(staff_console::Op::input, text), now_us()});
        for (const auto end = GetTickCount64() + 5'000; GetTickCount64() < end; Sleep(0)) if (const auto result = input->completed()) { check(result->dispatch == dispatches, "its own result"); placement = result->placement; return result->outcome; }
        throw std::runtime_error("an event never ended");
    }
    InputAccount settle() {
        input->withdraw();
        for (const auto end = GetTickCount64() + 5'000; GetTickCount64() < end; Sleep(1)) if (const auto it = input->account(); it.work_settled && (it.inputs_released || it.delivery_doubted)) return it;
        throw std::runtime_error("a screen never settled");
    }
};
std::string key(const std::string& name, int code, bool down = true) { return "{\"type\":\"key\",\"key\":\"" + name + "\",\"vk\":" + std::to_string(code) + ",\"down\":" + (down ? "true}" : "false}"); }

template <class F> bool until(F done, int limit_ms = 2'000) { for (const auto end = GetTickCount64() + limit_ms; GetTickCount64() < end; Sleep(1)) if (done()) return true; return done(); }

constexpr wchar_t other_desktop[] = L"FronteraInputTest";
bool in_front(const wchar_t* wanted) {
    const HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    wchar_t name[64]{};
    DWORD bytes = 0;
    const bool same = input && GetUserObjectInformationW(input, UOI_NAME, name, sizeof(name) - 2, &bytes) && CompareStringOrdinal(name, -1, wanted, -1, TRUE) == CSTR_EQUAL;
    if (input) CloseDesktop(input);
    return same;
}

// Whether a key that somebody presses now arrives in this window. Only then does it say anything that nothing else has arrived there.
bool hears(Window& window) {
    bool taken = false;
    std::thread([&] {
        INPUT keys[2]{};
        for (auto& key : keys) { key.type = INPUT_KEYBOARD; key.ki.wVk = 'Z'; }
        keys[1].ki.dwFlags = KEYEVENTF_KEYUP;
        taken = SetThreadDesktop(window.desktop) && SendInput(2, keys, sizeof(INPUT)) == 2;
    }).join();
    const bool heard = taken && until([&] { return window.downs == 1 && window.ups == 1 && window.read().size() == 1; });
    window.clear();
    return heard;
}

// What was pressed before a desktop changed can arrive here long after it came back. Keys arrive in their order, so once this one has,
// nothing of before is left, and counting can begin again.
void drain(Window& window) {
    INPUT keys[2]{};
    for (auto& key : keys) { key.type = INPUT_KEYBOARD; key.ki.wVk = 'Z'; }
    keys[1].ki.dwFlags = KEYEVENTF_KEYUP;
    check(SendInput(2, keys, sizeof(INPUT)) == 2 && until([&] { return window.read().find_first_of(L"zZ") != std::wstring::npos; }), "our own window keeps up");
    window.clear();
}

void typing(int rounds) {
    const HDESK home = OpenInputDesktop(0, FALSE, GENERIC_ALL);
    wchar_t name[64]{};
    DWORD bytes = 0;
    check(home && GetUserObjectInformationW(home, UOI_NAME, name, sizeof(name) - 2, &bytes) && CompareStringOrdinal(name, -1, L"Default", -1, TRUE) == CSTR_EQUAL, "the ordinary desktop is in front");
    const HDESK away = CreateDesktopW(other_desktop, nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    check(away != nullptr, "a desktop of our own");
    struct Back { HDESK to; ~Back() { SwitchDesktop(to); } } back{home}; // Whatever happens.
    {
        Window here(home, 100), there(away, 500);
        check(here.handle && there.handle, "two windows");
        check(until([&] { return GetForegroundWindow() == here.handle; }), "ours has the keyboard. Start this from a window in front");
        Session it;
        it.next_screen();
        for (const auto& [letter, code] : {std::pair<const char*, int>{"a", 65}, {"B", 66}, {"7", 55}, {"\xC3\xA4", 222}}) check(it.say(key(letter, code)) == InputOutcome::delivered, "a letter");
        check(until([&] { return here.read() == L"aB7\u00E4"; }), "arrives exactly as it was meant, whatever the layout");
        here.clear();
        // Two keys are really down, and up again after a withdrawal. Many times, because it must never depend on luck.
        for (int round = 1; round <= 40; ++round) {
            const auto when = ", time " + std::to_string(round);
            here.clear();
            check(it.say(key("Shift", 16)) == InputOutcome::delivered && it.say(key("ArrowLeft", 37)) == InputOutcome::delivered && it.input->account().held == 2, "two keys are held" + when);
            check(until([&] { return here.downs == 2 && (GetAsyncKeyState(VK_LSHIFT) & 0x8000) && (GetAsyncKeyState(VK_LEFT) & 0x8000); }), "and really down" + when);
            const auto account = it.settle();
            check(account.inputs_released && !account.delivery_doubted, "the account says that they are up" + when + ": held " + std::to_string(account.held) + ", in doubt " + std::to_string(account.delivery_doubted));
            // Windows takes them at once, and tells this thread and this window a moment later.
            check(until([&] { return here.ups == 2; }), "both ends arrive" + when + ": " + std::to_string(here.ups));
            check(until([&] { return !(GetAsyncKeyState(VK_LSHIFT) & 0x8000) && !(GetAsyncKeyState(VK_LEFT) & 0x8000); }), "and they are up for Windows too" + when);
            it.next_screen();
        }

        it.next_screen();
        RECT box{};
        GetWindowRect(here.handle, &box);
        const auto& display = it.permission.layout;
        const auto normal = [](std::int64_t at, std::uint32_t extent) { return std::to_string(at * 65'535 / (extent - 1)); };
        check(it.say("{\"type\":\"move\",\"x\":" + normal((box.left + box.right) / 2 - display.left, display.width) + ",\"y\":" + normal((box.top + box.bottom) / 2 - display.top, display.height) + "}") == InputOutcome::delivered, "the pointer moves");
        POINT at{};
        check(GetCursorPos(&at) && std::abs(at.x - (box.left + box.right) / 2) <= 1 && std::abs(at.y - (box.top + box.bottom) / 2) <= 1, "to exactly that place");
        check(it.say("{\"type\":\"button\",\"button\":0,\"down\":true}") == InputOutcome::delivered && it.say("{\"type\":\"button\",\"button\":0,\"down\":false}") == InputOutcome::delivered && until([&] { return here.clicks == 1 && here.releases == 1; }), "and clicks there");
        check(it.settle().inputs_released, "and nothing is held");

        // The desktop changes at every step of an event. Nothing may ever reach the other one, not even the end of a key.
        here.clear();
        const char* const stages[] = {"queued", "before validation", "after validation", "before delivery", "after delivery"};
        for (int pass = 0; pass < 10; ++pass) {
            const int stage = pass / 2;
            const bool letting_go = pass % 2 != 0;
            const auto when = std::string(letting_go ? "letting go, " : "pressing, ") + stages[stage];
            std::map<InputOutcome, int> outcomes;
            int doubted = 0, arrived = 0;
            for (int round = 0; round < rounds; ++round) {
                check(until([&] { return GetForegroundWindow() == here.handle; }), "our window has the keyboard again");
                drain(here);
                Session one; // A doubt is for good, so each round has a helper of its own.
                one.next_screen();
                if (letting_go) check(one.say(key("Shift", 16)) == InputOutcome::delivered && until([&] { return here.downs == 1; }), "a key is held");
                here.clear();
                there.clear();
                const auto switched = std::make_shared<std::atomic<bool>>(false);
                {
                    const std::scoped_lock held(one.hooks->lock);
                    one.hooks->at = [&, switched, done = std::make_shared<bool>(false)](InputStage now) {
                        if (static_cast<int>(now) == stage && !std::exchange(*done, true)) *switched = SwitchDesktop(away) && until([] { return in_front(other_desktop); });
                    };
                }
                // Letting go: its own end, one word for everything, or nothing but the withdrawal, which is no event and passes only the last three.
                const int way = letting_go ? round % (stage < 2 ? 2 : 3) : -1;
                const auto outcome = way == 2 ? InputOutcome::none : one.say(way == 0 ? key("Shift", 16, false) : way == 1 ? "{\"type\":\"release\"}" : round % 2 ? key("a", 65) : key("Shift", 16));
                if (way != 2) ++outcomes[outcome];
                const auto account = one.settle();
                check(*switched, "Windows has really switched, " + when);
                Sleep(5);
                check(there.empty(), "the other desktop never got anything, " + when);
                check(hears(there) && there.empty(), "and it would have got it, " + when);
                if (letting_go) {
                    check(way == 2 || outcome == InputOutcome::unknown, "nobody vouches for the end of a key, " + when);
                    check(account.held == 1 && !account.inputs_released && account.delivery_doubted, "the key stays in the account, " + when);
                    // After delivery Windows has it, but the desktop changes before this window has read it. It can still arrive, and it can be lost.
                    // The account calls it unknown either way. It never comes twice, and never to the other desktop.
                    if (stage == 4) static_cast<void>(until([&] { return here.ups == 1; }, 100));
                    check(!here.downs && here.ups <= (stage < 4 ? 0 : 1), "Windows was asked once or never, " + when + ", way " + std::to_string(way) + ", round " + std::to_string(round) + ": " + std::to_string(here.downs) + " down, " + std::to_string(here.ups) + " up");
                    arrived += here.ups;
                } else if (stage < 4) check(outcome == InputOutcome::refused && here.empty() && account.inputs_released && !account.delivery_doubted, "nothing was typed after a switch, " + when);
                else if (round % 2) check(outcome == InputOutcome::delivered && one.placement == InputPlacement::closed && account.inputs_released && !account.delivery_doubted, "Windows had taken a whole character, and its desktop was gone, " + when);
                else check(outcome == InputOutcome::unknown && account.held == 1 && !account.inputs_released && account.delivery_doubted, "a key that went down there may still be down, " + when);
                doubted += account.delivery_doubted;
                check(SwitchDesktop(home) && until([] { return in_front(L"Default"); }), "back");
                check(until([&] { return GetForegroundWindow() == here.handle; }), "and our window has the keyboard");
                Sleep(5);
                check(there.empty(), "also not afterwards");
                if (GetAsyncKeyState(VK_LSHIFT) & 0x8000) { // Nobody else presses anything here, so this is what the account has to admit.
                    check(!account.inputs_released && account.delivery_doubted, "a key that stayed down is in the account");
                    INPUT up{};
                    up.type = INPUT_KEYBOARD;
                    up.ki.wScan = 0x2A;
                    up.ki.dwFlags = KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP;
                    SendInput(1, &up, sizeof(up)); // Only the test cleans up like this. The helper never does.
                }
            }
            std::cout << "switch, " << when << ": " << rounds << " rounds, all of them switched and heard over there; " << outcomes[InputOutcome::refused] << " refused, " << outcomes[InputOutcome::unknown] << " unknown, " << outcomes[InputOutcome::delivered] << " delivered, " << doubted << " in doubt, " << arrived << " ends of a key arrived here, 0 on the other desktop\n";
        }
    }
    CloseDesktop(away);
    CloseDesktop(home);
}

// A page of our own with a box for a password and a button. Nothing is typed into it.
struct Page {
    HWND handle = nullptr, box = nullptr, button = nullptr;
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread thread;

    Page() : thread([this] { run(); }) { WaitForSingleObject(ready, 5'000); }
    ~Page() {
        PostMessageW(handle, WM_CLOSE, 0, 0);
        thread.join();
        CloseHandle(ready);
    }
    enum Ask : UINT { focus = WM_APP, enable, destroy, hang };
    void ask(Ask what, WPARAM with = 0, HWND whom = nullptr) const { SendMessageW(handle, what, with, reinterpret_cast<LPARAM>(whom)); }
    void run() {
        WNDCLASSW kind{};
        kind.lpfnWndProc = [](HWND window, UINT message, WPARAM first, LPARAM second) -> LRESULT {
            const auto whom = reinterpret_cast<HWND>(second);
            switch (message) {
            case focus: SetFocus(whom); return 0;
            case enable: EnableWindow(whom, first != 0); return 0;
            case destroy: DestroyWindow(whom); return 0;
            case hang: Sleep(static_cast<DWORD>(first)); return 0;
            case WM_DESTROY: PostQuitMessage(0); return 0;
            }
            return DefWindowProcW(window, message, first, second);
        };
        kind.hInstance = GetModuleHandleW(nullptr);
        kind.lpszClassName = L"FronteraBoxTest";
        kind.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        RegisterClassW(&kind);
        handle = CreateWindowExW(WS_EX_TOPMOST, kind.lpszClassName, L"Frontera box test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 320, 200, nullptr, nullptr, kind.hInstance, nullptr);
        box = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_PASSWORD, 10, 10, 200, 24, handle, nullptr, kind.hInstance, nullptr);
        button = CreateWindowExW(0, L"BUTTON", L"-", WS_CHILD | WS_VISIBLE, 10, 50, 100, 24, handle, nullptr, kind.hInstance, nullptr);
        SetForegroundWindow(handle);
        SetFocus(box);
        SetEvent(ready);
        for (MSG message{}; GetMessageW(&message, nullptr, 0, 0) > 0;) { TranslateMessage(&message); DispatchMessageW(&message); }
    }
};

// A key is down all the while, and the desktop changes at any moment. Whoever looks at the keyboard may say that it is down, or that
// nobody can say it. Never that nothing is down, although Windows itself gives no sign when it refuses.
void watched(int rounds) {
    const HDESK home = OpenInputDesktop(0, FALSE, GENERIC_ALL), away = CreateDesktopW(other_desktop, nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    check(home && away, "two desktops");
    struct Back { HDESK to; ~Back() { SwitchDesktop(to); } } back{home};
    INPUT shift{};
    shift.type = INPUT_KEYBOARD;
    shift.ki.wScan = 0x2A;
    shift.ki.dwFlags = KEYEVENTF_SCANCODE;
    int down = 0, unknown = 0, clear = 0;
    {
        Window here(home, 100), there(away, 500);
        check(until([&] { return GetForegroundWindow() == here.handle; }) && SendInput(1, &shift, sizeof(shift)) == 1 && until([] { return (GetAsyncKeyState(VK_LSHIFT) & 0x8000) != 0; }), "a key is down");
        std::atomic<bool> over{false};
        std::thread switching([&] { for (int at = 0; !over; ++at) { SwitchDesktop(at % 2 ? home : away); Sleep(static_cast<DWORD>(at % 7)); } SwitchDesktop(home); });
        std::thread([&] {
            const auto keyboard = windows_keys();
            for (int round = 0; round < rounds * 20; ++round) {
                const auto keys = keyboard->read(Desktop::standard);
                ++(keys == agent_link::Keys::down ? down : keys == agent_link::Keys::clear ? clear : unknown);
            }
        }).join();
        over = true;
        switching.join();
        check(until([] { return in_front(L"Default"); }), "back");
        shift.ki.dwFlags |= KEYEVENTF_KEYUP;
        SendInput(1, &shift, sizeof(shift));
        check(until([] { return !(GetAsyncKeyState(VK_LSHIFT) & 0x8000); }), "and the key is up again");
    }
    CloseDesktop(away);
    CloseDesktop(home);
    std::cout << "a key that is down while the desktop changes: " << down << " times seen, " << unknown << " times nobody could say\n";
    check(!clear && down && unknown, "never called clear: " + std::to_string(clear));
}

// A desktop that this program may not open, as while the PC is locked or asks for an approval. Nobody can say anything then, and once the
// ordinary one is back, it can be watched as before.
void watched_again() {
    const HDESK home = OpenInputDesktop(0, FALSE, GENERIC_ALL);
    SECURITY_DESCRIPTOR nobody{};
    ACL empty{};
    check(home && InitializeAcl(&empty, sizeof(empty), ACL_REVISION) && InitializeSecurityDescriptor(&nobody, SECURITY_DESCRIPTOR_REVISION) && SetSecurityDescriptorDacl(&nobody, TRUE, &empty, FALSE), "nobody may open it");
    SECURITY_ATTRIBUTES closed{sizeof(closed), &nobody, FALSE};
    const HDESK shut = CreateDesktopW(L"FronteraInputShut", nullptr, nullptr, 0, GENERIC_ALL, &closed);
    check(shut != nullptr, "a desktop that is shut");
    struct Back { HDESK to; ~Back() { SwitchDesktop(to); } } back{home};
    bool before = false, meanwhile = true, after = false;
    std::thread([&] {
        const auto keyboard = windows_keys();
        const auto told = [&] { return keyboard->read(Desktop::standard) != agent_link::Keys::unknown; };
        before = until(told);
        meanwhile = !SwitchDesktop(shut) || !until([] { return !in_front(L"Default"); }) || told() || told();
        SwitchDesktop(home);
        after = until(told);
    }).join();
    CloseDesktop(shut);
    CloseDesktop(home);
    check(before && !meanwhile && after, "the keyboard can be watched, then nobody can say anything, and then it can be watched again");
    std::cout << "a desktop that nobody may open: the keyboard can be watched again afterwards\n";
}

// What Windows says about a box after a character: that it still has the keyboard, that it is closed, or nothing at all.
void boxes() {
    Page page;
    std::exception_ptr wrong;
    std::thread([&] {
        try {
            const auto source = windows_focus();
            const auto facts = SurfaceObserver(5).read();
            check(facts && facts->layout && facts->desktop == Desktop::standard, "the ordinary desktop is in front");
            const auto& layout = *facts->layout;
            const auto after = [&] { return source->after(Desktop::standard, layout); };
            std::optional<FocusShape> first;
            const auto look = [&] { page.ask(Page::focus, 0, page.box); return until([&] { first = source->read(Desktop::standard, layout); return first && first->edit && first->masked && !first->identity.empty(); }); };
            check(look(), "a box for a password has the keyboard. Start this from a window in front");
            auto now = after();
            check(now.shape && now.shape->process == first->process && now.shape->identity == first->identity, "and still has it");
            page.ask(Page::focus, 0, page.button);
            now = after();
            check(now.shape && now.shape->process == first->process && !now.shape->edit && now.answered && !now.closed, "then a button of the same page has it");
            check(look(), "the box again");
            PostMessageW(page.handle, Page::hang, 2'500, 0);
            Sleep(50);
            now = after();
            check(!now.answered && !now.closed, "a page that does not answer says nothing, whatever Windows says for it");
            page.ask(Page::focus, 0, page.button); // Waits until the page is back.
            page.ask(Page::enable, 0, page.box);
            check(after().closed, "a box that is shut says so");
            page.ask(Page::enable, 1, page.box);
            check(!after().closed, "an open one does not");
            page.ask(Page::destroy, 0, page.box);
            check(after().closed, "and one that is gone is closed as well");
        } catch (...) { wrong = std::current_exception(); }
    }).join();
    if (wrong) std::rethrow_exception(wrong);
    std::cout << "a password box: still there, left, closed, gone and not answering are all told apart\n";
}

} // namespace

int main(int count, char** values) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    try {
        reading();
        watching();
        const bool focus = count >= 2 && std::string(values[1]) == "--focus";
        if (count != 1 && !focus) throw std::runtime_error("Nothing, or --focus <rounds> on the isolated test machine");
        if (focus) {
            typing(count > 2 ? std::stoi(values[2]) : 100);
            watched(count > 2 ? std::stoi(values[2]) : 100);
            watched_again();
            boxes();
        }
        std::cout << "Frontera input on this Windows (native) passed " << checks << " checks" << (focus ? ", with real keys and clicks" : ", without any key or click") << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera input on this Windows (native) failed: " << error.what() << '\n';
        return 1;
    }
}
