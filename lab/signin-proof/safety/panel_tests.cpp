// Tests for the Stop panel on the ordinary desktop. They open the real panel for a few seconds in the corner of this PC, and other
// small windows above it. Nothing takes the keyboard or the mouse, and nothing is ever clicked with a real one. Whether the
// desktop is open is played, so nobody has to lock a PC for it.
// Usage: panel_tests, or panel_tests --picture <folder> for a picture of it at 100% and at 150%.

#include "../../../native/secure_console_observation.hpp"
#include "../../../native/secure_console_panel.hpp"
#include "../../../native/secure_console_panel_layout.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

using namespace frontera::secure_console;
using frontera::indicator::Rect;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

std::uint64_t clock_us() {
    LARGE_INTEGER ticks{}, frequency{};
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&ticks);
    return static_cast<std::uint64_t>(ticks.QuadPart / frequency.QuadPart * 1'000'000 + ticks.QuadPart % frequency.QuadPart * 1'000'000 / frequency.QuadPart);
}

void pump() {
    MSG message{};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
}

// A window of somebody else's, above everything. Never active.
class Cover {
public:
    Cover(const RECT& at, const wchar_t* type = L"STATIC", const wchar_t* text = L"") {
        window_ = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, type, text, WS_POPUP | WS_BORDER, at.left, at.top, at.right - at.left, at.bottom - at.top, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        SetWindowPos(window_, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }
    ~Cover() { if (window_) DestroyWindow(window_); }
    Cover(const Cover&) = delete;
    Cover& operator=(const Cover&) = delete;

private:
    HWND window_ = nullptr;
};

// A part of somebody else's on the panel itself, right above Stop. No window covers it, but a click would not reach it.
class Blocker {
public:
    Blocker();
    ~Blocker() { remove(); }
    void remove() { if (window_) DestroyWindow(std::exchange(window_, nullptr)); }
    Blocker(const Blocker&) = delete;
    Blocker& operator=(const Blocker&) = delete;

private:
    HWND window_ = nullptr;
};

struct World {
    struct Played { std::atomic<bool> open{true}, hangs{false}; std::atomic<int> news{0}; };
    std::shared_ptr<Played> played = std::make_shared<Played>();
    std::unique_ptr<PanelPort> panel;

    explicit World(std::uint64_t patience_us = 8'000'000) {
        panel = windows_panel({clock_us, [played = played] { while (played->hangs) Sleep(5); return played->open.load(); }, [played = played] { ++played->news; }, patience_us});
    }
    ~World() { played->hangs = false; }
    PanelEvidence now() const { return panel->now(); }
    bool until(auto&& reached, int milliseconds = 3'000) const {
        for (const auto end = GetTickCount64() + milliseconds; GetTickCount64() < end; Sleep(1)) { pump(); if (reached()) return true; }
        return false;
    }
    std::uint64_t quiet = 0; // The interruptions at the last proof.
    World& shown() { check(until([&] { return proven(now(), clock_us()); }), "the panel is proven: state " + std::to_string(static_cast<int>(now().state)) + ", loss " + std::to_string(static_cast<int>(now().loss))); quiet = now().quiet; check(quiet == panel->interruptions(), "the proof holds for the interruptions until now"); return *this; }
    static HWND window() {
        for (HWND at = nullptr; (at = FindWindowExW(nullptr, at, console_panel_class, nullptr)) != nullptr;) {
            DWORD process = 0;
            GetWindowThreadProcessId(at, &process);
            if (process == GetCurrentProcessId() && GetWindowLongPtrW(at, GWLP_USERDATA)) return at;
        }
        return nullptr;
    }
    static RECT place(int control = 0) { RECT at{}; GetWindowRect(control ? GetDlgItem(window(), control) : window(), &at); return at; }
    // What the panel says once it is over. Nothing is proven from the first doubt on.
    void ends(PanelLoss how, const std::string& what, int milliseconds = 1'000) const {
        const auto began = clock_us();
        check(until([&] { return !proven(now(), clock_us()); }, milliseconds), what + ": the proof is gone");
        const auto gone = clock_us() - began;
        check(gone < panel_fresh_us + 50'000, what + ": at once, not after " + std::to_string(gone / 1'000) + " ms");
        check(until([&] { return now().state == PanelState::lost; }, milliseconds) && now().loss == how, what + ": it is over for that reason, not " + std::to_string(static_cast<int>(now().loss)));
        check(until([&] { return !IsWindowVisible(window()); }), what + ": and it does not stay there");
        Sleep(150);
        check(now().state == PanelState::lost && !proven(now(), clock_us()), what + ": for good");
        check(panel->interruptions() > quiet && now().quiet < panel->interruptions(), what + ": who only asks for interruptions hears of it too");
    }
};

// Every scaling that Windows offers on a display, with the real font. Nothing is cut off, and nothing lies on something else.
void layouts() {
    const HDC dc = GetDC(nullptr);
    const Rect work{0, 0, 7680, 4280};
    for (const unsigned dpi : {96u, 120u, 144u, 168u, 192u, 216u, 240u, 288u, 336u, 384u, 432u, 480u}) {
        const auto at = " at " + std::to_string(dpi * 100 / 96) + "%";
        const HFONT font = frontera::managed_panel::create_font(dpi);
        for (const std::uint64_t seconds : {0, 59, 754, 1'800, 5'999}) check(panel::verified_layout(work, dpi, dc, font, panel::title_text(seconds)).has_value(), "every word fits" + at);
        const auto made = *panel::verified_layout(work, dpi, dc, font, panel::title_text(0));
        const auto shared = *frontera::managed_panel::verified_layout(work, dpi, false, frontera::managed_panel::Stage::staff_sharing, dc, font, L"Pause", L"Frontera Staff 00:00");
        check(made.window == shared.window && made.client == shared.client && made.stop == shared.stop, "the panel and Stop are where and as large as they have always been" + at);
        check(made.title.left == shared.title.left && made.title.right == shared.toggle.right && made.status.right == made.title.right && made.status.right < made.stop.left, "and the words have the rest" + at);
        check(!panel::verified_layout(work, dpi, dc, font, panel::title_text(0) + L" and some more words that nobody could read").has_value(), "words that would be cut off are refused" + at);
        check(!panel::verified_layout({0, 0, made.window.width(), made.window.height()}, dpi, dc, font, panel::title_text(0)).has_value(), "and so is a display without room" + at);
        DeleteObject(font);
    }
    ReleaseDC(nullptr, dc);
    check(panel::title_text(0) == L"IT support connected 00:00" && panel::title_text(754) == L"IT support connected 12:34", "the title says who and for how long");
}

Blocker::Blocker() {
    const HWND panel = World::window();
    const RECT stop = World::place(104);
    POINT corner{stop.left, stop.top};
    ScreenToClient(panel, &corner);
    window_ = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"BUTTON", L"", WS_CHILD | WS_VISIBLE, corner.x, corner.y, stop.right - stop.left, stop.bottom - stop.top, panel, nullptr, GetModuleHandleW(nullptr), nullptr);
    SetWindowPos(window_, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

void rules() {
    PanelEvidence it{PanelState::visible, PanelLoss::none, 1, 1'000'000, 1'000'000, 0};
    check(proven(it, 1'000'000) && proven(it, 1'249'999), "a proof counts for a quarter of a second");
    check(!proven(it, 1'250'000) && !proven(it, 999'999), "not longer, and not before it was made");
    for (const auto state : {PanelState::none, PanelState::starting, PanelState::lost}) { it.state = state; check(!proven(it, 1'000'001), "only one that is visible is proven"); }

    HANDLE token = nullptr;
    DWORD elevated = 0, bytes = 0;
    check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) && GetTokenInformation(token, TokenElevation, &elevated, sizeof(elevated), &bytes), "who runs this");
    CloseHandle(token);
    check(read_own_token() == (elevated ? OwnToken::other : OwnToken::ordinary), "a person's own program is ordinary, and one with more rights is not");
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    check(!ordinary_desktop(0) && !ordinary_desktop(session + 1), "another session is never the one");
}

void shows() {
    World it;
    check(!proven(it.now(), clock_us()) && it.now().state == PanelState::starting, "nothing is proven before it was looked at");
    it.shown();
    check(GetForegroundWindow() != World::window(), "and it took nobody's keyboard");
    const auto first = it.now();
    std::uint64_t oldest = 0;
    it.until([&] { const auto now = it.now(); const auto clock = clock_us(); oldest = std::max(oldest, clock > now.at ? clock - now.at : 0); return now.sequence >= first.sequence + 12; });
    const auto later = it.now();
    check(later.sequence >= first.sequence + 12 && later.breaks == 0 && later.at > first.at, "it is looked at again and again");
    check(oldest < panel_fresh_us, "often enough: the oldest proof was " + std::to_string(oldest / 1'000) + " ms old");
    wchar_t title[64]{};
    check(it.until([&] { GetWindowTextW(GetDlgItem(World::window(), 101), title, ARRAYSIZE(title)); return std::wstring_view(title) == L"IT support connected 00:01"; }), "it counts the time");
    check(proven(it.now(), clock_us()), "and is proven all the while");

    int parts = 0, buttons = 0;
    for (HWND child = nullptr; (child = FindWindowExW(World::window(), child, nullptr, nullptr)) != nullptr; ++parts) {
        wchar_t kind[16]{}, words[64]{};
        GetClassNameW(child, kind, ARRAYSIZE(kind));
        GetWindowTextW(child, words, ARRAYSIZE(words));
        if (_wcsicmp(kind, L"Button") == 0) { ++buttons; check(std::wstring_view(words) == L"Stop", "the only button says Stop"); }
        if (GetDlgCtrlID(child) == 102) check(std::wstring_view(words) == L"Can see and control this PC", "and the second line says what that means");
    }
    check(parts == 3 && buttons == 1, "two lines and one button, and nothing that nobody can see");

    const auto at = World::place();
    const Cover beside({at.left - 60, at.top - 60, at.left - 4, at.top - 4});
    const auto before = it.now().sequence;
    check(it.until([&] { return it.now().sequence >= before + 4; }) && it.now().breaks == 0, "a window beside it does not matter");
}

void comes_and_goes() {
    World it;
    it.shown();
    for (int round = 1; round <= 3; ++round) {
        it.played->open = false; // The PC is being locked, or asks for an approval.
        check(it.until([&] { return it.now().state == PanelState::starting; }, 250) && it.now().breaks == static_cast<std::uint32_t>(round), "a desktop that is gone proves nothing");
        check(it.panel->interruptions() > it.quiet, "and it is counted as an interruption");
        {
            const Cover lock(World::place()); // Windows' own lock screen lies above it. That is nobody's Stop.
            Sleep(400);
            check(it.now().state == PanelState::starting, "and it is not the end either");
        }
        it.played->open = true;
        it.shown();
    }
    { // The cover comes first, and Windows says a moment later that it is locked.
        const Cover lock(World::place());
        check(it.until([&] { return it.now().state == PanelState::starting; }, 250), "covered counts at once");
        it.played->open = false;
        Sleep(300);
        check(it.now().state == PanelState::starting, "a lock screen that is faster than the news of it is no end");
    }
    it.played->open = true;
    it.shown();
    for (int round = 0; round < 3; ++round) { // Nothing is above it, and still a click on Stop would not reach it. That is a doubt, and it may be looked at once more.
        Blocker brief;
        check(it.until([&] { return it.now().state == PanelState::starting; }, 250), "a missed button counts at once");
        brief.remove();
        check(it.until([&] { return it.now().state != PanelState::starting; }, 600) && it.now().state == PanelState::visible, "and one that is there again at the second look goes on");
    }
    {
        const Blocker stays;
        it.ends(PanelLoss::covered, "a Stop that cannot be reached");
    }
}

// What was certain once is never forgiven.
void brief_covers() {
    for (int round = 0; round < 3; ++round) {
        World it;
        it.shown();
        {
            const Cover brief(World::place(104));
            check(it.until([&] { return it.now().state != PanelState::visible; }, 250), "covered counts at once");
        }
        check(it.until([&] { return it.now().state != PanelState::starting; }, 600) && it.now().state == PanelState::lost && it.now().loss == PanelLoss::covered, "a window that was above Stop for a moment ends it, also when it is gone again");
    }
}

// The helper takes the panel down at the very end.
void closing() {
    {
        World it;
        it.shown();
        it.panel->close();
        check(it.until([&] { return it.now().closed; }, 500) && it.now().loss == PanelLoss::none, "a panel that is taken down has not been lost");
        const auto last = it.now();
        Sleep(250);
        check(it.now() == last, "and says nothing more");
    }
    for (const bool stop : {true, false}) {
        World it;
        it.shown();
        const HWND panel = World::window();
        if (stop) PostMessageW(panel, WM_COMMAND, MAKEWPARAM(104, BN_CLICKED), reinterpret_cast<LPARAM>(GetDlgItem(panel, 104)));
        else PostMessageW(panel, WM_CLOSE, 0, 0);
        it.panel->close();
        check(it.until([&] { return it.now().closed; }, 500) && it.now().loss == (stop ? PanelLoss::stop : PanelLoss::closed), "what was pressed before that is still heard");
    }
    {
        World it;
        it.shown();
        it.played->hangs = true;
        Sleep(150);
        it.panel->close();
        Sleep(200);
        check(!it.now().closed, "one that hangs never says that it is down");
        it.played->hangs = false;
        check(it.until([&] { return it.now().closed; }, 500), "until it goes on");
    }
}

void ends() {
    const auto press = [](int id) { SendMessageW(World::window(), WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), reinterpret_cast<LPARAM>(GetDlgItem(World::window(), id))); };
    const auto one = [](PanelLoss how, const std::string& what, auto&& happens) {
        World it;
        it.shown();
        const auto news = it.played->news.load();
        happens();
        it.ends(how, what);
        check(it.played->news > news, what + ": whoever waits hears of it");
    };
    one(PanelLoss::stop, "Stop", [&] { press(104); });
    one(PanelLoss::closed, "closed", [] { SendMessageW(World::window(), WM_CLOSE, 0, 0); });
    one(PanelLoss::destroyed, "destroyed", [] { SendMessageW(World::window(), WM_DESTROY, 0, 0); });
    one(PanelLoss::structure, "hidden", [] { ShowWindow(World::window(), SW_HIDE); });
    one(PanelLoss::structure, "hidden and shown again", [] { ShowWindow(World::window(), SW_HIDE); Sleep(20); ShowWindow(World::window(), SW_SHOWNOACTIVATE); });
    one(PanelLoss::structure, "a disabled panel", [] { EnableWindow(World::window(), FALSE); });
    for (const int part : {101, 102, 104}) { // Whatever happens to a single one of its parts.
        const auto name = " part " + std::to_string(part);
        const auto it = [part] { return GetDlgItem(World::window(), part); };
        one(PanelLoss::structure, "a disabled" + name, [&] { EnableWindow(it(), FALSE); });
        one(PanelLoss::structure, "a hidden" + name, [&] { ShowWindow(it(), SW_HIDE); });
        one(PanelLoss::structure, "a moved" + name, [&] { SetWindowPos(it(), nullptr, 3, 3, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); });
        one(PanelLoss::structure, "a smaller" + name, [&] { SetWindowPos(it(), nullptr, 0, 0, 9, 9, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); });
        one(PanelLoss::structure, "another font on" + name, [&] { SendMessageW(it(), WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(SYSTEM_FONT)), TRUE); });
        one(PanelLoss::structure, "other words on" + name, [&] { // The panel itself writes its title once a second, so this one insists.
            for (const auto end = GetTickCount64() + 400; IsWindowVisible(World::window()) && GetTickCount64() < end; Sleep(1)) SetWindowTextW(it(), L"Help");
        });
    }
    one(PanelLoss::structure, "moved", [] { SetWindowPos(World::window(), nullptr, 40, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); });
    one(PanelLoss::structure, "smaller", [] { SetWindowPos(World::window(), nullptr, 0, 0, 60, 40, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); });
    one(PanelLoss::structure, "below the others", [] { SetWindowPos(World::window(), HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); });
    one(PanelLoss::structure, "see-through", [] { SetWindowLongPtrW(World::window(), GWL_EXSTYLE, GetWindowLongPtrW(World::window(), GWL_EXSTYLE) | WS_EX_LAYERED); });

    for (const int control : {0, 101, 102, 104}) {
        World it;
        it.shown();
        const Cover above(World::place(control));
        it.ends(PanelLoss::covered, "covered at " + std::to_string(control));
    }
    { // One that looks exactly the same, above the real one.
        World it;
        it.shown();
        const Cover forged(World::place(), console_panel_class, L"Frontera");
        it.ends(PanelLoss::covered, "a forged panel");
    }
    { // Covered from the beginning.
        const auto corner = [] { World it; it.shown(); return World::place(); }();
        World it(700'000);
        it.played->open = false;
        check(it.until([] { return World::window() != nullptr; }), "it waits for the desktop");
        const Cover above(corner);
        it.played->open = true;
        bool ever = false;
        check(it.until([&] { ever = ever || proven(it.now(), clock_us()); return it.now().state == PanelState::lost; }) && !ever && it.now().loss == PanelLoss::covered && it.now().sequence == 0, "one that never was visible is never proven, and ends");
    }
    { // Two things at once. Whoever pressed Stop is heard.
        World it;
        it.shown();
        SendMessageW(World::window(), WM_CLOSE, 0, 0);
        press(104);
        check(it.now().state == PanelState::lost && it.now().loss == PanelLoss::stop, "Stop comes before every other reason");
        SendMessageW(World::window(), WM_CLOSE, 0, 0);
        check(it.now().loss == PanelLoss::stop, "and stays");
    }
    { // It was already lost for another reason when somebody closes it.
        World it;
        it.shown();
        SetWindowTextW(GetDlgItem(World::window(), 104), L"Help");
        check(it.until([&] { return it.now().state == PanelState::lost; }) && it.now().loss == PanelLoss::structure, "lost");
        SendMessageW(World::window(), WM_CLOSE, 0, 0);
        check(it.now().loss == PanelLoss::closed, "closing it is heard as well");
        press(104);
        check(it.now().loss == PanelLoss::stop, "and so is Stop");
    }
    { // Stop in the same moment as the lock.
        World it;
        it.shown();
        it.played->open = false;
        press(104);
        check(it.now().loss == PanelLoss::stop, "Stop is heard while the PC is being locked");
    }
}

void hangs() {
    auto it = std::make_unique<World>();
    it->shown();
    it->played->hangs = true;
    Sleep(20);
    const auto last = it->now();
    const auto began = clock_us();
    for (int at = 0; at < 1'000; ++at) it->now();
    check(clock_us() - began < 50'000, "asking never waits for a panel that hangs");
    check(it->until([&] { return !proven(it->now(), clock_us()); }, 600), "its last proof runs out by itself");
    Sleep(200);
    const auto now = it->now();
    check(now.beat <= last.beat + 150'000 && clock_us() - now.beat > 200'000 && now.state != PanelState::lost, "it says nothing any more, and everybody can see that");
    const auto played = it->played;
    const auto ending = clock_us();
    it->panel.reset();
    check(clock_us() - ending < 900'000, "nobody waits for it at the end");
    played->hangs = false;
    Sleep(100);
}

// The same parts, words, font and places as the panel, for a scaling that this display need not have.
void picture(const std::filesystem::path& folder) {
    const auto instance = GetModuleHandleW(nullptr);
    WNDCLASSW type{};
    type.hInstance = instance;
    type.lpfnWndProc = DefWindowProcW;
    type.hbrBackground = GetSysColorBrush(COLOR_INFOBK);
    type.lpszClassName = L"Frontera.ConsolePanelPicture";
    check(RegisterClassW(&type) != 0, "a class");
    RECT area{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0);
    for (const unsigned dpi : {96u, 144u}) {
        const HWND window = frontera::request_window::create_host(instance, type.lpszClassName, L"Frontera", true, nullptr);
        const auto title = panel::title_text(4);
        const auto controls = panel::make_controls(window, instance, title);
        const HFONT font = frontera::managed_panel::create_font(dpi);
        const HDC screen = GetDC(window), memory = CreateCompatibleDC(screen);
        const auto layout = panel::verified_layout({area.left, area.top, area.right, area.bottom}, dpi, screen, font, title);
        check(layout && panel::arrange(window, controls, *layout, font), "the parts are in their places");
        pump();
        BITMAPINFO info{};
        info.bmiHeader = {sizeof(BITMAPINFOHEADER), static_cast<LONG>(layout->window.width()), static_cast<LONG>(layout->window.height()), 1, 32, BI_RGB, 0, 0, 0, 0, 0};
        void* bits = nullptr;
        const HBITMAP bitmap = CreateDIBSection(memory, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
        const auto before = SelectObject(memory, bitmap);
        check(PrintWindow(window, memory, 0) != FALSE, "a picture");
        GdiFlush();
        const DWORD bytes = static_cast<DWORD>(layout->window.width() * layout->window.height() * 4), head = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
        const BITMAPFILEHEADER file{0x4D42, head + bytes, 0, 0, head};
        std::ofstream out(folder / ("panel-" + std::to_string(dpi * 100 / 96) + ".bmp"), std::ios::binary);
        out.write(reinterpret_cast<const char*>(&file), sizeof(file)).write(reinterpret_cast<const char*>(&info.bmiHeader), sizeof(BITMAPINFOHEADER)).write(static_cast<const char*>(bits), bytes);
        SelectObject(memory, before);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(window, screen);
        DestroyWindow(window);
        DeleteObject(font);
    }
}

} // namespace

int main(int count, char** arguments) {
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    try {
        if (count == 3 && std::string_view(arguments[1]) == "--picture") { picture(arguments[2]); return 0; }
        rules();
        layouts();
        DWORD session = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &session);
        if (!ordinary_desktop(session)) { // Nobody can see a window now, so none of them can be proven.
            std::cout << checks << " panel checks passed. SKIPPED: everything with a window, because this desktop is locked or not in front.\n";
            return 0;
        }
        shows();
        comes_and_goes();
        brief_covers();
        closing();
        ends();
        hangs();
        std::cout << checks << " panel checks passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Failed after " << checks << " checks: " << error.what() << '\n';
        return 1;
    }
}
