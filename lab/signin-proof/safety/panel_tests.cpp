// Tests for the Stop tab on the ordinary desktop. They open the real tab for a few seconds at the edge of this PC's screen, and other
// small windows above it. Nothing takes the keyboard or the mouse, and nothing is ever clicked with a real one. Whether the
// desktop is open is played, so nobody has to lock a PC for it, and so is waiting: the clock of the tab can be put forward.
// Usage: panel_tests, --after-hover for the manual physical-hover check, or --picture <folder> for pictures of the tab alone.

#include "../../../native/secure_console_observation.hpp"
#include "../../../native/secure_console_panel.hpp"
#include "../../../native/secure_console_panel_drawing.hpp"
#include "../../../native/secure_console_glow.hpp"

#include <oleacc.h>
#include <wincodec.h>

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

using namespace frontera::secure_console;
using frontera::indicator::Rect;
using frontera::managed_panel::scale;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

std::atomic<std::uint64_t> ahead{0}; // How far the clock has been put forward.
void pass(std::uint64_t milliseconds) { ahead += milliseconds * 1'000; }
std::uint64_t clock_us() {
    LARGE_INTEGER ticks{}, frequency{};
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&ticks);
    return ahead + static_cast<std::uint64_t>(ticks.QuadPart / frequency.QuadPart * 1'000'000 + ticks.QuadPart % frequency.QuadPart * 1'000'000 / frequency.QuadPart);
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

// A part of somebody else's on the tab itself, right above one of its own. No window covers it, but nobody can reach what is below.
class Blocker {
public:
    explicit Blocker(int over = 104);
    ~Blocker() { remove(); }
    void remove() { if (window_) DestroyWindow(std::exchange(window_, nullptr)); }
    Blocker(const Blocker&) = delete;
    Blocker& operator=(const Blocker&) = delete;

private:
    HWND window_ = nullptr;
};

struct World {
    struct Played {
        std::atomic<bool> open{true}, hangs{false}, control{true}, held{true};
        std::atomic<bool> contact{false}, queued{false};
        std::atomic<long> x{-10'000}, y{-10'000};
        std::atomic<PanelInput> input{PanelInput::mouse};
        std::atomic<PanelTheme> theme{PanelTheme::light};
        std::atomic<int> news{0};
    };
    std::shared_ptr<Played> played = std::make_shared<Played>();
    std::unique_ptr<PanelPort> panel;

    explicit World(std::uint64_t patience_us = 8'000'000, bool system_corners = true) {
        panel = windows_panel({clock_us, [played = played] { while (played->hangs) Sleep(5); return played->open.load(); }, [played = played] { ++played->news; }, patience_us,
                               [played = played] { return played->control.load(); }, [played = played] { return played->theme.load(); }, system_corners,
                               [played = played] { return played->input.load(); }, 0, [played = played] { return played->held.load(); }, {},
                               [played = played] { return PanelWorld::Hand{played->x.load(), played->y.load(), played->contact.load(), played->queued.load()}; }});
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
    static std::wstring words(int control) { wchar_t text[64]{}; GetWindowTextW(GetDlgItem(window(), control), text, ARRAYSIZE(text)); return text; }
    static void command(int id) { SendMessageW(window(), WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), reinterpret_cast<LPARAM>(GetDlgItem(window(), id))); }
    static void press(int id) {
        if (id == panel::stop_id) return command(id);
        const auto button = GetDlgItem(window(), id);
        SendMessageW(button, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 12));
        SendMessageW(button, WM_LBUTTONUP, 0, MAKELPARAM(10, 12));
    }
    // It has taken back its proof, and says nothing worse.
    void paused(const std::string& what) const { check(until([&] { return now().state != PanelState::visible; }, 250) && now().state == PanelState::starting, what + ": it counts at once, and it is not the end"); }
    void stays_paused(const std::string& what) const { check(!until([&] { return now().state != PanelState::starting; }, 350), what + ": it is neither proven nor over"); }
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

// Every scaling that Windows offers on a display, with the real fonts, for both sizes of the tab.
void layouts() {
    panel::Drawing drawing;
    check(drawing.make(), "Windows can draw");
    constexpr unsigned scales[]{96, 120, 144, 168, 192, 216, 240, 288, 336, 384, 432, 480};
    // A task bar at each of the four edges, a small display, and one that lies left of and above the first.
    constexpr Rect works[]{{0, 0, 1920, 1032}, {0, 48, 1920, 1080}, {62, 0, 1920, 1080}, {0, 0, 1858, 1080}, {0, 0, 1024, 720}, {-2560, -1440, 0, -48}, {0, 0, 7680, 4280}};
    for (const unsigned dpi : scales) for (const unsigned percent : {100u, 120u, 150u, 225u}) {
        const auto at = " at " + std::to_string(dpi * 100 / 96) + "% and words at " + std::to_string(percent) + "%";
        const auto letters = panel::Lettering::make(drawing.words(), dpi, percent);
        check(letters != nullptr, "the fonts are there" + at);
        const auto small_needs = letters->needs(dpi, true), large_needs = letters->needs(dpi, false);
        check(small_needs && large_needs && small_needs->stop == large_needs->stop, "the words have a size" + at);
        for (const auto& work : works) {
            const auto folded = panel::dock(work, dpi, true, *small_needs), open = panel::dock(work, dpi, false, *large_needs);
            const auto wide = work.width() * 96 / dpi * 100 / percent, high = work.height() * 96 / dpi * 100 / percent;
            if (!folded || !open) { check(wide < 480 || high < 260, "there is room on every usual display" + at); continue; }
            check(folded->stop == open->stop && folded->toggle == open->toggle, "both buttons stay where they are" + at);
            for (const auto& it : {*folded, *open}) {
                check(frontera::managed_panel::contains(work, it.window) && work.right - it.window.right == scale(12, dpi), "it stands inside, at the right edge" + at);
                check(it.stop.width() >= scale(68, dpi) && it.stop.height() >= scale(38, dpi) && it.toggle.width() == scale(44, dpi) && it.toggle.height() == it.stop.height(), "no button is smaller than designed" + at);
                check(it.window.right - it.fold.right == scale(6, dpi) && it.fold.left - it.stop.right == scale(4, dpi) &&
                      it.stop.left - it.toggle.right == scale(4, dpi), "the space around them is the designed one" + at);
                check(it.stop.top - it.window.top == it.window.bottom - it.stop.bottom, "Stop is in the middle of its height" + at);
                const auto third = work.top + work.height() / 3, middle = (it.stop.top + it.stop.bottom) / 2;
                check(middle - third <= 1 && third - middle <= 1, "one third down" + at);
                check(panel::clear_of_corners(it, scale(panel::own_corner, dpi)), "no corner takes anything away" + at);
                const auto& needs = it == *folded ? *small_needs : *large_needs;
                check(needs.title.width <= it.title.width() && needs.title.height <= it.title.height() && needs.status.width <= it.status.width() && needs.status.height <= it.status.height() &&
                      needs.stop.width < it.stop.width() && needs.stop.height < it.stop.height(), "every word fits" + at);
            }
            const auto near_to = [&](std::int64_t width, int wanted) { const auto off = width - scale(wanted, dpi); return off >= -3 && off <= 3; };
            if (percent == 100) check(near_to(folded->window.width(), 284) && near_to(open->window.width(), 420), "including the separate fold button" + at);
            for (const auto y : {work.top - 500, work.top + work.height() / 2, work.bottom + 500}) {
                const auto anchor = panel::anchor_at(work, y);
                const auto tab = panel::dock(work, dpi, true, *small_needs, anchor);
                check(tab && frontera::managed_panel::contains(work, tab->window), "moving never clips the tab" + at);
                const auto large = panel::dock(work, dpi, false, *large_needs, anchor);
                check(large && frontera::managed_panel::contains(work, large->window), "moving never clips Details" + at);
                for (const auto& edge : panel::Glow::edges(work, std::clamp<std::int64_t>(scale(8, dpi), 4, 32))) {
                    for (const auto& size : {*tab, *large})
                        for (const auto& part : {size.stop, size.toggle, size.fold, size.title, size.status})
                            check(!frontera::managed_panel::overlaps(part, edge), "the tab never depends on edge z-order" + at);
                }
                const auto handle = panel::as_handle(work, dpi, *tab, small_needs->handle, anchor);
                if (handle) {
                    check(handle->window.right == work.right && frontera::managed_panel::contains(work, handle->window) &&
                          panel::clear_of_corners(*handle, scale(panel::own_corner, dpi)), "the whole handle fits" + at);
                    check(handle->fold.height() >= small_needs->handle.width && handle->fold.width() >= small_needs->handle.height, "rotated text fits" + at);
                    for (const auto& edge : panel::Glow::edges(work, std::clamp<std::int64_t>(scale(8, dpi), 4, 32)))
                        check(!frontera::managed_panel::overlaps(handle->fold, edge), "restore never depends on edge z-order" + at);
                } else check(work.height() < small_needs->handle.width + scale(64, dpi), "only an impossible handle is refused" + at);
            }
        }
        const auto wide = [&](std::wstring_view text, IDWriteTextFormat* format) { DWRITE_TEXT_METRICS room{}; letters->line(text, format)->GetMetrics(&room); return room.width; };
        check(wide(panel::long_title, letters->strong()) + wide(panel::time_text(35'999), letters->time()) < static_cast<float>(large_needs->title.width), "many hours have room as well" + at);
    }
    // The table of the design, to the pixel.
    const auto letters = panel::Lettering::make(drawing.words(), 96, 100);
    const auto relative = [](const Rect& part, const Rect& window) { return Rect{part.left - window.left, part.top - window.top, part.width(), part.height()}; };
    const auto small_needs = *letters->needs(96, true), large_needs = *letters->needs(96, false);
    const auto folded = *panel::dock(works[0], 96, true, small_needs), open = *panel::dock(works[0], 96, false, large_needs);
    auto full_width = small_needs;
    full_width.status.width = 110;
    check(panel::dock({0, 0, 248, 800}, 96, true, full_width).has_value(), "the full compact label fits at 248 DIP");
    for (const auto width : {248, 260, 284, 295}) {
        const Rect work{0, 0, width, 800};
        const auto tab = panel::dock(work, 96, true, small_needs);
        check(tab && frontera::managed_panel::contains(work, tab->window) && tab->stop.width() == folded.stop.width() &&
              tab->title.width() >= small_needs.title.width && tab->status.width() >= small_needs.status.width &&
              panel::clear_of_corners(*tab, 12), "retain the old compact fit with both arrows and the same Stop");
        check(tab->stop.top == 800 / 3 - tab->stop.height() / 2, "one third is truncated, including a remainder of two");
        for (int y = 0; y <= 800; ++y)
            check(panel::center_at(work, panel::anchor_at(work, y)) == y, "every requested center comes back exactly");
    }
    check(folded.window.width() == 284 && folded.window.height() == 50 && relative(folded.stop, folded.window) == Rect{174, 6, 68, 38} && relative(folded.toggle, folded.window) == Rect{126, 6, 44, 38}, "the small tab is the designed one");
    check(open.window.width() == 420 && open.window.height() == 72 && relative(open.stop, open.window) == Rect{310, 17, 68, 38} && relative(open.toggle, open.window) == Rect{262, 17, 44, 38}, "and so is the large one");
    const auto low = panel::anchor_at(works[0], 774);
    check(panel::center_at({-1200, -800, 0, 0}, low) == -200, "three quarters down stays three quarters down on a new display");
    const auto home = panel::dock(works[0], 96, true, small_needs, 0);
    const auto end = panel::dock(works[0], 96, true, small_needs, panel::anchor_units);
    check(home && end && home->title.top == 8 && end->status.bottom == 1032 - 8 &&
          home->window.height() == 50 && end->window.height() == 50, "both safe limits are reachable without resizing");
    check(!panel::dock({0, 0, 800, 55}, 96, true, small_needs) && panel::dock({0, 0, 800, 56}, 96, true, small_needs),
          "a compact tab needs room for the words and both glow strips");
    check(folded.title.left - folded.window.left == 12 && folded.title.top - folded.window.top == 5 && folded.title.right - folded.window.left == 122 && folded.status.bottom - folded.window.top == 45, "the words have their place in the small one");
    check(open.title.left - open.window.left == 29 && open.title.top - open.window.top == 12 && open.title.right - open.window.left == 254 && open.status.bottom - open.window.top == 60, "and in the large one, behind the bar");
    check(!panel::dock({0, 0, 380, 700}, 96, false, large_needs) && !panel::dock({0, 0, 800, 60}, 96, false, large_needs) && !panel::dock(Rect{}, 96, true, small_needs) && !panel::dock(works[0], 0, true, small_needs), "a display without room is refused");
    auto cut = folded;
    cut.stop.right = cut.window.right;
    cut.stop.top = cut.window.top;
    check(!panel::clear_of_corners(cut, 8), "a button in a round corner is refused");

    check(panel::title_text(false, 0) == L"IT support connected 00:00" && panel::title_text(false, 754) == L"IT support connected 12:34" && panel::title_text(false, 3'599) == L"IT support connected 59:59" &&
          panel::title_text(false, 4'210) == L"IT support connected 1:10:10" && panel::title_text(true, 754) == L"IT support", "the title says who and for how long");
    check(panel::status_text(false, true) == std::wstring_view(L"Can see and control this PC") && panel::status_text(false, false) == std::wstring_view(L"Can see this PC") &&
          panel::status_text(true, true) == std::wstring_view(L"View + control") && panel::status_text(true, false) == std::wstring_view(L"View only"), "and the second line says what they can do");
}

// Words and lines can be told from what they stand on, in every state of every button.
void colors() {
    const auto light = [](COLORREF of) {
        const auto part = [](int value) { const double it = value / 255.0; return it <= 0.03928 ? it / 12.92 : std::pow((it + 0.055) / 1.055, 2.4); };
        return 0.2126 * part(GetRValue(of)) + 0.7152 * part(GetGValue(of)) + 0.0722 * part(GetBValue(of));
    };
    const auto contrast = [&](COLORREF a, COLORREF b) { const auto x = light(a), y = light(b); return (std::max(x, y) + 0.05) / (std::min(x, y) + 0.05); };
    for (const auto& it : {panel::light_colors, panel::dark_colors}) {
        check(contrast(it.heading, it.surface) >= 7 && contrast(it.secondary, it.surface) >= 4.5 && contrast(it.focus, it.surface) >= 3, "words are easy to read");
        for (const auto& faces : {it.toggle, it.stop}) for (const auto& face : {faces.normal, faces.hover, faces.pressed}) check(contrast(face.text, face.fill) >= 4.5, "and so is every button");
        check(contrast(it.stop.normal.fill, it.surface) >= 2.5, "Stop stands out");
    }
    const auto own = panel::contrast_colors([](int index) { return static_cast<COLORREF>(index + 1); });
    check(own.contrast && own.surface == COLOR_WINDOW + 1 && own.heading == COLOR_WINDOWTEXT + 1 && own.border == COLOR_WINDOWTEXT + 1 && own.stop.normal == panel::Face{COLOR_BTNFACE + 1, COLOR_BTNTEXT + 1} &&
          own.stop.hover == panel::Face{COLOR_HIGHLIGHT + 1, COLOR_HIGHLIGHTTEXT + 1} && own.stop.pressed == panel::Face{COLOR_HIGHLIGHTTEXT + 1, COLOR_HIGHLIGHT + 1} && own.toggle == own.stop, "high contrast has only the person's own colors");
}

// How long something may be in front of it. Without any window.
void states() {
    constexpr std::uint64_t second = 1'000'000, start = 70 * second;
    {
        panel::Covering it;
        check(it.nothing(start) && !it.open(), "nothing was ever in front");
        check(!it.found(start) && it.open(), "something is");
        check(!it.nothing(start + 100'000) && !it.nothing(start + 199'999) && it.nothing(start + 200'000), "two looks have to agree, a tenth of a second apart");
        check(it.nothing(start + 300'000) && it.open() && it.nothing(start + 1'199'999) && it.open(), "it is not over yet");
        check(it.nothing(start + 1'200'000) && !it.open(), "a whole second later it is");
        check(!it.found(start + 40 * second) && !it.found(start + 70 * second - 1) && it.found(start + 70 * second), "the next one has thirty seconds of its own, and not more");
    }
    { // It comes and goes all the time.
        panel::Covering it;
        bool over = false;
        auto at = start;
        for (; !over && at < start + 60 * second; at += 500'000) {
            over = it.found(at);
            if (!over) { check(!it.nothing(at + 100'000) && it.nothing(at + 200'000), "in between it counts"); it.nothing(at + 400'000); }
        }
        check(over && at - 500'000 == start + 30 * second, "that does not start the clock again");
    }
    { // The tab folds in between.
        panel::Covering it;
        it.found(start);
        it.nothing(start + 100'000);
        it.interrupted();
        check(!it.nothing(start + 200'000) && it.nothing(start + 300'000), "then both looks have to come again");
        it.nothing(start + 900'000);
        it.interrupted();
        check(!it.nothing(start + 1'400'000) && it.nothing(start + 1'500'000) && it.open() && it.found(start + 30 * second), "and the clock still runs from the beginning");
    }
}

Blocker::Blocker(int over) {
    const HWND panel = World::window();
    const RECT part = World::place(over);
    POINT corner{part.left, part.top};
    ScreenToClient(panel, &corner);
    window_ = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"BUTTON", L"", WS_CHILD | WS_VISIBLE, corner.x, corner.y, part.right - part.left, part.bottom - part.top, panel, nullptr, GetModuleHandleW(nullptr), nullptr);
    SetWindowPos(window_, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

void rules() {
    // Include a stale physical source for every posted/sent event. These checks run even without a desktop.
    for (const auto device : {IMDT_UNAVAILABLE, IMDT_MOUSE, IMDT_KEYBOARD, IMDT_TOUCH, IMDT_PEN, IMDT_TOUCHPAD})
    for (const auto origin : {IMO_UNAVAILABLE, IMO_HARDWARE, IMO_INJECTED, IMO_SYSTEM})
    for (const auto message : {WM_COMMAND, BM_CLICK, WM_MOUSEMOVE, WM_LBUTTONDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_KEYDOWN, WM_KEYUP})
    for (const bool queued : {false, true}) for (const bool sent : {false, true}) {
        auto expected = PanelInput::other;
        if (queued && !sent && origin == IMO_HARDWARE) {
            if (message == WM_KEYDOWN && device == IMDT_KEYBOARD) expected = PanelInput::keyboard;
            if (message == WM_MOUSEMOVE || message == WM_LBUTTONDOWN || message == WM_LBUTTONDBLCLK || message == WM_LBUTTONUP) {
                if (device == IMDT_MOUSE || device == IMDT_TOUCHPAD) expected = PanelInput::mouse;
                if (device == IMDT_TOUCH || device == IMDT_PEN) expected = PanelInput::contact;
            }
        }
        check(panel::local_source(message, {device, origin}, queued, sent) == expected, "only the matching local gesture changes layout");
    }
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
    check(!panel::contact_expired(PanelInput::contact, 200, 2'000'199) && panel::contact_expired(PanelInput::contact, 200, 2'000'200) &&
          !panel::contact_expired(PanelInput::mouse, 200, 31'000'200), "only an idle contact times out at two seconds");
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
    check(World::words(101) == L"IT support" && World::words(102) == L"View + control" && World::words(103) == L"Show details", "it starts small");
    World::press(103);
    it.shown();
    const auto shown = World::words(101);
    check(it.until([&] { return World::words(101) != shown; }) && it.now().breaks == 1, "large, it counts the time");
    check(proven(it.now(), clock_us()), "and is proven all the while");

    int parts = 0;
    for (HWND child = nullptr; (child = FindWindowExW(World::window(), child, nullptr, nullptr)) != nullptr;) ++parts;
    check(parts == 5 && World::words(102) == L"Can see and control this PC" && World::words(103) == L"Hide details" && World::words(104) == L"Stop" &&
          World::words(105) == L"Fold tab", "two lines, details, Stop and fold");
    it.played->control = false;
    check(it.until([] { return World::words(102) == L"Can see this PC"; }, 400) && it.now().breaks == 1, "who can only look is called that, and that is no interruption");

    const auto at = World::place();
    const Cover beside({at.left - 60, at.top - 60, at.left - 4, at.top - 4});
    const auto before = it.now().sequence;
    check(it.until([&] { return it.now().sequence >= before + 4; }) && it.now().breaks == 1, "a window beside it does not matter");
}

// Only a panel explicitly marked by this test can be the target of its child process.
constexpr auto test_panel = L"Frontera.PanelTests.PostHere";
int post_to_parent(DWORD parent) {
    HWND host = nullptr;
    while ((host = FindWindowExW(nullptr, host, console_panel_class, nullptr)) != nullptr) {
        DWORD process = 0;
        GetWindowThreadProcessId(host, &process);
        if (process == parent && GetPropW(host, test_panel) == host) break;
    }
    if (!host) return 2;
    const auto post = [](HWND to, UINT message, WPARAM wparam, LPARAM lparam) {
        check(to && PostMessageW(to, message, wparam, lparam), "the second process posted the message");
    };
    const auto point = MAKELPARAM(10, 12);
    for (const auto id : {panel::toggle_id, panel::fold_id}) {
        const auto button = GetDlgItem(host, id);
        post(host, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), reinterpret_cast<LPARAM>(button));
        post(button, WM_LBUTTONDOWN, MK_LBUTTON, point);
        post(button, WM_LBUTTONUP, 0, point);
        post(button, WM_LBUTTONDBLCLK, MK_LBUTTON, point);
        post(button, WM_LBUTTONUP, 0, point);
        for (const auto key : {VK_RETURN, VK_SPACE, VK_UP, VK_DOWN, VK_HOME, VK_END}) {
            post(button, WM_KEYDOWN, key, 1);
            post(button, WM_KEYUP, key, 0xc0000001);
        }
    }
    post(host, WM_LBUTTONDOWN, MK_LBUTTON, point);
    post(host, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(10, 92));
    post(host, WM_LBUTTONUP, 0, point);
    // Stop is the ordered receipt for the entire batch. It must be heard, and must be the only interruption.
    post(host, WM_COMMAND, MAKEWPARAM(panel::stop_id, BN_CLICKED), reinterpret_cast<LPARAM>(GetDlgItem(host, panel::stop_id)));
    return 0;
}

void posted(const PanelPort& real) {
    const auto before = real.now();
    const auto host = World::window();
    const auto at = World::place();
    check(host && proven(before, clock_us()) && SetPropW(host, test_panel, host), "a proven test tab for the second process");
    wchar_t path[MAX_PATH]{};
    const auto count = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    check(count && count < ARRAYSIZE(path), "the test executable has a path");
    auto arguments = L"\"panel_tests\" --post-to-test " + std::to_wstring(GetCurrentProcessId());
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    check(CreateProcessW(path, arguments.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child),
          "the second test process started");
    CloseHandle(child.hThread);
    DWORD code = 1;
    const bool finished = WaitForSingleObject(child.hProcess, 5'000) == WAIT_OBJECT_0 && GetExitCodeProcess(child.hProcess, &code);
    CloseHandle(child.hProcess);
    RemovePropW(host, test_panel);
    check(finished && !code, "the second process posted the complete batch");
    for (int round = 0; round < 300 && real.now().loss != PanelLoss::stop; ++round) { pump(); Sleep(10); }
    const auto after = real.now();
    const auto final_place = World::place();
    check(after.loss == PanelLoss::stop && after.breaks == before.breaks + 1 && real.interruptions() == before.quiet + 1 &&
          EqualRect(&at, &final_place) && World::words(panel::toggle_id) == L"Show details" && World::words(panel::fold_id) == panel::fold_text,
          "posted gestures never move or fold the tab, and posted Stop still works");
}

void after_hover(DWORD session) {
    const auto hovered = std::make_shared<std::atomic<bool>>(false);
    PanelWorld world{clock_us, [session] { return ordinary_desktop(session); }, [] {}};
    world.local_hover = [hovered] { *hovered = true; };
    const auto real = windows_panel(std::move(world));
    std::cout << "Move a physical mouse over Details on the test tab without clicking. Waiting up to 30 seconds." << std::endl;
    for (int round = 0; round < 3'000 && !*hovered; ++round) { pump(); Sleep(10); }
    check(*hovered, "a physical hover was observed before posting");
    posted(*real);
}

// Exactly as the product makes it, in both sizes: who answers for control is asked, and whoever sits there reads it before it counts.
void product(DWORD session) {
    const auto control = std::make_shared<std::atomic<bool>>(false);
    {
        const auto real = session_panel(session, clock_us, [control] { return control->load(); }, [] {});
        for (int i = 0; i < 300 && !proven(real->now(), clock_us()); ++i) { pump(); Sleep(10); }
        const auto toggle = GetDlgItem(World::window(), panel::toggle_id);
        SendMessageW(toggle, WM_MOUSEMOVE, 0, MAKELPARAM(6, 6));
        World::command(103);
        World::command(105);
        World::press(103);
        World::press(105);
        SendMessageW(toggle, BM_CLICK, 0, 0);
        check(proven(real->now(), clock_us()) && !real->now().breaks && World::words(103) == L"Show details", "a sent command cannot change the real tab");
        posted(*real);
    }
    const auto panel = windows_panel({clock_us, [session] { return ordinary_desktop(session); }, [] {}, 8'000'000,
                                      [control] { return control->load(); }, {}, true, [] { return PanelInput::mouse; }, 0, [] { return true; }});
    const auto until = [](auto&& reached) { for (const auto end = GetTickCount64() + 3'000; GetTickCount64() < end; Sleep(1)) { pump(); if (reached()) return true; } return false; };
    const auto fits = [&](bool folded, bool says) { // The proof and the words are the same thing.
        return until([&] { const auto now = panel->now(); return proven(now, clock_us()) && now.control == says; }) && World::words(102) == panel::status_text(folded, says);
    };
    check(fits(true, false) && World::words(102) == L"View only", "it starts with looking only");
    for (const bool folded : {true, false, true}) {
        if (folded == (World::words(103) == L"Hide details")) World::press(103);
        for (const bool says : {true, false, true, false}) {
            *control = says;
            check(fits(folded, says), std::string(says ? "control" : "only looking") + (folded ? " on the small one" : " on the large one"));
            const auto before = panel->now();
            check(until([&] { return panel->now().sequence >= before.sequence + 2; }) && panel->now().breaks == before.breaks, "and changing the words interrupts nothing");
        }
    }
    const auto nobody = windows_panel({clock_us, [] { return true; }, [] {}});
    check(until([&] { return proven(nobody->now(), clock_us()); }) && !nobody->now().control, "a tab that nobody answers for says that the technician can only look");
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
        it.paused("a Stop that cannot be reached");
        pass(30'000);
        it.ends(PanelLoss::covered, "a Stop that cannot be reached");
    }
}

// Something in front of it interrupts, and ends it only when that goes on.
void covered() {
    for (const int part : {0, 101, 102, 103, 104, 105}) { // All of it, and each part by itself.
        World it;
        it.shown();
        const auto name = "covered at " + std::to_string(part);
        {
            const Cover above(World::place(part));
            it.paused(name);
            check(it.now().breaks == 1 && it.panel->interruptions() > it.quiet, name + ": everybody hears of it");
            it.stays_paused(name);
            pass(28'000);
            it.stays_paused(name + " for 28 seconds");
        }
        const auto gone = clock_us();
        it.shown();
        check(it.now().at >= gone + 95'000, name + ": one look is not enough to go on");
        check(it.now().loss == PanelLoss::none, name + ": it goes on");
    }
    for (const int part : {0, 101, 102, 103, 104, 105}) {
        World it;
        it.shown();
        const Cover above(World::place(part));
        it.paused("covered for good");
        pass(30'000);
        it.ends(PanelLoss::covered, "covered for good at " + std::to_string(part));
    }
    for (const int part : {101, 102, 103, 104}) { // No window, but something on the tab itself.
        World it;
        it.shown();
        {
            const Blocker above(part);
            it.paused("a part that nobody can reach");
            it.stays_paused("a part that nobody can reach");
        }
        it.shown();
    }
    { // It comes and goes.
        World it;
        it.shown();
        for (int round = 0; round < 3; ++round) {
            {
                const Cover above(World::place(104));
                it.paused("again");
                pass(8'000);
                it.stays_paused("again");
            }
            it.shown();
        }
        const Cover above(World::place(104));
        it.paused("again");
        pass(6'000);
        it.ends(PanelLoss::covered, "one that comes and goes does not start the clock again");
    }
    { // It goes for a whole second.
        World it;
        it.shown();
        for (int round = 0; round < 3; ++round) {
            {
                const Cover above(World::place(104));
                it.paused("later");
                pass(20'000);
                it.stays_paused("later");
            }
            it.shown();
            const auto since = clock_us();
            const auto breaks = it.now().breaks;
            check(it.until([&] { return clock_us() - since > 1'500'000; }, 5'000) && it.now().breaks == breaks, "it is proven for more than a second");
        }
        check(it.now().state == PanelState::visible, "each time of being covered has its own thirty seconds");
    }
    { // Somebody makes it large in between.
        World it;
        it.shown();
        const Cover above(World::place());
        it.paused("folded while it is covered");
        pass(20'000);
        World::press(103);
        it.stays_paused("folded while it is covered");
        pass(10'000);
        it.ends(PanelLoss::covered, "folding does not start the clock again");
    }
    {
        World it;
        it.shown();
        World::press(105);
        it.shown();
        const auto handle = GetDlgItem(World::window(), 105);
        SendMessageW(handle, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 12));
        const Cover above(World::place());
        it.paused("a covered handle");
        pass(20'000);
        SendMessageW(handle, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(10, 42));
        it.stays_paused("a moving handle that is still partly covered");
        pass(10'000);
        it.ends(PanelLoss::covered, "a drag does not restart the original cover clock");
    }
    { // The lock screen comes while something is in front of it.
        World it;
        it.shown();
        {
            const Cover above(World::place());
            it.paused("locked while it is covered");
            pass(28'000);
            it.stays_paused("locked while it is covered");
            it.played->open = false;
            pass(3'600'000);
            it.stays_paused("a desktop that is gone");
            it.played->open = true;
            it.stays_paused("the next one");
            pass(20'000);
            it.stays_paused("the next one has its own thirty seconds");
        }
        it.shown();
    }
    for (const bool stop : {true, false}) { // What else can happen meanwhile.
        World it;
        it.shown();
        const Cover above(World::place());
        it.paused("more than one thing");
        if (stop) World::press(104); else EnableWindow(GetDlgItem(World::window(), 104), FALSE);
        it.ends(stop ? PanelLoss::stop : PanelLoss::structure, "more than one thing");
    }
}

// Both sizes, and everything else that changes how it looks.
void edge() {
    using namespace frontera::secure_console::panel;
    for (const auto y : {VK_UP, VK_DOWN, VK_HOME, VK_END}) {
        const Rect work{0, -800, 1200, 0};
        const auto moved = key_anchor(y, work, 144, -400);
        check(moved && center_at(work, *moved) == (y == VK_HOME ? -800 : y == VK_END ? 0 : y == VK_UP ? -436 : -364), "keyboard steps scale with the display");
    }
    check(!key_anchor(VK_RETURN, {0, 0, 1280, 800}, 96, 100), "activation cannot move the tab");
    World it;
    it.shown();
    const HWND host = World::window(), fold = GetDlgItem(host, 105), stop = GetDlgItem(host, 104);
    const auto first = World::place();
    const auto drag = [host] {
        SendMessageW(host, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(18, 15));
        SendMessageW(host, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(18, 95));
    };
    it.played->input = PanelInput::other;
    World::press(105);
    drag();
    SendMessageW(host, WM_LBUTTONUP, 0, MAKELPARAM(18, 15));
    check(it.now().breaks == 0 && World::place().top == first.top && IsWindowVisible(stop), "remote click and drag do nothing");
    it.played->input = PanelInput::mouse;
    drag();
    check(it.now().state == PanelState::starting && it.now().breaks == 1, "proof withdrawn during motion");
    pass(31'000);
    it.stays_paused("a clear drag can outlast startup patience and the cover limit");
    SendMessageW(host, WM_LBUTTONUP, 0, MAKELPARAM(18, 15));
    it.shown();
    const auto moved = World::place();
    check(moved.top == first.top + 80 && moved.right == first.right && it.now().breaks == 1, "vertical movement, one interruption");
    World::press(105);
    it.shown();
    const auto handle_place = World::place();
    check(it.now().breaks == 2 && !IsWindowVisible(stop) && IsWindowVisible(fold) && handle_place.right - handle_place.left < moved.right - moved.left &&
          World::words(105) == handle_text(true) && it.now().control, "only a proven, labeled handle counts");
    SendMessageW(fold, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 12));
    SendMessageW(fold, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(10, 36));
    check(it.now().state == PanelState::starting, "moving the handle withdraws proof too");
    SendMessageW(fold, WM_CANCELMODE, 0, 0);
    it.shown();
    check(!IsWindowVisible(stop) && World::place().top == handle_place.top + 24 && it.now().breaks == 3,
          "a canceled drag leaves the handle where it was dropped and never clicks it");
    it.played->control = false;
    check(it.until([&] { return !it.now().control && World::words(105) == handle_text(false); }), "view only is visible on the handle too");
    {
        const Cover cover(World::place(105));
        it.paused("covered handle");
        pass(4'000);
        it.stays_paused("covered handle");
    }
    it.shown();
    SendMessageW(fold, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 12));
    SendMessageW(fold, WM_LBUTTONUP, 0, MAKELPARAM(10, 12));
    it.shown();
    const auto restored = World::place();
    auto expected = moved;
    OffsetRect(&expected, 0, 24);
    check(IsWindowVisible(stop) && EqualRect(&restored, &expected), "one click restores at the chosen position");
    SendMessageW(fold, WM_LBUTTONDBLCLK, MK_LBUTTON, MAKELPARAM(10, 12));
    SendMessageW(fold, WM_LBUTTONUP, 0, MAKELPARAM(10, 12));
    check(IsWindowVisible(stop), "the second click of a double click does not undo restore");
    drag();
    check(it.now().state == PanelState::starting, "a new drag withdraws proof");
    it.played->held = false; // No button-up reached the window.
    it.shown();
    check(IsWindowVisible(stop) && World::place().top == restored.top + 80, "a release outside ends the drag without a click");
    it.played->input = PanelInput::contact;
    const auto before_contact = it.now().breaks;
    drag();
    check(it.now().state == PanelState::starting, "a promoted touch or pen drag pauses proof without a mouse button");
    pass(1'100);
    SendMessageW(host, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(18, 24));
    pass(1'100);
    it.stays_paused("recent contact motion extends the drag");
    const auto dropped = World::place();
    it.played->input = PanelInput::other;
    SendMessageW(host, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(18, 98));
    pass(950);
    it.shown();
    const auto after_contact = World::place();
    check(it.now().breaks == before_contact + 1 && EqualRect(&dropped, &after_contact) && IsWindowVisible(stop),
          "untrusted motion cannot prolong or move a contact whose release was lost");
    it.played->input = PanelInput::contact;
    SendMessageW(fold, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 12));
    check(SendMessageW(fold, BM_GETSTATE, 0, 0) & BST_PUSHED, "the next contact works");
    pass(2'001);
    SendMessageW(fold, WM_LBUTTONUP, 0, MAKELPARAM(10, 12));
    check(IsWindowVisible(stop) && !(SendMessageW(fold, BM_GETSTATE, 0, 0) & BST_PUSHED) && it.now().breaks == before_contact + 1,
          "a late release clears the pressed face without folding");
    it.played->input = PanelInput::other;
    World::press(104);
    it.ends(PanelLoss::stop, "Stop does not depend on input provenance");
}

void handle_damage() {
    for (const int id : {104, 105}) {
        World it;
        it.shown();
        World::press(105);
        it.shown();
        EnableWindow(GetDlgItem(World::window(), id), FALSE);
        it.ends(PanelLoss::structure, "neither restore nor the hidden Stop may be disabled");
    }
    World it;
    it.shown();
    SendMessageW(GetDlgItem(World::window(), 104), WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(12, 12));
    World::press(105);
    World::press(103);
    check(IsWindowVisible(GetDlgItem(World::window(), 104)) && World::words(103) == L"Show details",
          "never hide or move a held Stop, even when details would need more room");
    SendMessageW(GetDlgItem(World::window(), 104), WM_LBUTTONUP, 0, MAKELPARAM(12, 12));
    it.ends(PanelLoss::stop, "held Stop still wins");
}

void glow() {
    using panel::Glow;
    check((Glow::pixel(0, 8) >> 24) > (Glow::pixel(4, 8) >> 24) && (Glow::pixel(7, 8) >> 24) < 4, "the blue edge fades inwards");
    const auto strips = Glow::edges({-800, 0, 0, 600}, 8);
    for (std::size_t i = 0; i < strips.size(); ++i) {
        check(frontera::managed_panel::contains({-800, 0, 0, 600}, strips[i]) && std::min(strips[i].width(), strips[i].height()) == 8, "only a narrow strip");
        for (std::size_t j = 0; j < i; ++j) check(!frontera::managed_panel::overlaps(strips[i], strips[j]), "no double glow at the corners");
    }
    World it;
    it.shown();
    const auto host = World::window();
    check(!panel::capture_allows(host, WDA_EXCLUDEFROMCAPTURE, true) && !panel::capture_allows(host, WDA_MONITOR, true), "no exemption for the tab or another protected window");
    const auto strip = [] { return panel::glow_windows.front().load(); };
    if (const auto edge = strip()) {
        DWORD affinity = WDA_NONE;
        const auto flags = GetWindowLongPtrW(edge, GWL_EXSTYLE);
        check(GetWindowDisplayAffinity(edge, &affinity) && affinity == WDA_EXCLUDEFROMCAPTURE &&
              panel::capture_allows(edge, affinity, true) && !panel::capture_allows(edge, WDA_NONE, true) &&
              !panel::capture_allows(edge, affinity, false), "a glow is only ever exempt on an ordinary desktop with verified exclusion");
        check((flags & WS_EX_NOACTIVATE) && (flags & WS_EX_TRANSPARENT) && (flags & WS_EX_LAYERED) &&
              SendMessageW(edge, WM_NCHITTEST, 0, 0) == HTTRANSPARENT, "never takes a click or focus");
        it.played->open = false;
        check(it.until([] { return std::all_of(panel::glow_windows.begin(), panel::glow_windows.end(),
                                                [](const auto& slot) { return slot.load() == nullptr; }); }), "no glow when the ordinary desktop goes away");
    } else std::cout << "SKIPPED: Windows did not supply capture exclusion. Check on a supported display.\n";
}

void viewer_steps() {
    panel::Contacts contacts;
    contacts.hear(WM_POINTERDOWN, MAKEWPARAM(1, POINTER_MESSAGE_FLAG_INCONTACT));
    contacts.hear(WM_POINTERDOWN, MAKEWPARAM(2, POINTER_MESSAGE_FLAG_INCONTACT));
    contacts.hear(WM_POINTERUP, MAKEWPARAM(1, 0));
    check(contacts.any(), "a second contact counts even after the first one ended");
    contacts.hear(WM_POINTERUPDATE, MAKEWPARAM(2, POINTER_MESSAGE_FLAG_CANCELED));
    check(!contacts.any(), "the final contact ended");
    contacts.hear(WM_POINTERUPDATE, MAKEWPARAM(3, POINTER_MESSAGE_FLAG_INCONTACT));
    check(contacts.any(), "a pen touching without a promoted click counts");
    contacts.hear(WM_POINTERCAPTURECHANGED, MAKEWPARAM(3, 0));
    check(!contacts.any(), "capture change ends tracking");
    contacts.hear(WM_POINTERDOWN, MAKEWPARAM(4, POINTER_MESSAGE_FLAG_INCONTACT));
    contacts.hear(WM_POINTERLEAVE, MAKEWPARAM(4, POINTER_MESSAGE_FLAG_INCONTACT));
    check(!contacts.any(), "leaving the panel ends tracking even without a pointer up");
    World it;
    it.played->held = false;
    it.shown();
    const auto at = World::place();
    const auto declined = [&](bool down, const char* what, std::function<bool()> valid = [] { return true; }) {
        const auto before = World::place();
        const auto breaks = it.now().breaks;
        it.panel->move_tab(down, std::move(valid));
        check(it.until([&] { return !it.panel->deciding_step(); }), "the decision is complete");
        const auto after = World::place();
        check(EqualRect(&before, &after) && it.now().breaks == breaks, what);
    };
    it.played->x = at.left + 2;
    it.played->y = at.top + 2;
    declined(true, "the cursor is hovering over the tab");
    it.played->x = at.left - 20;
    declined(true, "the hand is approaching the present position");
    it.played->y = at.bottom + static_cast<long>(scale(8, GetDpiForWindow(World::window()))) + (at.bottom - at.top) / 2;
    declined(true, "the hand is near the destination");
    it.played->x = at.right - 5;
    declined(true, "the hand is on the destination");
    it.played->x = -10'000;
    it.played->queued = true;
    declined(true, "a Stop press is still in the input queue");
    it.played->queued = false;
    it.played->contact = true;
    declined(true, "touch or pen contact away from the tab");
    it.played->contact = false;
    declined(true, "input arrived during the last proof check", [&] { it.played->queued = true; return true; });
    it.played->queued = false;
    declined(true, "a contact arrived during the last proof check", [&] { it.played->contact = true; return true; });
    it.played->contact = false;
    it.panel->move_tab(true, [] { return true; });
    check(it.until([&] { return !it.panel->deciding_step() && it.now().breaks && World::place().top > at.top; }), "one step interrupts proof");
    it.shown();
    const auto moved = World::place();
    check(moved.left == at.left && moved.right == at.right && moved.bottom - moved.top == at.bottom - at.top &&
          World::words(panel::stop_id) == L"Stop", "no change of size or horizontal position");
    declined(false, "no immediate repeat");
    pass(600);
    it.shown();
    declined(false, "even after the old footprint has gone the one-second interval holds");
    pass(500);
    it.shown();
    declined(false, "expired requests do nothing", [] { return false; });
    it.played->held = true;
    declined(false, "local contact wins");
    it.played->held = false;
    {
        Cover cover(at);
        declined(false, "no step behind a window");
    }
    it.shown();
    it.panel->move_tab(false, [] { return true; });
    check(it.until([&] { return World::place().top < moved.top; }), "the next request can move it up");
    it.shown();
    pass(1'100);
    it.shown();
    World::press(panel::fold_id);
    it.shown();
    const auto handle = World::place();
    it.panel->move_tab(true, [] { return true; });
    check(it.until([&] { return !it.panel->deciding_step() && World::place().top > handle.top; }) &&
          !IsWindowVisible(GetDlgItem(World::window(), panel::stop_id)), "moving a handle preserves the local fold choice");
    it.shown();
    pass(1'100);
    it.shown();
    const auto host = World::window();
    it.played->held = true;
    SendMessageW(host, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 5));
    SendMessageW(host, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(5, -10'000));
    SendMessageW(host, WM_LBUTTONUP, 0, MAKELPARAM(5, 5));
    it.played->held = false;
    it.shown();
    check(World::place().top < at.top, "the handle reached the upper edge");
    declined(false, "an outward step at the edge cannot break proof");
}

void viewer_stop() {
    for (const bool late : {false, true}) {
        World it;
        it.played->held = false;
        it.shown();
        const auto before = World::place(), stop = World::place(panel::stop_id);
        const auto button = GetDlgItem(World::window(), panel::stop_id);
        if (!late) {
            it.panel->move_tab(true, [button] {
                SendMessageW(button, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(12, 12));
                return true;
            });
            check(it.until([&] { return !it.panel->deciding_step(); }) && World::place().top == before.top, "same-pass Stop down wins");
            SendMessageW(button, WM_LBUTTONUP, 0, MAKELPARAM(12, 12));
        } else {
            it.panel->move_tab(true, [] {
                const auto behind = GetWindow(World::window(), GW_HWNDNEXT);
                return behind && !GetUpdateRect(behind, nullptr, FALSE);
            });
            check(it.until([&] { return !it.panel->deciding_step() && World::place().top > before.top; }),
                  "the viewer moved it with no paint outstanding at the old position");
            const auto previous = WindowFromPoint({stop.left + 12, stop.top + 12});
            wchar_t type[80]{};
            check(previous && GetClassNameW(previous, type, ARRAYSIZE(type)) && std::wstring_view(type) == L"Frontera.PreviousStop",
                  "the old Stop position is still hit-testable above the application");
            SendMessageW(previous, WM_CLOSE, 0, 0);
            check(IsWindowVisible(previous), "a close message cannot take the old Stop away");
            SendMessageW(previous, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(stop.left + 12 - before.left, stop.top + 12 - before.top));
        }
        it.ends(PanelLoss::stop, late ? "the old Stop is still heard" : "the held Stop is heard");
    }
    for (const auto message : {WM_LBUTTONDOWN, WM_LBUTTONDBLCLK, WM_POINTERDOWN}) {
        World it;
        it.played->held = false;
        it.shown();
        const auto stop = World::place(panel::stop_id);
        const auto button = GetDlgItem(World::window(), panel::stop_id);
        it.panel->move_tab(true, [] { return true; });
        check(it.until([&] { return !it.panel->deciding_step() && World::place(panel::stop_id).top > stop.top; }), "Stop moved");
        if (message == WM_POINTERDOWN)
            SendMessageW(button, message, MAKEWPARAM(1, POINTER_MESSAGE_FLAG_INCONTACT), MAKELPARAM(stop.left + 12, stop.top + 12));
        else SendMessageW(button, message, MK_LBUTTON, MAKELPARAM(12, 12));
        it.ends(PanelLoss::stop, "a press routed to the real Stop needs no release while the old position is kept");
    }
}

void folds() {
    const auto size = [](int wide, int high) { const auto at = World::place(); return at.right - at.left == scale(wide, GetDpiForWindow(World::window())) && at.bottom - at.top == scale(high, GetDpiForWindow(World::window())); };
    const auto same = [](const RECT& a, const RECT& b) { return EqualRect(&a, &b) != FALSE; };
    World it;
    it.shown();
    const bool usual = panel::windows_text_scale() == 100 && GetDpiForWindow(World::window()) % 96 == 0; // Otherwise the sizes are rounded, or follow the words.
    const auto stop = World::place(104), toggle = World::place(103);
    const auto in_place = [&] { return same(World::place(104), stop) && same(World::place(103), toggle); };
    check(!usual || size(284, 50), "it starts small");
    check(World::words(101) == L"IT support" && World::words(102) == L"View + control" && World::words(103) == L"Show details" && IsWindowVisible(World::window()), "and says what it is");
    World::press(103);
    it.shown();
    check(it.now().breaks == 1 && (!usual || size(420, 72)) && in_place(), "the button makes it large, that is an interruption, and neither button has moved");
    check(World::words(101).starts_with(L"IT support connected ") && World::words(102) == L"Can see and control this PC" && World::words(103) == L"Hide details", "and it says more");
    World::press(103);
    it.shown();
    check(it.now().breaks == 2 && (!usual || size(284, 50)) && in_place() && World::words(103) == L"Show details", "and small again");

    for (const auto theme : {PanelTheme::dark, PanelTheme::contrast, PanelTheme::windows, PanelTheme::light}) { // What Windows is set to can be the same as one of these.
        const auto before = it.now();
        it.played->theme = theme;
        check(it.until([&] { return it.now().sequence >= before.sequence + 3; }) && it.until([&] { return proven(it.now(), clock_us()); }) && in_place(), "other colors");
        if (theme == PanelTheme::dark || theme == PanelTheme::contrast) check(it.now().breaks == before.breaks + 1 && it.now().quiet > before.quiet, "take the proof back first");
    }

    // The same with the mouse, as Windows tells the button about it. No real one is used.
    const HWND button = GetDlgItem(World::window(), 103), end = GetDlgItem(World::window(), 104);
    const LPARAM middle = MAKELPARAM(20, 15);
    auto words = World::words(103);
    SendMessageW(button, WM_LBUTTONDOWN, MK_LBUTTON, middle);
    SendMessageW(button, WM_LBUTTONUP, 0, middle);
    check(World::words(103) != words, "one click, one step");
    words = World::words(103);
    SendMessageW(button, WM_LBUTTONDBLCLK, MK_LBUTTON, middle);
    SendMessageW(button, WM_LBUTTONUP, 0, middle);
    check(World::words(103) != words, "a quick second click counts as well");
    check(GetForegroundWindow() != World::window(), "and nobody's keyboard is taken");
    words = World::words(103);
    SendMessageW(World::window(), WM_COMMAND, IDCANCEL, 0);
    SendMessageW(World::window(), WM_COMMAND, IDOK, 0);
    SendMessageW(World::window(), WM_COMMAND, MAKEWPARAM(104, BN_CLICKED), reinterpret_cast<LPARAM>(button));
    SendMessageW(World::window(), WM_COMMAND, MAKEWPARAM(104, BN_CLICKED), 0);
    it.shown();
    check(World::words(103) == words, "Escape, Enter without the keyboard on it, and a message that fits no button are nothing");

    const auto before = it.now();
    const auto objects = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    for (int round = 1; round <= 1'000; ++round) {
        World::press(103);
        const auto now = it.now();
        if (now.state != PanelState::visible || now.breaks != before.breaks + round || now.quiet != it.panel->interruptions()) check(false, "folded for the " + std::to_string(round) + ". time");
    }
    check(in_place() && it.now().loss == PanelLoss::none, "a thousand times, and nothing has moved and nobody has pressed Stop");
    check(GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS) <= objects + 8, "and nothing is left over");

    // The finger is on Stop while the tab folds, and lets go afterwards.
    const auto held = [&] {
        GUITHREADINFO now{sizeof(now)};
        return GetGUIThreadInfo(GetWindowThreadProcessId(end, nullptr), &now) && now.hwndCapture == end && (SendMessageW(end, BM_GETSTATE, 0, 0) & BST_PUSHED);
    };
    // Windows can take the mouse away from a button, for example because somebody moves the real one meanwhile. Then nothing was pressed.
    SendMessageW(end, WM_LBUTTONDOWN, MK_LBUTTON, middle);
    SendMessageW(end, WM_CANCELMODE, 0, 0);
    check(!held(), "the mouse is gone");
    SendMessageW(end, WM_LBUTTONUP, 0, middle);
    check(it.now().state == PanelState::visible, "and that is nobody's Stop");
    // Only such a round does not count. If folding itself let go of the button, not one of them would.
    for (int round = 0; round < 20; ++round) {
        SendMessageW(end, WM_LBUTTONDOWN, MK_LBUTTON, middle);
        World::press(103);
        check(it.now().state == PanelState::visible, "it is not pressed yet");
        if (held()) break;
        SendMessageW(end, WM_CANCELMODE, 0, 0);
    }
    check(held(), "folding does not let go of the button");
    SendMessageW(end, WM_LBUTTONUP, 0, middle);
    check(it.now().state == PanelState::lost && it.now().loss == PanelLoss::stop, "Stop is heard, whatever the tab does meanwhile");
}

// Nothing takes the proof back unless somebody uses the button, something is in front of it, or its look really changes.
void undisturbed() {
    World it;
    it.shown();
    for (const bool folded : {true, false}) {
        const HWND tab = World::window();
        const auto before = it.now();
        const auto at = World::place();
        const auto same = [&](const std::string& what) {
            const auto last = it.now().sequence;
            check(it.until([&] { return it.now().sequence >= last + 3; }), what + ": it is still looked at");
            const auto now = it.now();
            const auto interruptions = it.panel->interruptions();
            const auto place = World::place();
            check(now.state == PanelState::visible && now.breaks == before.breaks && interruptions == before.quiet && EqualRect(&place, &at), what + " is no interruption" + (folded ? ", folded" : ", large"));
            check(World::words(103) == (folded ? L"Show details" : L"Hide details"), what + ": it stays as the person left it");
        };
        for (const std::uint64_t seconds : {1, 4, 1, 60, 3'600, 36'000}) { pass(seconds * 1'000); same("time"); }
        for (const bool control : {false, true}) {
            it.played->control = control;
            check(it.until([&] { return World::words(102) == panel::status_text(folded, control); }, 400), "what they can do is written down");
            same("what they can do");
        }
        for (const int button : {103, 104}) { // Only the mouse on it, and one that lets go somewhere else.
            const HWND on = GetDlgItem(tab, button);
            SendMessageW(on, WM_MOUSEMOVE, 0, MAKELPARAM(20, 15));
            SendMessageW(on, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(20, 15));
            pass(6'000);
            same("a finger on a button");
            SendMessageW(on, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(500, 500));
            SendMessageW(on, WM_LBUTTONUP, 0, MAKELPARAM(500, 500));
            same("a finger that lets go somewhere else");
        }
        for (const UINT news : {WM_DISPLAYCHANGE, WM_SETTINGCHANGE, WM_THEMECHANGED, WM_SYSCOLORCHANGE}) { // Windows says this to everybody, also when nothing is different here.
            SendMessageW(tab, news, news == WM_SETTINGCHANGE ? SPI_SETWORKAREA : 0, 0);
            same("news without a change");
        }
        if (folded) { World::press(103); it.shown(); check(it.now().breaks == before.breaks + 1 && it.now().quiet > before.quiet, "the button is one"); }
    }
}

// Where Windows does not round a window, the tab does it.
void own_corners() {
    World it(8'000'000, false);
    it.shown();
    const HRGN region = CreateRectRgn(0, 0, 0, 0);
    check(GetWindowRgn(World::window(), region) == COMPLEXREGION && !PtInRegion(region, 0, 0) && PtInRegion(region, 30, 0), "its corners are cut off");
    DeleteObject(region);
    World::press(103);
    it.shown();
    SetWindowRgn(World::window(), CreateRectRgn(0, 0, 400, 100), TRUE);
    it.ends(PanelLoss::structure, "corners that are not cut as they should be");
}

// What a screen reader is told.
void aloud() {
    check(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)), "COM");
    {
        World it;
        it.shown();
        const auto about = [](int id) {
            struct Told { std::wstring name; long role = 0, state = 0; } told;
            panel::ComPtr<IAccessible> object;
            check(SUCCEEDED(AccessibleObjectFromWindow(GetDlgItem(World::window(), id), static_cast<DWORD>(OBJID_CLIENT), IID_PPV_ARGS(&object))), "it can be read");
            VARIANT self{}, value{};
            self.vt = VT_I4;
            BSTR name = nullptr;
            if (SUCCEEDED(object->get_accName(self, &name)) && name) told.name = name;
            SysFreeString(name);
            if (SUCCEEDED(object->get_accRole(self, &value)) && value.vt == VT_I4) told.role = value.lVal;
            if (SUCCEEDED(object->get_accState(self, &value)) && value.vt == VT_I4) told.state = value.lVal;
            return told;
        };
        const auto stop = about(104), folded = about(103);
        check(stop.name == L"Stop" && stop.role == ROLE_SYSTEM_PUSHBUTTON, "Stop is a button with that name");
        check(folded.name == L"Show details" && folded.role == ROLE_SYSTEM_PUSHBUTTON && (folded.state & STATE_SYSTEM_COLLAPSED) && !(folded.state & STATE_SYSTEM_EXPANDED), "the other one says that the tab is folded");
        check(about(102).name == L"View + control" && about(101).name == L"IT support", "and both lines can be read");
        World::press(103);
        const auto large = about(103);
        check(large.name == L"Hide details" && (large.state & STATE_SYSTEM_EXPANDED) && !(large.state & STATE_SYSTEM_COLLAPSED), "or that it is open");
        check(about(102).name == L"Can see and control this PC" && about(101).name.starts_with(L"IT support connected"), "and both lines can be read then too");
    }
    CoUninitialize();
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
    const auto press = World::press;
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
    one(PanelLoss::structure, "one word in place of the title and the time", [] {
        World::press(103);
        for (const auto end = GetTickCount64() + 400; IsWindowVisible(World::window()) && GetTickCount64() < end; Sleep(1)) SetWindowTextW(GetDlgItem(World::window(), 101), L"Help");
    });
    for (const int part : {101, 102, 103, 104, 105}) { // Whatever happens to a single one of its parts.
        const auto name = " part " + std::to_string(part);
        const auto it = [part] { return GetDlgItem(World::window(), part); };
        one(PanelLoss::structure, "a disabled" + name, [&] { EnableWindow(it(), FALSE); });
        one(PanelLoss::structure, "a hidden" + name, [&] { ShowWindow(it(), SW_HIDE); });
        one(PanelLoss::structure, "a moved" + name, [&] { SetWindowPos(it(), nullptr, 3, 3, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); });
        one(PanelLoss::structure, "a smaller" + name, [&] { SetWindowPos(it(), nullptr, 0, 0, 9, 9, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); });
        one(PanelLoss::structure, "another font on" + name, [&] { SendMessageW(it(), WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(SYSTEM_FONT)), TRUE); });
        one(PanelLoss::structure, "cut off," + name, [&] { SetWindowRgn(it(), CreateRectRgn(0, 0, 30, 10), TRUE); });
        one(PanelLoss::structure, "drawn by itself," + name, [&] { SetWindowLongPtrW(it(), GWL_STYLE, GetWindowLongPtrW(it(), GWL_STYLE) & ~LONG_PTR{0xF}); });
        one(PanelLoss::structure, "other words on" + name, [&] { // The panel itself writes its title once a second, so this one insists.
            for (const auto end = GetTickCount64() + 400; IsWindowVisible(World::window()) && GetTickCount64() < end; Sleep(1)) SetWindowTextW(it(), L"Help");
        });
    }
    one(PanelLoss::structure, "moved", [] { SetWindowPos(World::window(), nullptr, 40, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); });
    one(PanelLoss::structure, "smaller", [] { SetWindowPos(World::window(), nullptr, 0, 0, 60, 40, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); });
    one(PanelLoss::structure, "below the others", [] { SetWindowPos(World::window(), HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); });
    one(PanelLoss::structure, "cut off", [] { SetWindowRgn(World::window(), CreateRectRgn(0, 0, 300, 60), TRUE); });
    one(PanelLoss::structure, "see-through", [] { SetWindowLongPtrW(World::window(), GWL_EXSTYLE, GetWindowLongPtrW(World::window(), GWL_EXSTYLE) | WS_EX_LAYERED); });

    { // One that looks exactly the same, above the real one.
        World it;
        it.shown();
        const Cover forged(World::place(), console_panel_class, L"Frontera");
        it.paused("a forged panel");
        pass(30'000);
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

// ---- pictures

// A ground of our own, so that nothing else of this PC is in a picture. It is there before the tab, and so below it.
class Ground {
public:
    explicit Ground(bool light) {
        WNDCLASSW type{};
        type.hInstance = GetModuleHandleW(nullptr);
        type.lpfnWndProc = [](HWND window, UINT message, WPARAM wparam, LPARAM lparam) -> LRESULT {
            if (message != WM_PAINT) return DefWindowProcW(window, message, wparam, lparam);
            PAINTSTRUCT paint{};
            const HDC dc = BeginPaint(window, &paint);
            RECT all{};
            GetClientRect(window, &all);
            const bool bright = GetWindowLongPtrW(window, GWLP_USERDATA) != 0;
            for (LONG y = 0; y < all.bottom; ++y) { // A soft slope, as a wallpaper has one.
                const RECT row{0, y, all.right, y + 1};
                const int at = static_cast<int>(y * 40 / all.bottom);
                SetDCBrushColor(dc, bright ? RGB(196 - at, 210 - at, 226 - at / 2) : RGB(62 - at, 74 - at, 98 - at));
                FillRect(dc, &row, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
            }
            EndPaint(window, &paint);
            return 0;
        };
        type.lpszClassName = L"Frontera.PictureGround";
        RegisterClassW(&type);
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        const auto third = work.top + (work.bottom - work.top) / 3;
        at_ = {work.right - 660, third - 100, work.right, third + 100};
        window_ = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, type.lpszClassName, L"", WS_POPUP, at_.left, at_.top, at_.right - at_.left, at_.bottom - at_.top, nullptr, nullptr, type.hInstance, nullptr);
        SetWindowLongPtrW(window_, GWLP_USERDATA, light);
        SetWindowPos(window_, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
        RedrawWindow(window_, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
    }
    ~Ground() { DestroyWindow(window_); }
    Ground(const Ground&) = delete;
    Ground& operator=(const Ground&) = delete;

    // The tab and a little of the ground around it. Refused when anything else is there.
    void picture(HWND tab, const std::filesystem::path& file) const {
        RECT part{};
        GetWindowRect(tab, &part);
        InflateRect(&part, 12, 24);
        const auto alone = [&] {
            for (HWND above = GetWindow(window_, GW_HWNDPREV); above; above = GetWindow(above, GW_HWNDPREV)) {
                RECT at{}, common{};
                DWORD cloaked = 0;
                DwmGetWindowAttribute(above, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
                if (above != tab && IsWindowVisible(above) && !cloaked && GetWindowRect(above, &at) && IntersectRect(&common, &at, &part)) return false;
            }
            return IsWindowVisible(window_) && part.left >= at_.left && part.top >= at_.top && part.right <= at_.right && part.bottom <= at_.bottom;
        };
        pump();
        for (int frame = 0; frame < 4; ++frame) DwmFlush(); // Until the screen shows it.
        check(alone(), "nothing else is in the picture");
        const HDC screen = GetDC(nullptr), memory = CreateCompatibleDC(screen);
        const HBITMAP bitmap = CreateCompatibleBitmap(screen, part.right - part.left, part.bottom - part.top);
        const auto before = SelectObject(memory, bitmap);
        BitBlt(memory, 0, 0, part.right - part.left, part.bottom - part.top, screen, part.left, part.top, SRCCOPY);
        SelectObject(memory, before);
        DeleteDC(memory);
        ReleaseDC(nullptr, screen);
        if (!alone()) { DeleteObject(bitmap); check(false, "nothing else is in the picture"); }

        panel::ComPtr<IWICImagingFactory> factory;
        panel::ComPtr<IWICBitmap> source;
        panel::ComPtr<IWICStream> stream;
        panel::ComPtr<IWICBitmapEncoder> encoder;
        panel::ComPtr<IWICBitmapFrameEncode> frame;
        const bool written = SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))) &&
            SUCCEEDED(factory->CreateBitmapFromHBITMAP(bitmap, nullptr, WICBitmapIgnoreAlpha, &source)) && SUCCEEDED(factory->CreateStream(&stream)) &&
            SUCCEEDED(stream->InitializeFromFilename(file.c_str(), GENERIC_WRITE)) && SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) &&
            SUCCEEDED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache)) && SUCCEEDED(encoder->CreateNewFrame(&frame, nullptr)) && SUCCEEDED(frame->Initialize(nullptr)) &&
            SUCCEEDED(frame->WriteSource(source.Get(), nullptr)) && SUCCEEDED(frame->Commit()) && SUCCEEDED(encoder->Commit());
        DeleteObject(bitmap);
        check(written, "the picture is written");
    }

private:
    HWND window_ = nullptr;
    RECT at_{};
};

// The same parts and the same drawing as the tab, for a scale, colors and a mouse that this PC does not have right now.
struct Shape {
    unsigned dpi = 96;
    bool folded = false, control = true;
    panel::Colors colors = panel::light_colors;
    int hover = 0, pressed = 0, focused = 0;
    panel::Corners corners = panel::Corners::system;
};
class Model {
public:
    explicit Model(const Shape& shape) : shape_(shape) {
        static Model* shown;
        shown = this;
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSW type{};
        type.hInstance = instance;
        type.lpfnWndProc = [](HWND window, UINT message, WPARAM wparam, LPARAM lparam) -> LRESULT {
            if (message == WM_NCCALCSIZE || message == WM_NCPAINT) return 0;
            if (message == WM_PAINT && shown->letters_) { shown->under(window); return 0; }
            if (message == WM_DRAWITEM) { shown->part(*reinterpret_cast<const DRAWITEMSTRUCT*>(lparam)); return TRUE; }
            return DefWindowProcW(window, message, wparam, lparam);
        };
        type.lpszClassName = L"Frontera.ConsolePanelPicture";
        RegisterClassW(&type);
        window = frontera::request_window::create_host(instance, type.lpszClassName, L"Frontera", true, nullptr);
        const auto controls = panel::make_controls(window, instance, panel::title_text(shape.folded, 268));
        SetWindowTextW(controls.status, panel::status_text(shape.folded, shape.control));
        check(drawing_.make(), "Windows can draw");
        letters_ = panel::Lettering::make(drawing_.words(), shape.dpi, 100);
        const auto needs = letters_->needs(shape.dpi, shape.folded);
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        layout_ = *panel::dock({work.left, work.top, work.right, work.bottom}, shape.dpi, shape.folded, *needs);
        if (shape_.corners == panel::Corners::system) shape_.corners = panel::round_window(window, true);
        DwmSetWindowAttribute(window, DWMWA_BORDER_COLOR, &shape.colors.border, sizeof(shape.colors.border));
        check(panel::arrange(window, controls, layout_, letters_->fonts(), shape_.corners, shape.dpi) && good_, "every part is drawn");
    }
    ~Model() { DestroyWindow(window); }
    Model(const Model&) = delete;
    Model& operator=(const Model&) = delete;
    HWND window = nullptr;

private:
    void under(HWND at) {
        PAINTSTRUCT paint{};
        const auto dc = BeginPaint(at, &paint);
        good_ = drawing_.under(dc, shape_.colors, layout_, shape_.dpi, shape_.folded, shape_.corners, shape_.focused == 104 ? &layout_.stop : shape_.focused == 103 ? &layout_.toggle : nullptr) && good_;
        EndPaint(at, &paint);
    }
    void part(DRAWITEMSTRUCT item) {
        const auto id = static_cast<int>(item.CtlID);
        if (shape_.pressed == id) item.itemState |= ODS_SELECTED;
        wchar_t text[64]{};
        GetWindowTextW(item.hwndItem, text, ARRAYSIZE(text));
        good_ = drawing_.part(item, shape_.colors, *letters_, shape_.dpi, shape_.folded, shape_.hover == id, shape_.focused == id, text) && good_;
    }
    Shape shape_;
    panel::Drawing drawing_;
    std::unique_ptr<panel::Lettering> letters_;
    panel::Layout layout_;
    bool good_ = true;
};

void pictures(const std::filesystem::path& folder) {
    check(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)), "COM");
    for (const auto theme : {PanelTheme::light, PanelTheme::dark}) { // The real tab, at the scale of this PC.
        const std::string name = theme == PanelTheme::light ? "light" : "dark";
        const Ground ground(theme == PanelTheme::light);
        World it;
        it.played->theme = theme;
        it.shown();
        const auto last = it.now().sequence;
        check(it.until([&] { return it.now().sequence >= last + 2; }), "it has these colors now");
        ground.picture(World::window(), folder / ("real-" + name + "-folded.png"));
        World::press(103);
        it.shown();
        ground.picture(World::window(), folder / ("real-" + name + "-expanded.png"));
        World::press(105);
        it.shown();
        ground.picture(World::window(), folder / ("real-" + name + "-handle.png"));
        check(proven(it.now(), clock_us()), "and it is proven while the picture is taken");
    }
    // The colors of two of the contrast themes that come with Windows 11, so this PC does not have to change to one.
    const auto night = panel::contrast_colors([](int index) -> COLORREF {
        switch (index) {
        case COLOR_WINDOW: case COLOR_BTNFACE: return RGB(0, 0, 0);
        case COLOR_BTNTEXT: return RGB(0xFF, 0xEE, 0x32);
        case COLOR_HIGHLIGHT: return RGB(0xD6, 0xB4, 0xFD);
        case COLOR_HIGHLIGHTTEXT: return RGB(0x2B, 0x2B, 0x2B);
        default: return panel::white;
        }
    });
    const auto desert = panel::contrast_colors([](int index) -> COLORREF {
        switch (index) {
        case COLOR_WINDOW: case COLOR_BTNFACE: return RGB(0xFF, 0xFA, 0xEF);
        case COLOR_BTNTEXT: return RGB(0x20, 0x20, 0x20);
        case COLOR_HIGHLIGHT: return RGB(0x90, 0x39, 0x09);
        case COLOR_HIGHLIGHTTEXT: return RGB(0xFF, 0xF5, 0xE3);
        default: return RGB(0x3D, 0x3D, 0x3D);
        }
    });
    struct Named { const char* name; panel::Colors colors; bool light; };
    for (const auto& theme : {Named{"light", panel::light_colors, true}, Named{"dark", panel::dark_colors, false}, Named{"contrast-night", night, false}, Named{"contrast-desert", desert, true}}) {
        const Ground ground(theme.light);
        const auto take = [&](const Shape& shape, const std::string& name) {
            const Model model(shape);
            ground.picture(model.window, folder / (std::string(theme.name) + "-" + std::to_string(shape.dpi * 100 / 96) + "-" + name + ".png"));
        };
        for (const unsigned dpi : {96u, 144u}) {
            take({.dpi = dpi, .folded = true, .colors = theme.colors}, "folded");
            take({.dpi = dpi, .folded = false, .colors = theme.colors}, "expanded");
            take({.dpi = dpi, .folded = true, .colors = theme.colors, .hover = 104}, "folded-hover-stop");
        }
        take({.folded = false, .colors = theme.colors, .hover = 103}, "expanded-hover-toggle");
        take({.folded = false, .colors = theme.colors, .hover = 104, .pressed = 104}, "expanded-pressed-stop");
        take({.folded = false, .control = false, .colors = theme.colors, .focused = 104}, "expanded-view-only-focus-stop");
        take({.folded = true, .control = false, .colors = theme.colors, .focused = 103}, "folded-view-only-focus-toggle");
        take({.folded = false, .colors = theme.colors, .corners = panel::Corners::own}, "expanded-windows-10");
        take({.folded = true, .colors = theme.colors, .corners = panel::Corners::own}, "folded-windows-10");
    }
    CoUninitialize();
}

} // namespace

int main(int count, char** arguments) {
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    try {
        if (count == 3 && std::string_view(arguments[1]) == "--post-to-test") return post_to_parent(std::stoul(arguments[2]));
        if (count == 3 && std::string_view(arguments[1]) == "--picture") { pictures(arguments[2]); return 0; }
        if (count == 2 && std::string_view(arguments[1]) == "--after-hover") {
            DWORD session = 0;
            ProcessIdToSessionId(GetCurrentProcessId(), &session);
            check(ordinary_desktop(session), "the manual hover check needs an open ordinary desktop");
            after_hover(session);
            std::cout << "Physical hover and second-process posts passed.\n";
            return 0;
        }
        rules();
        layouts();
        colors();
        states();
        DWORD session = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &session);
        if (!ordinary_desktop(session)) { // Nobody can see a window now, so none of them can be proven.
            std::cout << checks << " panel checks passed. SKIPPED: everything with a window, because this desktop is locked or not in front.\n";
            return 0;
        }
        shows();
        product(session);
        comes_and_goes();
        covered();
        edge();
        handle_damage();
        glow();
        viewer_steps();
        viewer_stop();
        folds();
        undisturbed();
        own_corners();
        aloud();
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
