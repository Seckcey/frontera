#include "managed_panel_win32.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace managed = frontera::managed;
namespace wp = frontera::request_window;
namespace panel = frontera::managed_panel;
using managed::StopCause;
constexpr auto test_class = L"Frontera.RequestWindowTest";
static_assert(wp::managed_mouse_activate == MA_NOACTIVATE);
static_assert(wp::managed_move_flags == (SWP_NOACTIVATE | SWP_NOZORDER));
static_assert(wp::managed_show_flags ==
    (SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW));

static_assert(panel::staff_title(0) == std::to_array(L"Frontera Staff 00:00"));
static_assert(panel::staff_title(59) == std::to_array(L"Frontera Staff 00:59"));
static_assert(panel::staff_title(60) == std::to_array(L"Frontera Staff 01:00"));
static_assert(panel::staff_title(1800) == std::to_array(L"Frontera Staff 30:00"));

bool staff_hit_transition() {
    using panel::Check;
    const auto cancel = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    if (!cancel) return false;
    bool ok = !panel::settle_staff_hit(Check::missed, cancel) && !panel::settle_staff_hit(Check::missed, nullptr);
    // A clear result or any structural, unknown or covered result takes the old
    // path immediately, even if the delay primitive is unavailable.
    for (auto c : {Check::clear, Check::structural, Check::uncertain, Check::covered})
        ok = ok && panel::settle_staff_hit(c, nullptr);
    ok = ok && ResetEvent(cancel);
    std::thread interrupt([cancel] { Sleep(15); SetEvent(cancel); });
    ok = ok && !panel::settle_staff_hit(Check::missed, cancel);
    interrupt.join();
    ok = ok && ResetEvent(cancel);
    const auto start = GetTickCount64();
    auto miss = Check::missed;
    unsigned reads = 0;
    const auto ground = [] { return true; };
    const auto stopped = [] { return false; };
    ok = ok && panel::settle_staff_hit(miss, cancel) && panel::recover(miss, ground, [&] {
        ++reads;
        return GetTickCount64() - start >= 47 ? Check::clear : Check::missed;
    }, stopped) && reads == 1;
    // Waiting alone never authorizes a miss, an actual cover, or changed ground.
    for (auto c : {Check::missed, Check::covered, Check::structural, Check::uncertain}) {
        miss = Check::missed;
        reads = 0;
        ok = ok && !panel::recover(miss, ground, [&] { ++reads; return c; }, stopped) && reads == 1 && miss == c;
    }
    reads = 0;
    miss = Check::missed;
    ok = ok && !panel::recover(miss, [] { return false; }, [&] { ++reads; return Check::clear; }, stopped)
        && !reads;
    CloseHandle(cancel);
    return ok;
}

struct Fixture {
    HWND stop = nullptr;
    bool collapsed = false;
    unsigned hidden = 0;
    unsigned iconic = 0;
    unsigned stops = 0;
    unsigned activations = 0;
    managed::FirstCause first;
    managed::StopPublication publication;
    unsigned refused_ticks = 0;
    unsigned refused_causes = 0;
    unsigned writes = 0;
    bool withdrawn = false;

    // Stands in for a property write that Windows refuses. Every other write is real.
    bool write(HWND target, const wchar_t* property, std::uint64_t number) {
        ++writes;
        auto& refused = std::wstring_view(property) == managed::stop_tick_property ? refused_ticks : refused_causes;
        if (!refused) return panel::write_stop(target, property, number);
        --refused;
        return false;
    }
};

LRESULT CALLBACK proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_NCCREATE) {
        const auto creation = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
    }
    const auto fixture = reinterpret_cast<Fixture*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    // Record once and publish through the host's helper. Like the host's watchdog, a timer message
    // retries a failed write.
    const auto publish = [&] {
        panel::publish_stop(window, test_class, fixture, fixture->first, fixture->publication,
            [&](HWND target, const wchar_t* property, std::uint64_t number) { return fixture->write(target, property, number); });
    };
    const auto stopping = [&](StopCause cause) {
        if (fixture->first.record(cause, GetTickCount64())) publish();
    };
    if (fixture && message == WM_TIMER) {
        publish();
        return 0;
    }
    if (fixture && message == WM_SYSCOMMAND) {
        const auto command = wp::panel_command(wparam);
        if (command != wp::PanelCommand::system) {
            fixture->collapsed = command == wp::PanelCommand::collapse;
            return 0;
        }
    }
    if (fixture && message == WM_SHOWWINDOW && !wparam) {
        ++fixture->hidden;
        stopping(StopCause::indicator_hidden);
    }
    if (fixture && message == WM_SIZE && wparam == SIZE_MINIMIZED) {
        ++fixture->iconic;
        stopping(StopCause::indicator_minimized);
    }
    if (fixture && message == WM_COMMAND && HIWORD(wparam) == BN_CLICKED && fixture->stop &&
        reinterpret_cast<HWND>(lparam) == fixture->stop) {
        ++fixture->stops;
        stopping(StopCause::local_stop);
    }
    if (fixture && message == WM_NCDESTROY) {
        panel::withdraw_stop(window, fixture->publication);
        fixture->withdrawn = !GetPropW(window, managed::stop_cause_property) &&
            !GetPropW(window, managed::stop_tick_property);
    }
    if (fixture && message == WM_ACTIVATE && LOWORD(wparam) != WA_INACTIVE) ++fixture->activations;
    if (fixture && message == WM_MOUSEACTIVATE) return wp::managed_mouse_activate;
    return DefWindowProcW(window, message, wparam, lparam);
}

bool hidden_attended(HINSTANCE instance) {
    const auto window = wp::create_host(instance, test_class, L"Frontera inert attended test", false, nullptr);
    if (!window) return false;
    const bool ordinary = !IsWindowVisible(window) &&
        !(GetWindowLongPtrW(window, GWL_EXSTYLE) & wp::managed_ex_style);
    return DestroyWindow(window) && ordinary;
}

bool captions_fit(HWND window, const panel::Rect& work) {
    using panel::Stage;
    const auto dc = GetDC(window);
    if (!dc) return false;
    bool passed = true;
    for (const auto dpi : {96u, 120u, 144u, 168u, 192u, 240u, 288u, 384u}) {
        const auto font = panel::create_font(dpi);
        for (const bool collapsed : {false, true}) {
            for (const auto stage : {Stage::waiting, Stage::staff_setup, Stage::assigned_setup,
                                     Stage::staff_sharing, Stage::assigned_sharing}) {
                if (!panel::verified_layout(work, dpi, collapsed, stage, dc, font)) {
                    std::fprintf(stderr, "Caption fit failed at %u DPI, collapsed=%d, stage=%d.\n",
                                 dpi, collapsed, static_cast<int>(stage));
                    passed = false;
                }
            }
        }
        if (!panel::verified_layout(work, dpi, false, Stage::tunnel_waiting, dc, font, panel::tunnel_pause_caption)) {
            std::fprintf(stderr, "No-sharing and Pause caption fit failed at %u DPI.\n", dpi);
            passed = false;
        }
        for (const auto caption : {L"Admin #105 00:00", L"Tech #8888 29:59"}) {
            if (!panel::verified_layout(work, dpi, false, Stage::staff_sharing, dc, font,
                                        panel::tunnel_pause_caption, caption)) {
                std::fprintf(stderr, "Approved staff identity did not fit at %u DPI.\n", dpi);
                passed = false;
            }
        }
        for (unsigned digit = 0; digit < 10; ++digit) {
            const auto title = panel::staff_title(60 * digit + digit);
            if (!panel::verified_layout(work, dpi, false, Stage::staff_sharing, dc, font,
                                        panel::tunnel_pause_caption, title.data())) {
                std::fprintf(stderr, "Sharing timer caption fit failed at %u DPI.\n", dpi);
                passed = false;
            }
        }
        if (font) DeleteObject(font);
    }
    ReleaseDC(window, dc);
    return passed;
}

bool managed_fixture(HINSTANCE instance) {
    Fixture fixture;
    const auto window = wp::create_host(instance, test_class, L"Frontera inert managed test", true, &fixture);
    if (!window) return false;
    const bool began_hidden = !IsWindowVisible(window) && wp::panel_identity(window, test_class, &fixture) &&
        !wp::panel_identity(window, test_class, nullptr) && !wp::panel_identity(window, L"Other", &fixture);
    const auto dpi = GetDpiForWindow(window);
    RECT frame{};
    const bool adjusted = dpi && AdjustWindowRectExForDpi(&frame, wp::managed_style, FALSE, wp::managed_ex_style, dpi);
    const panel::Insets insets{-frame.left, -frame.top, frame.right, frame.bottom};
    const panel::Rect work{0, 0, 1600, 900};
    const auto initial = adjusted ? panel::dock(work, dpi, false, insets) : std::nullopt;
    if (!began_hidden || !initial || !captions_fit(window, work)) {
        DestroyWindow(window);
        return false;
    }
    const auto place = [&](const panel::Layout& geometry) {
        const auto rect = geometry.window;
        RECT client{};
        return SetWindowPos(window, nullptr, static_cast<int>(rect.left), static_cast<int>(rect.top),
            static_cast<int>(rect.width()), static_cast<int>(rect.height()), wp::managed_move_flags) &&
            GetClientRect(window, &client) && client.right == geometry.client.width() && client.bottom == geometry.client.height();
    };
    fixture.stop = CreateWindowExW(0, L"BUTTON", L"Stop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, static_cast<int>(panel::scale(68, dpi)), static_cast<int>(panel::scale(38, dpi)),
        window, reinterpret_cast<HMENU>(102), instance, nullptr);
    const bool shown = fixture.stop && place(*initial) &&
        SetWindowPos(window, nullptr, 0, 0, 0, 0, wp::managed_show_flags) &&
        IsWindowVisible(window) && !IsIconic(window) && wp::panel_identity(window, test_class, &fixture);
    const bool keeps_click = SendMessageW(window, WM_MOUSEACTIVATE, reinterpret_cast<WPARAM>(window),
        MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN)) == MA_NOACTIVATE;

    SendMessageW(window, WM_SYSCOMMAND, SC_MINIMIZE | 1, 0);
    const auto collapsed_layout = panel::dock(work, dpi, fixture.collapsed, insets);
    const bool collapses = fixture.collapsed && collapsed_layout && place(*collapsed_layout) && !IsIconic(window) &&
        fixture.iconic == 0 && fixture.hidden == 0 && IsWindowEnabled(fixture.stop);
    SendMessageW(window, WM_SYSCOMMAND, SC_RESTORE, 0);
    const bool restores = !fixture.collapsed && place(*initial) && !IsIconic(window);
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(102, BN_CLICKED), reinterpret_cast<LPARAM>(fixture.stop));

    // Neither window placement nor these test actions are delivered outside the fixture desktop.
    ShowWindow(window, SW_HIDE);
    const bool hidden = !IsWindowVisible(window) && fixture.hidden == 1;
    SetWindowPos(window, nullptr, 0, 0, 0, 0, wp::managed_show_flags);
    ShowWindow(window, SW_SHOWMINNOACTIVE);
    const bool iconic = IsIconic(window) && fixture.iconic == 1;
    return DestroyWindow(window) && shown && keeps_click && collapses && restores &&
        fixture.stops == 1 && hidden && iconic;
}

// The windows from the top of the z-order down to `window`, read with GetWindow only.
std::vector<HWND> z_order(HWND window) {
    std::vector<HWND> order;
    for (auto current = GetWindow(window, GW_HWNDFIRST); current && order.size() < 64;
         current = GetWindow(current, GW_HWNDNEXT)) {
        order.push_back(current);
        if (current == window) break;
    }
    return order;
}

// What a recheck must leave unchanged: both rectangles, the whole z-order above the panel, activation
// and focus.
struct Scene {
    RECT panel{}, cover{};
    std::vector<HWND> order;
    HWND active = nullptr;
    HWND focus = nullptr;

    bool operator==(const Scene& other) const {
        return EqualRect(&panel, &other.panel) && EqualRect(&cover, &other.cover) && order == other.order &&
               active == other.active && focus == other.focus;
    }
};

Scene scene(HWND window, HWND cover) {
    Scene seen;
    if (!GetWindowRect(window, &seen.panel) || !GetWindowRect(cover, &seen.cover)) return {};
    seen.order = z_order(window);
    seen.active = GetActiveWindow();
    seen.focus = GetFocus();
    return seen;
}

// The cover is above the panel when the walk down from the top meets it before the panel.
bool cover_above(const Scene& seen, HWND window, HWND cover) {
    return !seen.order.empty() && seen.order.back() == window &&
           std::find(seen.order.begin(), seen.order.end(), cover) != seen.order.end();
}

// Windows above an inert panel on the isolated desktop. DWM does not compose this desktop, so the visible
// frame and cloaking come from synthetic readers, which count what they are asked. The z-order walk,
// rectangles and visibility are real. The host's one recheck only reads, so a persistent cover stays.
bool cover_fixture(HINSTANCE instance) {
    Fixture fixture;
    const auto window = wp::create_host(instance, test_class, L"Frontera inert cover test", true, &fixture);
    if (!window) return false;
    const auto dpi = GetDpiForWindow(window);
    RECT frame{};
    const bool adjusted = dpi && AdjustWindowRectExForDpi(&frame, wp::managed_style, FALSE, wp::managed_ex_style, dpi);
    const panel::Insets insets{-frame.left, -frame.top, frame.right, frame.bottom};
    unsigned frames_read = 0;
    unsigned cloaks_read = 0;
    const auto bounds = [&](HWND target) -> std::optional<panel::Rect> {
        ++frames_read;
        RECT rect{};
        if (!GetWindowRect(target, &rect)) return std::nullopt;
        return panel::Rect{rect.left, rect.top, rect.right, rect.bottom};
    };
    const auto uncloaked = [&](HWND) -> std::optional<bool> {
        ++cloaks_read;
        return false;
    };
    const auto cloaked = [](HWND) -> std::optional<bool> { return true; };
    const auto unread_frame = [](HWND) -> std::optional<panel::Rect> { return std::nullopt; };
    const auto unread_cloak = [](HWND) -> std::optional<bool> { return std::nullopt; };
    // Nothing of DWM was asked since the last reset.
    const auto unasked = [&] {
        const bool none = frames_read == 0 && cloaks_read == 0;
        frames_read = cloaks_read = 0;
        return none;
    };
    const auto place_at = [](HWND target, const panel::Rect& rect) {
        return SetWindowPos(target, nullptr, static_cast<int>(rect.left), static_cast<int>(rect.top),
            static_cast<int>(rect.width()), static_cast<int>(rect.height()), wp::managed_move_flags) != FALSE;
    };
    const auto lift = [](HWND target, UINT extra) {
        return SetWindowPos(target, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | extra) != FALSE;
    };
    const panel::Presence intact{true, true, true, true, true, true, true, true, true};
    bool passed = adjusted && SetWindowPos(window, nullptr, 0, 0, 0, 0, wp::managed_show_flags);
    for (const bool collapsed : {false, true}) {
        const auto layout = adjusted ? panel::dock({0, 0, 1600, 900}, dpi, collapsed, insets) : std::nullopt;
        if (!passed || !layout || !place_at(window, layout->window)) {
            passed = false;
            break;
        }
        const panel::Protected areas{{layout->title.left, layout->title.top, layout->status.right, layout->status.bottom},
                                     layout->toggle, layout->stop};
        const auto scan = [&](auto frame_of, auto cloak_of) {
            return panel::scan_windows_above(window, areas, frame_of, cloak_of);
        };
        // The host's one recheck of a visibility failure on unchanged ground, classified by the host's rule
        // with every control in place. It recovers only on a clear scan, and it only reads.
        const auto recheck = [&] {
            auto failure = panel::Check::covered;
            const bool recovered = panel::recover(failure, [] { return true; }, [&] {
                const auto found = scan(bounds, uncloaked);
                auto known = intact;
                known.unobscured = found == panel::Scan::clear;
                return panel::classify(*layout, *layout, known, found);
            }, [] { return false; });
            return recovered ? panel::Check::clear : failure;
        };
        // Without a cover the walk ends at the top that GW_HWNDFIRST reported, and DWM is not asked.
        unasked();
        const bool alone = scan(bounds, uncloaked) == panel::Scan::clear && unasked();
        const auto& button = layout->stop;
        const panel::Rect corner{button.right - 1, button.bottom - 1, button.right + 30, button.bottom + 30};
        const panel::Rect beside{button.right, button.top, button.right + 30, button.bottom};
        const auto cover = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, test_class, L"Inert cover",
            WS_POPUP, static_cast<int>(corner.left), static_cast<int>(corner.top), static_cast<int>(corner.width()),
            static_cast<int>(corner.height()), nullptr, nullptr, instance, nullptr);
        const bool partial = cover && lift(cover, SWP_SHOWWINDOW) && IsWindowVisible(cover) &&
            scan(bounds, uncloaked) == panel::Scan::covered;
        // A persistent partial cover, and the same cover disabled, stay covered through the recheck. It
        // changes no rectangle, z-order, activation or focus, and the cover stays above the panel.
        const auto before = scene(window, cover);
        const bool kept = partial && cover_above(before, window, cover) && recheck() == panel::Check::covered &&
            scene(window, cover) == before;
        EnableWindow(cover, FALSE);
        const bool disabled = !IsWindowEnabled(cover) && scan(bounds, uncloaked) == panel::Scan::covered &&
            recheck() == panel::Check::covered && scene(window, cover) == before;
        EnableWindow(cover, TRUE);
        const bool untouched = kept && disabled && cover_above(scene(window, cover), window, cover) &&
            IsWindowVisible(cover) && IsWindowVisible(window) && !IsIconic(window) && fixture.activations == 0 &&
            fixture.hidden == 0 && fixture.iconic == 0 && wp::panel_identity(window, test_class, &fixture);
        const bool unknown = scan(unread_frame, uncloaked) == panel::Scan::uncertain &&
            scan(bounds, unread_cloak) == panel::Scan::uncertain && scan(bounds, cloaked) == panel::Scan::clear;
        const bool captions = place_at(cover, {areas.text.left, areas.text.top, areas.text.left + 2, areas.text.top + 2}) &&
            scan(bounds, uncloaked) == panel::Scan::covered && recheck() == panel::Check::covered &&
            place_at(cover, {areas.toggle.left, areas.toggle.top, areas.toggle.left + 2, areas.toggle.top + 2}) &&
            scan(bounds, uncloaked) == panel::Scan::covered && recheck() == panel::Check::covered;
        // A window beside the protected areas is clear without asking DWM, and the recheck recovers.
        unasked();
        const bool adjacent = place_at(cover, beside) && scan(bounds, uncloaked) == panel::Scan::clear && unasked() &&
            recheck() == panel::Check::clear;
        const bool moved_back = place_at(cover, corner);
        ShowWindow(cover, SW_HIDE);
        unasked();
        const bool hidden = moved_back && !IsWindowVisible(cover) && scan(bounds, uncloaked) == panel::Scan::clear &&
            unasked();
        // A cover that comes back is found again.
        const bool returned = lift(cover, SWP_SHOWWINDOW) && scan(bounds, uncloaked) == panel::Scan::covered;
        const bool gone = cover && DestroyWindow(cover) && scan(bounds, uncloaked) == panel::Scan::clear;
        passed = passed && alone && partial && untouched && unknown && captions && adjacent && hidden && returned && gone;
    }
    // A window that is not topmost has no known top for the walk, so its scan is uncertain. A step from a
    // window that no longer exists is a failed step, never the top.
    const auto plain = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, test_class, L"Inert plain", WS_POPUP | WS_BORDER,
        0, 0, 40, 40, nullptr, nullptr, instance, nullptr);
    const bool unknown_top = plain && !(GetWindowLongPtrW(plain, GWL_EXSTYLE) & WS_EX_TOPMOST) &&
        panel::scan_windows_above(plain, {}, bounds, uncloaked) == panel::Scan::uncertain;
    if (plain) DestroyWindow(plain);
    const auto stale = CreateWindowExW(0, test_class, L"Inert stale", WS_POPUP, 0, 0, 1, 1, nullptr, nullptr, instance, nullptr);
    const bool ended = stale && DestroyWindow(stale) &&
        panel::scan_windows_above(stale, {}, bounds, uncloaked) == panel::Scan::uncertain;
    return DestroyWindow(window) && passed && unknown_top && ended;
}

// Owns a region the test built until SetWindowRgn takes it. Windows owns a region only after a successful
// call and deletes it with the window, so it is then released and never used again. After a failed call
// it is still the test's own object, and it is deleted here.
class OwnedRegion {
public:
    explicit OwnedRegion(HRGN owned = nullptr) : handle_(owned) {}
    OwnedRegion(const OwnedRegion&) = delete;
    OwnedRegion& operator=(const OwnedRegion&) = delete;
    ~OwnedRegion() { if (handle_) DeleteObject(handle_); }
    HRGN get() const { return handle_; }
    HRGN release() { return std::exchange(handle_, nullptr); }

private:
    HRGN handle_;
};

// A window the test created on its private desktop, destroyed on every path.
class TestWindow {
public:
    explicit TestWindow(HWND created = nullptr) : handle_(created) {}
    TestWindow(const TestWindow&) = delete;
    TestWindow& operator=(const TestWindow&) = delete;
    ~TestWindow() { close(); }
    HWND get() const { return handle_; }
    bool close() {
        const auto owned = std::exchange(handle_, nullptr);
        return owned && DestroyWindow(owned);
    }

private:
    HWND handle_;
};

// A screen rectangle in coordinates relative to the upper-left corner of a window rectangle, the space
// of SetWindowRgn and GetWindowRgn (not the client area).
RECT relative(const RECT& placed, const panel::Rect& screen) {
    return {static_cast<LONG>(screen.left - placed.left), static_cast<LONG>(screen.top - placed.top),
            static_cast<LONG>(screen.right - placed.left), static_cast<LONG>(screen.bottom - placed.top)};
}

// The popup's whole window rectangle minus the three protected areas, which leaves strips around them
// and seams in the gaps between them, plus at most one restored pixel. Nullptr if any GDI call failed;
// every intermediate region is deleted either way.
HRGN surrounding_region(const RECT& placed, const panel::Protected& areas, const panel::Rect* restored) {
    OwnedRegion whole(CreateRectRgn(0, 0, placed.right - placed.left, placed.bottom - placed.top));
    if (!whole.get()) return nullptr;
    for (const auto& area : {areas.text, areas.toggle, areas.stop}) {
        const auto hole = relative(placed, area);
        OwnedRegion cut(CreateRectRgnIndirect(&hole));
        if (!cut.get() || CombineRgn(whole.get(), whole.get(), cut.get(), RGN_DIFF) == ERROR) return nullptr;
    }
    if (restored) {
        const auto dot = relative(placed, *restored);
        OwnedRegion pixel(CreateRectRgnIndirect(&dot));
        if (!pixel.get() || CombineRgn(whole.get(), whole.get(), pixel.get(), RGN_OR) == ERROR) return nullptr;
    }
    return whole.release();
}

// Installs a region the test built and reads it back with GetWindowRgn. The read copy must have the
// same type and equal what was built. Ownership passes to Windows only on success.
bool install(HWND target, OwnedRegion& made) {
    if (!made.get()) return false;
    OwnedRegion built(CreateRectRgn(0, 0, 0, 0));
    const int kind = built.get() ? CombineRgn(built.get(), made.get(), nullptr, RGN_COPY) : ERROR;
    if (kind == ERROR || !SetWindowRgn(target, made.get(), FALSE)) return false;
    made.release();
    OwnedRegion seen(CreateRectRgn(0, 0, 0, 0));
    return seen.get() && GetWindowRgn(target, seen.get()) == kind && EqualRgn(seen.get(), built.get());
}

// The type of the part of `whole` (window-relative) inside one screen rectangle, and its box.
int part_in(HRGN whole, const RECT& placed, const panel::Rect& screen, RECT& box) {
    const auto area = relative(placed, screen);
    OwnedRegion clip(CreateRectRgnIndirect(&area));
    OwnedRegion part(CreateRectRgn(0, 0, 0, 0));
    if (!clip.get() || !part.get()) return ERROR;
    const int kind = CombineRgn(part.get(), whole, clip.get(), RGN_AND);
    return kind != ERROR && GetRgnBox(part.get(), &box) ? kind : ERROR;
}

// Reads the popup's region fresh and checks it in window-relative coordinates: a complex region whose
// box is exactly the window rectangle at (0, 0), which holds both seams in the gaps, and nothing of any
// protected area except the one restored pixel, if any.
bool verify_region(HWND popup, const panel::Protected& areas, const panel::Rect* restored) {
    RECT placed{};
    OwnedRegion seen(CreateRectRgn(0, 0, 0, 0));
    if (!GetWindowRect(popup, &placed) || !seen.get() || GetWindowRgn(popup, seen.get()) != COMPLEXREGION) return false;
    const RECT whole{0, 0, placed.right - placed.left, placed.bottom - placed.top};
    RECT box{};
    if (GetRgnBox(seen.get(), &box) != COMPLEXREGION || !EqualRect(&box, &whole)) return false;
    const auto seam = [&](std::int64_t x, std::int64_t y) {
        return !panel::touches(areas, {x, y, x + 1, y + 1}) &&
            PtInRegion(seen.get(), static_cast<int>(x - placed.left), static_cast<int>(y - placed.top));
    };
    if (!seam(areas.text.right, areas.toggle.top) || !seam(areas.toggle.right, areas.stop.top)) return false;
    for (const auto& area : {areas.text, areas.toggle, areas.stop}) {
        const bool holds = restored && panel::contains(area, *restored);
        RECT part{};
        const int kind = part_in(seen.get(), placed, area, part);
        const RECT expected = holds ? relative(placed, *restored) : RECT{};
        if (kind != (holds ? SIMPLEREGION : NULLREGION) || (holds && !EqualRect(&part, &expected))) return false;
    }
    return true;
}

const char* named(panel::Scan scan) {
    return scan == panel::Scan::clear ? "clear" : scan == panel::Scan::covered ? "covered" : "uncertain";
}

// A real topmost popup above the inert panel whose bounding rectangle, and so the synthetic DWM frame
// read from it, spans the captions, toggle and Stop, while its real window region paints none of them.
// Nothing of it is drawn there, so the scan must be clear. Each region is verified with GetWindowRgn on
// its own. One restored pixel, a disabled or second higher cover and no region at all must still block.
// Only test windows on the private desktop are read; DWM readers are synthetic as in cover_fixture.
// SETUP FAILURE marks a fixture that could not be built, EXPECTED RED the blind spot on unchanged code,
// and GUARD FAILURE a negative that must hold before and after any fix. No case stops another.
bool region_fixture(HINSTANCE instance) {
    bool setup = true;
    bool red = false;
    bool guards = true;
    const auto report = [](const char* kind, const char* layout_name, const char* subject, const char* what) {
        std::fprintf(stderr, "Region fixture %s (%s%s%s): %s.\n", kind, layout_name, *subject ? ", " : "", subject, what);
    };

    // A failed SetWindowRgn leaves the region with the caller, which can and must delete it.
    {
        TestWindow stale(CreateWindowExW(0, test_class, L"Inert region stale", WS_POPUP, 0, 0, 4, 4,
            nullptr, nullptr, instance, nullptr));
        const auto destroyed = stale.get();
        OwnedRegion orphan(CreateRectRgn(0, 0, 2, 2));
        bool kept = false;
        if (destroyed && stale.close() && orphan.get()) {
            // Taken unexpectedly: Windows owns it, so it is never touched again.
            if (SetWindowRgn(destroyed, orphan.get(), FALSE)) orphan.release();
            else kept = DeleteObject(orphan.release()) != FALSE;
        }
        if (!kept) {
            report("SETUP FAILURE", "ownership", "", "a refused SetWindowRgn did not leave a deletable region with the test");
            setup = false;
        }
    }

    Fixture fixture;
    TestWindow host(wp::create_host(instance, test_class, L"Frontera inert region test", true, &fixture));
    const auto window = host.get();
    const auto dpi = window ? GetDpiForWindow(window) : 0u;
    RECT frame{};
    const bool adjusted = dpi && AdjustWindowRectExForDpi(&frame, wp::managed_style, FALSE, wp::managed_ex_style, dpi);
    if (!adjusted || !SetWindowPos(window, nullptr, 0, 0, 0, 0, wp::managed_show_flags) || !IsWindowVisible(window)) {
        report("SETUP FAILURE", "panel", "", "the inert panel could not be shown on the private desktop");
        return false;
    }
    const panel::Insets insets{-frame.left, -frame.top, frame.right, frame.bottom};
    const auto bounds = [](HWND target) -> std::optional<panel::Rect> {
        RECT rect{};
        if (!GetWindowRect(target, &rect)) return std::nullopt;
        return panel::Rect{rect.left, rect.top, rect.right, rect.bottom};
    };
    const auto uncloaked = [](HWND) -> std::optional<bool> { return false; };
    const auto cloaked = [](HWND) -> std::optional<bool> { return true; };
    const auto unread_frame = [](HWND) -> std::optional<panel::Rect> { return std::nullopt; };
    const auto unread_cloak = [](HWND) -> std::optional<bool> { return std::nullopt; };
    const auto place_at = [](HWND target, const panel::Rect& rect) {
        return SetWindowPos(target, nullptr, static_cast<int>(rect.left), static_cast<int>(rect.top),
            static_cast<int>(rect.width()), static_cast<int>(rect.height()), wp::managed_move_flags) != FALSE;
    };
    const auto lift = [](HWND target) {
        return SetWindowPos(target, HWND_TOPMOST, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW) != FALSE && IsWindowVisible(target);
    };
    const panel::Presence intact{true, true, true, true, true, true, true, true, true};
    constexpr DWORD inert = WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;

    for (const bool collapsed : {false, true}) {
        const char* name = collapsed ? "collapsed layout" : "expanded layout";
        const auto setup_failed = [&](const char* what) {
            report("SETUP FAILURE", name, "", what);
            setup = false;
        };
        const auto guard = [&](bool held, const char* subject, const char* what) {
            if (held) return;
            report("GUARD FAILURE", name, subject, what);
            guards = false;
        };
        const auto layout = panel::dock({0, 0, 1600, 900}, dpi, collapsed, insets);
        if (!layout || !place_at(window, layout->window) || bounds(window) != layout->window) {
            setup_failed("the panel could not be placed");
            continue;
        }
        const panel::Protected areas{{layout->title.left, layout->title.top, layout->status.right, layout->status.bottom},
                                     layout->toggle, layout->stop};
        const auto scan = [&](auto frame_of, auto cloak_of) {
            return panel::scan_windows_above(window, areas, frame_of, cloak_of);
        };
        // The host's one recheck, as in cover_fixture: recovers only on a clear scan, and only reads.
        const auto recheck = [&] {
            auto failure = panel::Check::covered;
            const bool recovered = panel::recover(failure, [] { return true; }, [&] {
                const auto found = scan(bounds, uncloaked);
                auto known = intact;
                known.unobscured = found == panel::Scan::clear;
                return panel::classify(*layout, *layout, known, found);
            }, [] { return false; });
            return recovered ? panel::Check::clear : failure;
        };
        // Classifies a real scan with the given center hits and every control in place.
        const auto judged = [&](panel::Scan found, bool stop_hit, bool toggle_hit) {
            auto known = intact;
            known.stop_hit = stop_hit;
            known.toggle_hit = toggle_hit;
            known.unobscured = found == panel::Scan::clear;
            return panel::classify(*layout, *layout, known, found);
        };
        const auto misses = [&](panel::Scan found) {
            return judged(found, false, true) == panel::Check::missed && judged(found, true, false) == panel::Check::missed &&
                judged(found, false, false) == panel::Check::missed && judged(found, true, true) == panel::Check::clear;
        };
        // Nothing but the fixture's own windows may decide any result below.
        const auto alone = scan(bounds, uncloaked);
        if (alone != panel::Scan::clear) {
            setup_failed("the panel was not clear before the popup was shown");
            continue;
        }
        guard(misses(alone), "no popup", "a center miss with a clear scan was not a miss");

        const auto top = std::min({areas.text.top, areas.toggle.top, areas.stop.top}) - 8;
        const auto bottom = std::max({areas.text.bottom, areas.toggle.bottom, areas.stop.bottom}) + 8;
        const panel::Rect span{areas.text.left - 8, top, areas.stop.right + 8, bottom};
        // WS_BORDER puts the client origin inside the window, so window- and client-relative differ.
        TestWindow popup(CreateWindowExW(inert, test_class, L"Inert region popup", WS_POPUP | WS_BORDER,
            static_cast<int>(span.left), static_cast<int>(span.top), static_cast<int>(span.width()),
            static_cast<int>(span.height()), nullptr, nullptr, instance, nullptr));
        RECT placed{};
        POINT origin{};
        const bool spanning = popup.get() && GetWindowRect(popup.get(), &placed) && bounds(popup.get()) == span &&
            ClientToScreen(popup.get(), &origin) && (origin.x != placed.left || origin.y != placed.top) &&
            panel::contains(span, areas.text) && panel::contains(span, areas.toggle) && panel::contains(span, areas.stop);
        if (!spanning) {
            setup_failed("the popup could not be created with bounds across captions, toggle and Stop");
            continue;
        }
        const auto surround = [&](const panel::Rect* restored) {
            OwnedRegion made(surrounding_region(placed, areas, restored));
            return install(popup.get(), made) && verify_region(popup.get(), areas, restored);
        };
        if (!surround(nullptr)) {
            setup_failed("the surrounding COMPLEXREGION was not installed and read back disjoint from all three areas");
            continue;
        }
        if (!lift(popup.get())) {
            setup_failed("the regioned popup could not be shown");
            continue;
        }
        const auto before = scene(window, popup.get());
        if (!cover_above(before, window, popup.get()) || !EqualRect(&before.cover, &placed) ||
            !verify_region(popup.get(), areas, nullptr)) {
            setup_failed("the shown popup was not above the panel with its verified region");
            continue;
        }

        // The blind spot: the frame overlaps, the painted region does not.
        const auto found = scan(bounds, uncloaked);
        const auto again = recheck();
        if (found != panel::Scan::clear) {
            std::fprintf(stderr, "Region fixture EXPECTED RED (%s): scan_windows_above returned %s, not clear, for a "
                "topmost popup whose verified window region paints none of captions, toggle and Stop.\n", name, named(found));
            red = true;
        } else {
            guard(misses(found), "regioned popup", "a center miss with a clear scan was not a miss");
        }
        if (again != panel::Check::clear) {
            std::fprintf(stderr, "Region fixture EXPECTED RED (%s): the one recheck did not recover beside that popup.\n", name);
            red = true;
        }
        guard(scene(window, popup.get()) == before && verify_region(popup.get(), areas, nullptr), "regioned popup",
            "scans changed a rectangle, the z-order, activation, focus or the region");

        // A scan through synthetic DWM readers that count what they are asked: the expected result, with
        // exactly that many frame and cloaking reads.
        const auto counted_scan = [&](panel::Scan expected, unsigned frame_reads, unsigned cloak_reads) {
            unsigned frames_read = 0;
            unsigned cloaks_read = 0;
            const auto result = scan(
                [&](HWND target) {
                    ++frames_read;
                    return bounds(target);
                },
                [&](HWND) -> std::optional<bool> {
                    ++cloaks_read;
                    return false;
                });
            return result == expected && frames_read == frame_reads && cloaks_read == cloak_reads;
        };

        // GREEN guards. The region refines only this definite cover, through the scanner's own DWM readers,
        // and only an unchanged, fully known proof clears it. Each case changes only the fixture's own popup
        // or a twin of it, never another window, and the popup is put back at `span` with its region.
        {
            // Readers whose second call for the popup, made between its two region reads, answers `later`.
            const auto frame_then = [bounds](std::optional<panel::Rect> later) {
                return [bounds, later, calls = 0u](HWND target) mutable {
                    return ++calls == 1u ? bounds(target) : later;
                };
            };
            const auto cloak_then = [](std::optional<bool> later) {
                return [later, calls = 0u](HWND) mutable { return ++calls == 1u ? std::optional<bool>{false} : later; };
            };
            // A frame reader that answers truthfully, and on call `when` then runs `action` on the popup.
            const auto frame_on = [bounds](unsigned when, auto action) {
                return [bounds, when, action, calls = 0u](HWND target) mutable {
                    const auto seen = bounds(target);
                    if (++calls == when) action();
                    return seen;
                };
            };
            const auto moved_to = [&](const panel::Rect& where) {
                return place_at(popup.get(), where) && GetWindowRect(popup.get(), &placed) && bounds(popup.get()) == where &&
                    surround(nullptr);
            };
            // Moves keep the z-order, so the popup is never raised again here.
            const auto put_back = [&] { return moved_to(span); };
            const auto install_local = [&](const RECT& local) {
                OwnedRegion made(CreateRectRgnIndirect(&local));
                return install(popup.get(), made);
            };
            const LONG width = placed.right - placed.left;
            const LONG height = placed.bottom - placed.top;
            constexpr auto covered = panel::Scan::covered;

            guard(counted_scan(panel::Scan::clear, 2, 2), "regioned popup",
                "the proven popup was not asked exactly once more for its frame and cloaking");
            guard(scan(unread_frame, uncloaked) == panel::Scan::uncertain &&
                scan(bounds, unread_cloak) == panel::Scan::uncertain, "regioned popup",
                "a disjoint region cleared an unread frame or cloaking");
            guard(scan(bounds, cloaked) == panel::Scan::clear, "regioned popup", "the cloaked popup was not clear");

            // A second DWM read that is unread or different keeps the cover.
            panel::Rect shifted = span;
            ++shifted.left;
            ++shifted.right;
            guard(scan(frame_then(std::nullopt), uncloaked) == covered && scan(frame_then(shifted), uncloaked) == covered,
                "second frame", "an unread or different second frame did not keep the cover");
            guard(scan(bounds, cloak_then(std::nullopt)) == covered && scan(bounds, cloak_then(true)) == covered,
                "second cloaking", "an unread or cloaked second cloaking read did not keep the cover");

            // The popup moves by one pixel before the region reads, or between them.
            for (const unsigned when : {1u, 2u}) {
                bool nudged = false;
                const auto found_moving = scan(frame_on(when, [&] { nudged = place_at(popup.get(), shifted); }), uncloaked);
                if (!nudged) setup_failed("the popup could not be moved inside a frame read");
                else guard(found_moving == covered, when == 1u ? "moved before" : "moved between", "a moving popup did not keep the cover");
                if (!put_back()) setup_failed("the moved popup could not be put back");
            }

            // The region changes between its two reads to another disjoint region with an identical box. Once
            // stable, that region alone is proven again.
            bool notched = false;
            const auto notch = [&] {
                OwnedRegion made(surrounding_region(placed, areas, nullptr));
                OwnedRegion hole(CreateRectRgn(1, 1, 2, 2));
                RECT box{};
                const RECT whole{0, 0, width, height};
                notched = made.get() && hole.get() && CombineRgn(made.get(), made.get(), hole.get(), RGN_DIFF) == COMPLEXREGION &&
                    GetRgnBox(made.get(), &box) == COMPLEXREGION && EqualRect(&box, &whole) && install(popup.get(), made);
            };
            const auto found_notched = scan(frame_on(2u, notch), uncloaked);
            if (!notched) {
                setup_failed("the notched region with the same box could not be installed between the region reads");
            } else {
                guard(found_notched == covered, "changed region", "a region that changed between its reads did not keep the cover");
                guard(scan(bounds, uncloaked) == panel::Scan::clear, "changed region", "the stable notched region was not proven");
            }

            // An empty region, and regions whose box leaves the window, are unsupported.
            struct Unsupported { RECT local; const char* label; };
            const Unsupported unsupported[]{{{0, 0, 0, 0}, "empty region"}, {{-4, -4, 3, 3}, "region across the corner"},
                                            {{width + 2, height + 2, width + 9, height + 9}, "region outside"}};
            for (const auto& shape : unsupported) {
                if (!install_local(shape.local)) setup_failed("an unsupported region could not be installed");
                else guard(scan(bounds, uncloaked) == covered && recheck() == panel::Check::covered, shape.label,
                    "an empty or out-of-window region did not keep the cover");
            }
            if (!put_back()) setup_failed("the popup's region could not be restored");

            // This thread outside per-monitor v2 awareness proves nothing.
            const auto previous = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE);
            const auto found_v1 = previous ? scan(bounds, uncloaked) : panel::Scan::clear;
            if (!previous || !SetThreadDpiAwarenessContext(previous)) setup_failed("the thread's DPI awareness could not be switched");
            else guard(found_v1 == covered, "per-monitor v1 caller", "a caller outside per-monitor v2 proved a region");

            // Twins of the popup, verified the same way. A per-monitor v2 twin is proven like the popup, then
            // kept covered once mirrored. A per-monitor v1 twin is never proven.
            const auto twin = [&](DPI_AWARENESS_CONTEXT context) -> HWND {
                const auto prior = SetThreadDpiAwarenessContext(context);
                if (!prior) return nullptr;
                const auto made = CreateWindowExW(inert, test_class, L"Inert region twin", WS_POPUP | WS_BORDER,
                    static_cast<int>(span.left), static_cast<int>(span.top), static_cast<int>(span.width()),
                    static_cast<int>(span.height()), nullptr, nullptr, instance, nullptr);
                const bool restored = SetThreadDpiAwarenessContext(prior) != nullptr;
                if (!restored && made) DestroyWindow(made);
                return restored ? made : nullptr;
            };
            const auto regioned = [&](HWND target) {
                RECT twin_rect{};
                if (!target || !GetWindowRect(target, &twin_rect) || bounds(target) != span) return false;
                OwnedRegion made(surrounding_region(twin_rect, areas, nullptr));
                return install(target, made) && verify_region(target, areas, nullptr) && lift(target);
            };
            {
                TestWindow aware(twin(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
                if (!regioned(aware.get())) {
                    setup_failed("the per-monitor v2 twin could not be built");
                } else {
                    const auto pinned_twin = scene(window, aware.get());
                    guard(cover_above(pinned_twin, window, aware.get()) && scan(bounds, uncloaked) == panel::Scan::clear &&
                        scene(window, aware.get()) == pinned_twin, "v2 twin",
                        "two proven popups were not clear, or the scan changed a rectangle, the z-order, activation or focus");
                    const auto style = GetWindowLongPtrW(aware.get(), GWL_EXSTYLE);
                    SetWindowLongPtrW(aware.get(), GWL_EXSTYLE, style | WS_EX_LAYOUTRTL);
                    if ((GetWindowLongPtrW(aware.get(), GWL_EXSTYLE) & WS_EX_LAYOUTRTL) == 0) setup_failed("the twin could not be mirrored");
                    else guard(scan(bounds, uncloaked) == covered, "mirrored twin", "a mirrored window proved a region");
                }
                if (!aware.close()) setup_failed("the per-monitor v2 twin could not be destroyed");
            }
            {
                TestWindow unaware(twin(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE));
                if (!regioned(unaware.get())) setup_failed("the per-monitor v1 twin could not be built");
                else guard(scan(bounds, uncloaked) == covered, "v1 twin", "a per-monitor v1 window proved a region");
                if (!unaware.close()) setup_failed("the per-monitor v1 twin could not be destroyed");
            }

            // A popup clipped at the middle of the captions, and one starting at negative screen coordinates:
            // window coordinates start at its rectangle, and one pixel at the clipped edge still blocks.
            const auto middle = frontera::indicator::center(areas.text);
            struct Placement { panel::Rect at; const char* label; };
            const Placement placements[]{{{middle.x, span.top, span.right, span.bottom}, "clipped popup"},
                                         {{-37, -23, span.right, span.bottom}, "negative popup"}};
            for (const auto& placement : placements) {
                if (!moved_to(placement.at) || !verify_region(popup.get(), areas, nullptr)) {
                    setup_failed("the popup could not be placed with its verified region");
                    continue;
                }
                guard(counted_scan(panel::Scan::clear, 2, 2) && recheck() == panel::Check::clear, placement.label,
                    "a disjoint region was not proven");
                const auto edge = std::max(placement.at.left, areas.text.left);
                const panel::Rect dot{edge, areas.text.top, edge + 1, areas.text.top + 1};
                if (!surround(&dot)) setup_failed("the edge pixel could not be installed");
                else guard(scan(bounds, uncloaked) == covered && recheck() == panel::Check::covered, placement.label,
                    "one pixel at the clipped edge did not block");
            }
            if (!put_back() || !verify_region(popup.get(), areas, nullptr)) {
                setup_failed("the popup could not be put back after the green guards");
                continue;
            }
            // Twins came and went, so only rectangles, activation, focus and the popup above the panel compare.
            const auto after = scene(window, popup.get());
            guard(scan(bounds, uncloaked) == panel::Scan::clear && cover_above(after, window, popup.get()) &&
                EqualRect(&after.panel, &before.panel) && EqualRect(&after.cover, &before.cover) &&
                after.active == before.active && after.focus == before.focus, "regioned popup",
                "the green guards did not leave the popup and panel as they were");
        }

        // One restored pixel of any protected area blocks again, also from a disabled cover.
        struct Restore { panel::Rect area; const char* label; };
        const Restore restores[]{{areas.text, "captions pixel"}, {areas.toggle, "toggle pixel"}, {areas.stop, "Stop pixel"}};
        for (const auto& restore : restores) {
            const auto middle = frontera::indicator::center(restore.area);
            const panel::Rect pixel{middle.x, middle.y, middle.x + 1, middle.y + 1};
            if (!surround(&pixel)) {
                report("SETUP FAILURE", name, restore.label, "the one-pixel region was not installed and verified");
                setup = false;
                continue;
            }
            const auto pinned = scene(window, popup.get());
            guard(cover_above(pinned, window, popup.get()) && scan(bounds, uncloaked) == panel::Scan::covered &&
                recheck() == panel::Check::covered, restore.label, "one restored pixel did not block");
            guard(counted_scan(panel::Scan::covered, 1, 1), restore.label,
                "a region holding a protected pixel was asked about DWM again");
            EnableWindow(popup.get(), FALSE);
            guard(!IsWindowEnabled(popup.get()) && scan(bounds, uncloaked) == panel::Scan::covered &&
                recheck() == panel::Check::covered, restore.label, "the disabled cover did not block");
            EnableWindow(popup.get(), TRUE);
            guard(scan(unread_frame, uncloaked) == panel::Scan::uncertain &&
                scan(bounds, unread_cloak) == panel::Scan::uncertain, restore.label, "an unknown frame or cloak was not uncertain");
            guard(scan(bounds, cloaked) == panel::Scan::clear, restore.label, "the cloaked cover was not clear");
            guard(IsWindowEnabled(popup.get()) && scene(window, popup.get()) == pinned &&
                verify_region(popup.get(), areas, &pixel), restore.label,
                "scans changed a rectangle, the z-order, activation, focus or the region");
        }

        // A second, independently higher real cover decides covered above the regioned popup.
        if (!surround(nullptr)) {
            setup_failed("the surrounding region could not be restored for the second cover");
            continue;
        }
        const auto& button = areas.stop;
        TestWindow second(CreateWindowExW(inert, test_class, L"Inert second cover", WS_POPUP,
            static_cast<int>(button.right - 1), static_cast<int>(button.bottom - 1), 31, 31, nullptr, nullptr, instance, nullptr));
        RECT second_rect{};
        const auto order = second.get() && lift(second.get()) && GetWindowRect(second.get(), &second_rect) ?
            z_order(window) : std::vector<HWND>{};
        const auto at = [&](HWND target) { return std::find(order.begin(), order.end(), target) - order.begin(); };
        const auto last = static_cast<std::ptrdiff_t>(order.size()) - 1;
        if (order.empty() || order.back() != window || at(second.get()) >= at(popup.get()) || at(popup.get()) >= last) {
            setup_failed("the second cover was not above the regioned popup above the panel");
            continue;
        }
        const auto stacked = scene(window, popup.get());
        guard(scan(bounds, uncloaked) == panel::Scan::covered && recheck() == panel::Check::covered, "second cover",
            "a higher real cover above the regioned popup did not decide covered");
        RECT second_after{};
        guard(scene(window, popup.get()) == stacked && GetWindowRect(second.get(), &second_after) &&
            EqualRect(&second_rect, &second_after) && verify_region(popup.get(), areas, nullptr), "second cover",
            "scans changed a rectangle, the z-order, activation, focus or the region");
        if (!second.close()) setup_failed("the second cover could not be destroyed");

        // The same overlapping popup without any region stays covered.
        OwnedRegion none(CreateRectRgn(0, 0, 0, 0));
        if (!SetWindowRgn(popup.get(), nullptr, FALSE) || !none.get() || GetWindowRgn(popup.get(), none.get()) != ERROR) {
            setup_failed("the popup's region could not be removed");
            continue;
        }
        const auto plain = scene(window, popup.get());
        guard(scan(bounds, uncloaked) == panel::Scan::covered && recheck() == panel::Check::covered, "no region",
            "an overlapping popup without a region did not block");
        guard(counted_scan(panel::Scan::covered, 1, 1), "no region",
            "a popup without a region was asked about DWM again");
        guard(scan(unread_frame, uncloaked) == panel::Scan::uncertain &&
            scan(bounds, unread_cloak) == panel::Scan::uncertain && scan(bounds, cloaked) == panel::Scan::clear, "no region",
            "an unknown frame or cloak was not uncertain, or the cloaked popup was not clear");
        guard(cover_above(plain, window, popup.get()) && scene(window, popup.get()) == plain, "no region",
            "scans changed a rectangle, the z-order, activation or focus");

        const bool closed = popup.close();
        guard(closed && scan(bounds, uncloaked) == panel::Scan::clear, "", "the panel was not clear after the popup closed");
        guard(counted_scan(panel::Scan::clear, 0, 0), "",
            "a clear panel without any window above was asked about DWM");
        guard(IsWindowVisible(window) && !IsIconic(window) && fixture.activations == 0 && fixture.hidden == 0 &&
            fixture.iconic == 0 && wp::panel_identity(window, test_class, &fixture), "",
            "the panel was activated, hidden, minimized or lost its identity");
    }
    if (!host.close()) {
        report("SETUP FAILURE", "panel", "", "the inert panel could not be destroyed");
        setup = false;
    }
    if (red && setup && guards)
        std::fputs("Region fixture: the expected RED reproduced; every region setup and every guard held.\n", stderr);
    return setup && guards && !red;
}

struct Observed {
    std::uint64_t cause = 0;
    std::uint64_t tick = 0;
    bool operator==(const Observed&) const = default;
};

// What a later observer does: find the panel by its class and only read two properties.
// It runs on its own thread and sends no message to the panel.
Observed observe(HDESK desktop) {
    Observed seen;
    std::thread observer([&] {
        if (!SetThreadDesktop(desktop)) return;
        const auto window = FindWindowExW(nullptr, nullptr, test_class, nullptr);
        if (!window) return;
        seen.cause = reinterpret_cast<std::uintptr_t>(GetPropW(window, managed::stop_cause_property));
        seen.tick = reinterpret_cast<std::uintptr_t>(GetPropW(window, managed::stop_tick_property));
    });
    observer.join();
    return seen;
}

bool first_cause_observed(HINSTANCE instance, HDESK desktop, StopCause expected) {
    Fixture fixture;
    const auto window = wp::create_host(instance, test_class, L"Frontera inert observer test", true, &fixture);
    if (!window) return false;
    fixture.stop = CreateWindowExW(0, L"BUTTON", L"Stop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 1, 1,
        window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(102)), instance, nullptr);
    const bool ready = fixture.stop && SetWindowPos(window, nullptr, 0, 0, 0, 0, wp::managed_show_flags) &&
        observe(desktop) == Observed{};
    const auto click = [&] {
        SendMessageW(window, WM_COMMAND, MAKEWPARAM(102, BN_CLICKED), reinterpret_cast<LPARAM>(fixture.stop));
    };
    const auto hide = [&] { ShowWindow(window, SW_HIDE); };

    const bool local = expected == StopCause::local_stop;
    const auto before = GetTickCount64();
    if (local) click();
    else hide();
    const auto first = observe(desktop);
    const auto after = GetTickCount64();
    const bool recorded = first.cause == static_cast<std::uint64_t>(expected) &&
        first.tick >= before && first.tick <= after;

    // A later hide, a late or repeated Stop and a real delay cannot change either value.
    Sleep(50);
    if (local) hide();
    click();
    click();
    const bool kept = fixture.hidden == 1 && fixture.stops == (local ? 3u : 2u) && observe(desktop) == first;
    const bool intent = fixture.first.cause() == expected &&
        managed::sends_local_stop_intent(expected, true) == local;
    const bool destroyed = DestroyWindow(window) && fixture.withdrawn && observe(desktop) == Observed{};
    return ready && recorded && kept && intent && destroyed;
}

// The tick, then the cause, is refused once. The panel then either recovers on a later timer
// message or is destroyed while the cause is still refused. No real timer or input is used.
bool failed_publication_observed(HINSTANCE instance, HDESK desktop, bool recovers) {
    Fixture fixture;
    fixture.refused_ticks = 1;
    fixture.refused_causes = recovers ? 1u : 1'000u;
    const auto window = wp::create_host(instance, test_class, L"Frontera inert publication test", true, &fixture);
    if (!window) return false;
    fixture.stop = CreateWindowExW(0, L"BUTTON", L"Stop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 1, 1,
        window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(102)), instance, nullptr);
    const bool ready = fixture.stop && SetWindowPos(window, nullptr, 0, 0, 0, 0, wp::managed_show_flags);
    const auto tick = [&] { SendMessageW(window, WM_TIMER, 1, 0); };

    tick();
    const bool quiet = fixture.writes == 0;
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(102, BN_CLICKED), reinterpret_cast<LPARAM>(fixture.stop));
    const auto at = fixture.first.at();
    const bool absent = fixture.first.cause() == StopCause::local_stop && fixture.writes == 1 && observe(desktop) == Observed{};

    // Only the live panel that this owner created can receive the pair.
    managed::StopPublication foreign;
    const bool refused = !panel::publish_stop(window, test_class, nullptr, fixture.first, foreign) &&
        !panel::publish_stop(window, L"Other", &fixture, fixture.first, foreign) && observe(desktop) == Observed{};
    tick();
    const Observed partial{0, at};
    const bool uncommitted = fixture.writes == 3 && observe(desktop) == partial;

    ShowWindow(window, SW_HIDE);
    bool settled = fixture.hidden == 1;
    if (recovers) {
        const Observed pair{static_cast<std::uint64_t>(StopCause::local_stop), at};
        tick();
        settled = settled && fixture.writes == 5 && observe(desktop) == pair;
        tick();
        settled = settled && fixture.writes == 5 && observe(desktop) == pair;
    } else {
        constexpr auto limit = managed::StopPublication::attempt_limit;
        for (unsigned index = 0; index < 2 * limit; ++index) tick();
        settled = settled && fixture.writes == 2 * limit - 1 && observe(desktop) == partial;
    }
    const bool destroyed = DestroyWindow(window) && fixture.withdrawn && observe(desktop) == Observed{} &&
        !panel::publish_stop(window, test_class, &fixture, fixture.first, foreign);
    return ready && quiet && absent && refused && uncommitted && settled && destroyed;
}

} // namespace

int main() {
    wchar_t name[64]{};
    swprintf_s(name, L"FronteraInertPanel-%lu", GetCurrentProcessId());
    const auto desktop = CreateDesktopW(name, nullptr, nullptr, 0,
        DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS, nullptr);
    if (!desktop) {
        std::fputs("Could not create the isolated test desktop.\n", stderr);
        return EXIT_FAILURE;
    }
    bool passed = false;
    std::thread window_thread([&] {
        if (!SetThreadDesktop(desktop)) return;
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSW window{};
        window.lpfnWndProc = proc;
        window.hInstance = instance;
        window.lpszClassName = test_class;
        if (!RegisterClassW(&window)) return;
        const bool prior = staff_hit_transition() && hidden_attended(instance) && managed_fixture(instance) &&
            cover_fixture(instance) &&
            first_cause_observed(instance, desktop, StopCause::local_stop) &&
            first_cause_observed(instance, desktop, StopCause::indicator_hidden) &&
            failed_publication_observed(instance, desktop, true) &&
            failed_publication_observed(instance, desktop, false);
        // Runs regardless, so its own result is always reported.
        const bool regions = region_fixture(instance);
        if (prior && !regions)
            std::fputs("Every prior isolated panel fixture passed; only the window-region fixture failed.\n", stderr);
        passed = prior && regions;
        UnregisterClassW(test_class, instance);
    });
    window_thread.join();
    if (!CloseDesktop(desktop) || !passed) {
        std::fputs("Frontera isolated Win32 panel fixture failed.\n", stderr);
        return EXIT_FAILURE;
    }
    std::puts("GDI text fit passed all 80 live-stage, panel-size and DPI combinations.");
    std::puts("GDI no-sharing and Pause caption fit passed at all eight DPIs.");
    std::puts("Staff hit transition, cancellation, one fresh inspection and persistent failure checks passed.");
    std::puts("Isolated Win32 panel identity, placement, focus, collapse, restore, Stop, hide and minimize passed.");
    std::puts("Isolated scan of partial, caption, toggle and disabled covers, hidden and adjacent windows, unread DWM "
              "state, a panel without a known top and a stale step passed. The one recheck left persistent covers above "
              "the panel with unchanged position, z-order, activation and focus, and DWM was asked only about overlaps.");
    std::puts("A read-only observer saw one unchanged first cause and time for a native Stop and for a hidden panel.");
    std::puts("A refused property write recovered to the same first pair, or stayed uncommitted until the panel closed.");
    std::puts("In both layouts a topmost popup spanning captions, toggle and Stop, with a verified window region painting "
              "none of them, scanned clear. One restored pixel, a disabled or second higher cover and no region still "
              "blocked, unread DWM state stayed uncertain, cloaking clear and a center miss a miss, with unchanged "
              "position, z-order, activation and focus.");
    std::puts("The region proof asked DWM again only for a disjoint candidate. Unread or changed second frame or "
              "cloaking, a move, a region changed with the same box, empty or out-of-window regions, a mirrored "
              "or per-monitor v1 window and a per-monitor v1 caller all kept the cover; clipped and negative "
              "placements were proven, and one pixel at the clipped edge still blocked.");
    return EXIT_SUCCESS;
}
