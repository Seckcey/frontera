#include "managed_panel_win32.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <thread>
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
    const auto small = panel::dock(work, dpi, fixture.collapsed, insets);
    const bool collapses = fixture.collapsed && small && place(*small) && !IsIconic(window) &&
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
        passed = hidden_attended(instance) && managed_fixture(instance) && cover_fixture(instance) &&
            first_cause_observed(instance, desktop, StopCause::local_stop) &&
            first_cause_observed(instance, desktop, StopCause::indicator_hidden) &&
            failed_publication_observed(instance, desktop, true) &&
            failed_publication_observed(instance, desktop, false);
        UnregisterClassW(test_class, instance);
    });
    window_thread.join();
    if (!CloseDesktop(desktop) || !passed) {
        std::fputs("Frontera isolated Win32 panel fixture failed.\n", stderr);
        return EXIT_FAILURE;
    }
    std::puts("GDI text fit passed all 80 live-stage, panel-size and DPI combinations.");
    std::puts("Isolated Win32 panel identity, placement, focus, collapse, restore, Stop, hide and minimize passed.");
    std::puts("Isolated scan of partial, caption, toggle and disabled covers, hidden and adjacent windows, unread DWM "
              "state, a panel without a known top and a stale step passed. The one recheck left persistent covers above "
              "the panel with unchanged position, z-order, activation and focus, and DWM was asked only about overlaps.");
    std::puts("A read-only observer saw one unchanged first cause and time for a native Stop and for a hidden panel.");
    std::puts("A refused property write recovered to the same first pair, or stayed uncommitted until the panel closed.");
    return EXIT_SUCCESS;
}
