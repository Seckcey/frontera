#include "capture_state.hpp"
#include "protocol.hpp"
#include "indicator.hpp"
#include "managed_host.hpp"
#include "managed_panel.hpp"
#include "managed_stop.hpp"

#include <algorithm>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {

using namespace frontera;

void expect(bool condition, const char* failure) {
    if (condition) return;
    std::cerr << failure << '\n';
    std::exit(1);
}

void protocol() {
    expect(parse_packet(L"consent")->type == PacketType::consent, "native consent packet");
    expect(parse_packet(L"lease 4294967295 60000")->first == 4294967295u, "maximum lease sequence");
    expect(parse_packet(L"move 0 65535")->second == 65535, "coordinate endpoints");
    expect(parse_packet(L"button 2 1")->first == 2, "right button");
    expect(parse_packet(L"key 65 1")->first == 65, "letter key");
    expect(parse_packet(L"wheel -480")->wheel == -480, "negative wheel bound");
    expect(parse_packet(L"wheel 480")->wheel == 480, "positive wheel bound");
    expect(parse_packet(L"wheel -120")->wheel == -120, "single wheel notch");
    expect(parse_packet(L"frame")->type == PacketType::frame, "frame demand");
    expect(parse_packet(L"release")->type == PacketType::release, "release packet");
    expect(parse_packet(L"stop")->type == PacketType::stop, "stop packet");

    for (const auto* packet : {L"", L"consent ", L"CONSENT", L" lease 1 10", L"lease 1\t10",
                              L"lease  1 10", L"lease 1 10\n", L"lease 1 10 extra", L"lease 01 10",
                              L"lease 1 0", L"lease 0 20", L"lease 1 60001", L"lease 4294967296 1",
                              L"move -1 0", L"move 0 65536", L"move 1 2 3", L"button 3 1", L"button 1 2",
                              L"key 91 1", L"key 44 1", L"key 0 1", L"key 999 1", L"key 65 2", L"key 65 -1",
                              L"key 9 1", L"key 17 1", L"key 18 1", L"key 27 1", L"key 112 1", L"key 226 1",
                              L"wheel -0", L"wheel +120", L"wheel 4800", L"wheel --120", L"wheel １２0",
                              L"wheel 600", L"wheel -600", L"wheel 121", L"wheel -479", L"wheel 1",
                              L"wheel 1234567890123456789012345678901234567890", L"release all", L"frame 1"}) {
        expect(!parse_packet(packet), "malformed or out-of-range packet accepted");
    }
    expect(!parse_packet(std::wstring_view(L"stop\0frame", 10)), "NUL accepted");

    for (unsigned key = 0; key <= 255; ++key) {
        constexpr auto browser_keys = std::array{8u, 13u, 16u, 32u, 35u, 36u, 37u, 38u, 39u, 40u, 46u,
                                                  186u, 187u, 188u, 189u, 190u, 191u, 192u, 219u, 220u, 221u, 222u};
        bool expected = (key >= 48 && key <= 57) || (key >= 65 && key <= 90) || (key >= 96 && key <= 111);
        for (const auto allowed : browser_keys) if (key == allowed) expected = true;
        expect(allows_key(key) == expected, "native keyboard contract differs from the browser");
    }
}

void lifecycle() {
    Session session;
    expect(!session.lease(1, 20, 100), "lease before local consent");
    expect(!session.approve(100), "approval without a local prompt");
    expect(session.request(100) && !session.request(101), "only one local prompt");
    expect(!session.active(101) && !session.lease(1, 20, 101), "prompt alone grants no capability");
    expect(session.approve(105) && !session.active(105), "both native approval and a lease required");
    expect(!session.lease(5, 0, 106) && !session.lease(5, 60001, 106), "invalid ttl");
    expect(session.lease(5, 20, 106) && session.active(106), "first valid lease activates session");
    expect(!session.lease(5, 40, 118) && !session.lease(4, 40, 118), "replays and older leases rejected");
    expect(session.deadline() == 126, "replays do not extend deadline");
    expect(session.lease(6, 20, 125) && session.deadline() == 145, "valid renewal before deadline");
    expect(!session.lease(7, 20, 145) && !session.active(145), "expired lease cannot be renewed");
    expect(!session.request(146) && !session.approve(146), "expired session cannot reopen");

    Session denied;
    expect(denied.request(1), "prompt for decline");
    denied.stop();
    expect(!denied.approve(2) && !denied.lease(1, 50, 2) && !denied.request(3), "decline cannot be reversed");

    Session authorized;
    expect(authorized.request(10) && authorized.approve(11), "fresh approval");
    expect(!authorized.lease(1, 100, 11 + consent_timeout_ms), "authorization expires before lease");

    Session unanswered;
    expect(unanswered.request(10) && !unanswered.approve(10 + consent_timeout_ms), "expired dialog cannot grant");
}

void coordinates() {
    expect(primary_pixel(0, 1920) == 0 && primary_pixel(65535, 1920) == 1919, "primary corners");
    expect(primary_pixel(32768, 1920) == 960 && primary_pixel(65535, 1) == 0, "primary scale");
    expect(absolute_pixel(0, 65536) == 0 && absolute_pixel(65535, 65536) == 65535, "virtual endpoints");
    expect(absolute_pixel(1920, 3840) == 32776, "primary on right of virtual display");
    for (std::uint32_t pixel : {0, 100, 1919, 1920, 3839}) {
        const auto absolute = absolute_pixel(pixel, 3840);
        expect((std::uint64_t{absolute} * 3840) / 65536 == pixel, "pixel bin midpoint");
    }
    expect(source_pixel(Rotation::normal, 4, 2, 5, 3) == std::array<std::uint32_t, 2>{4, 2}, "upright texture");
    expect(source_pixel(Rotation::clockwise, 4, 2, 5, 3) == std::array<std::uint32_t, 2>{2, 0}, "clockwise texture");
    expect(source_pixel(Rotation::reversed, 4, 2, 5, 3) == std::array<std::uint32_t, 2>{0, 0}, "inverted texture");
    expect(source_pixel(Rotation::counterclockwise, 4, 2, 5, 3) == std::array<std::uint32_t, 2>{0, 4}, "counterclockwise texture");
}

void indicator_geometry() {
    using namespace frontera::indicator;
    constexpr Presence visible{true, true, true, true, true, true};
    constexpr Geometry ordinary{
        {0, 0, 1920, 1040}, {1500, 0, 1920, 56}, {1501, 1, 1919, 55},
        {1509, 9, 1834, 47}, {1843, 9, 1911, 47}, 96, 315, 32
    };
    expect(usable(ordinary, visible), "visible attended indicator with working local Stop");
    constexpr Geometry high_dpi{
        {-1920, -100, 0, 920}, {-630, -100, 0, -16}, {-628, -98, -2, -18},
        {-616, -86, -128, -29}, {-116, -86, -14, -29}, 144, 477, 50
    };
    expect(usable(high_dpi, visible), "scaled indicator in a work area with negative coordinates");
    constexpr auto hit = center(high_dpi.stop);
    expect(hit.x == -65 && hit.y == -58, "button center stays in screen coordinates");
    constexpr Rect main_overlap{-1500, 112, -700, 700};
    expect(!overlaps(main_overlap, high_dpi.stop) && !overlaps(main_overlap, high_dpi.label),
           "a window only over the main host does not cover either control");
    expect(overlaps({-15, -40, -13, -36}, high_dpi.stop), "even a covered Stop edge is detected");
    expect(!overlaps({-14, -86, -2, -29}, high_dpi.stop), "an adjacent window does not cover Stop");

    const struct { bool Presence::* flag; const char* failure; } losses[] = {
        {&Presence::positioned, "failed child positioning must deny sharing"},
        {&Presence::banner, "hidden, foreign or unusable banner must deny sharing"},
        {&Presence::label, "hidden, replaced or disabled label must deny sharing"},
        {&Presence::stop, "hidden, replaced or disabled Stop must deny sharing"},
        {&Presence::center_hit, "Stop must receive a center hit"},
        {&Presence::unobscured, "covered label or Stop must deny sharing"},
    };
    for (const auto& loss : losses) {
        auto invalid = visible;
        invalid.*(loss.flag) = false;
        expect(!usable(ordinary, invalid), loss.failure);
    }
    auto bounds = high_dpi;
    bounds.dpi = 0;
    expect(!usable(bounds, visible), "unknown DPI must deny sharing");
    bounds = high_dpi;
    --bounds.stop.right;
    expect(!usable(bounds, visible), "subminimum Stop width at 150 percent DPI must deny sharing");
    bounds = high_dpi;
    --bounds.stop.bottom;
    expect(!usable(bounds, visible), "subminimum Stop height at 150 percent DPI must deny sharing");
    bounds = high_dpi;
    bounds.label.bottom = bounds.label.top + bounds.label_height - 1;
    expect(!usable(bounds, visible), "a clipped text line must deny sharing");
    bounds = high_dpi;
    bounds.label.right = bounds.stop.left + 1;
    expect(!usable(bounds, visible), "overlapping label and Stop must deny sharing");
    bounds = high_dpi;
    ++bounds.work.top;
    expect(!usable(bounds, visible), "a banner outside the primary work area must deny sharing");
    bounds = high_dpi;
    bounds.stop.right = bounds.client.right + 1;
    expect(!usable(bounds, visible), "a button clipped by the banner client must deny sharing");
}

void managed_host_boundary() {
    using namespace frontera::managed;
    constexpr RoutePins unconfigured{};
    constexpr RoutePins pins{L"https://fixture-device.fixture-tailnet.ts.net:8443", L"100.64.0.11"};
    expect(!unconfigured.configured() && signal_socket(unconfigured).empty(), "no configured route permits managed signaling");
    const auto socket = signal_socket(pins);
    expect(socket == L"wss://fixture-device.fixture-tailnet.ts.net:8443/ws" &&
           permits_signal(socket, socket, true) && !permits_signal(socket, socket, false), "managed socket needs the exact route and handoff");
    for (const auto* other : {L"ws://fixture-device.fixture-tailnet.ts.net:8443/ws",
                             L"wss://fixture-device.fixture-tailnet.ts.net/ws",
                             L"wss://fixture-device.fixture-tailnet.ts.net:8443/ws/",
                             L"wss://fixture-device.fixture-tailnet.ts.net:8443/ws?query",
                             L"wss://fixture-device.fixture-tailnet.ts.net:8443/WS",
                             L"wss://different.fixture-tailnet.ts.net:8443/ws"}) {
        expect(!permits_signal(other, socket, true), "alternate managed socket must be denied");
    }
    expect(std::wstring_view(top_page(true)) == waiting_page && std::wstring_view(top_page(false)) == ui_start_page,
           "managed and attended top pages are separate");
    expect(bundled_url(true, waiting_page) == ui_start_page && bundled_url(true, ui_start_page).empty() &&
           bundled_url(false, waiting_page) == waiting_page, "only the exact managed page maps to the embedded HTML in managed mode");

    for (const auto phase : {Page::loading, Page::waiting, Page::ended}) {
        expect(permits_packet(phase, PacketType::stop) == (phase != Page::ended), "early local Stop is accepted once");
        for (const auto action : {PacketType::consent, PacketType::lease, PacketType::frame, PacketType::move, PacketType::release}) {
            expect(!permits_packet(phase, action), "no authorization or media before ticket or after Stop");
        }
    }
    expect(permits_packet(Page::delivered, PacketType::consent) && permits_packet(Page::delivered, PacketType::stop),
           "ticket opens the existing WebView packet contract");
    Handoff stopped_early;
    stopped_early.stop();
    expect(!stopped_early.begin(Role::staff) && !stopped_early.permits_pulse(std::nullopt), "Stop before readiness cannot later admit");
    for (const auto role : {Role::staff, Role::assigned}) {
        Handoff gate;
        expect(!gate.has_ticket() && gate.permits_pulse(std::nullopt) && !gate.permits_pulse(role), "waiting allows only a ready check");
        const auto other = role == Role::staff ? Role::assigned : Role::staff;
        expect(gate.begin(role) && gate.has_ticket() && gate.permits_pulse(role) && !gate.permits_pulse(other) &&
               !gate.permits_pulse(std::nullopt) && !gate.begin(role), "one Begin and the original role bind the pulses");
        gate.stop();
        expect(!gate.has_ticket() && !gate.permits_pulse(role) && !gate.begin(other), "stopped handoff cannot be renewed");
    }

    std::string session(22, 'A'), key(43, 'A');
    session[1] = key[1] = 'Q';
    const auto tail = std::wstring(session.begin(), session.end()).append(L" ").append(key.begin(), key.end())
        .append(L" https://fixture-device.fixture-tailnet.ts.net:8443 100.64.0.11");
    expect(begin_message(Role::staff, session, key, pins) == L"MANAGED STAFF " + tail &&
           begin_message(Role::assigned, session, key, pins) == L"MANAGED ASSIGNED " + tail,
           "managed handoff has exactly the bound role, media credential and compiled destination");
    key[0] = '\n';
    expect(begin_message(Role::staff, session, key, pins).empty() &&
           begin_message(Role::assigned, session, key, unconfigured).empty(), "invalid credentials and unconfigured route cannot cross bridge");
}

void managed_window_lifetime() {
    using namespace frontera::managed;
    constexpr WindowLifetime request(Opening::request, 3'000);
    constexpr WindowLifetime manual(Opening::manual, 3'000);
    expect(!request.begin_expired(false, 2'999) && !request.begin_expired(false, 17'999) &&
           request.begin_expired(false, 18'000) && request.begin_expired(false, 22'000),
           "request mode has one nonrenewable opening deadline at fifteen seconds");
    expect(!request.begin_expired(true, 80'000) && !manual.begin_expired(false, 80'000),
           "a delivered request and manual waiting keep their existing session lifecycles");
    for (const auto opening : {Opening::manual, Opening::request}) {
        WindowLifetime window(opening, 3'000);
        expect(!window.close_due(20'000) && !window.complete_stop(20'000, false, true) &&
               !window.complete_stop(21'000, true, false) && !window.close_due(40'000),
               "capture and held input must both be settled before the receipt or close countdown");
        expect(window.complete_stop(41'000, true, true) && !window.complete_stop(45'000, true, true),
               "only cleanup completion produces a receipt, including Stop before capture or after a failure");
        expect(!window.close_due(40'999) && !window.close_due(48'999) && window.close_due(49'000) &&
               window.close_due(80'000), "the window closes eight seconds after cleanup and receipt, regardless of later events");
    }
}

void request_presentation() {
    using namespace frontera::managed;
    const auto verify = [] { return true; };
    const auto fail = [] { return false; };
    RequestPresentation panel;
    expect(!panel.may_start() && !panel.update(verify), "managed startup waits for a verified visible panel");
    expect(panel.present(verify) && panel.may_start() && !panel.present(verify), "the panel is presented once");
    expect(panel.update([&] {
        expect(panel.changing() && !panel.may_start() && !panel.update(verify), "reentrant placement cannot admit access");
        return true;
    }) && panel.update(verify) && panel.may_start(), "the same panel is verified after both collapse and restore");
    expect(!panel.update(fail) && !panel.may_start() && !panel.update(verify), "an unusable Stop ends access without a retry");

    RequestPresentation stopped_before_show;
    stopped_before_show.stop();
    expect(!stopped_before_show.present(verify) && !stopped_before_show.may_start(), "Stop before display prevents startup");

    for (const bool first : {true, false}) {
        RequestPresentation stopped_inline;
        if (!first) expect(stopped_inline.present(verify), "show the same panel before updating it");
        const auto stop_while_positioning = [&] {
            expect(stopped_inline.changing() && !stopped_inline.may_start(), "placement guards synchronous callbacks");
            stopped_inline.stop();
            expect(stopped_inline.changing(), "cleanup remains deferred inside the window call");
            return true;
        };
        const bool placed = first ? stopped_inline.present(stop_while_positioning) : stopped_inline.update(stop_while_positioning);
        expect(!placed && !stopped_inline.changing() && !stopped_inline.may_start() && !stopped_inline.update(verify),
               "inline Stop permits terminal cleanup on return and cannot be reversed");
    }
}

void compact_panel() {
    using namespace frontera::managed_panel;
    constexpr Rect work{0, 0, 1920, 1038};
    constexpr Insets frame{1, 1, 1, 1};
    constexpr Presence visible{true, true, true, true, true, true, true, true, true};
    const auto normal = dock(work, 96, false, frame);
    const auto collapsed = dock(work, 96, true, frame);
    expect(normal && collapsed && normal->window.right == work.right - 12 && normal->window.bottom == work.bottom - 12,
           "expanded panel is anchored at the lower right of the primary work area");
    expect(collapsed->window.width() < normal->window.width() && collapsed->window.height() < normal->window.height() &&
           collapsed->window.right == normal->window.right && collapsed->window.bottom == normal->window.bottom,
           "collapse keeps the bottom-right anchor and needs less space");
    for (const auto dpi : {96u, 120u, 144u, 192u, 288u}) {
        const Rect scaled_work{-3440, -300, 0, 1440};
        for (const bool compact : {false, true}) {
            const auto placement = dock(scaled_work, dpi, compact, {2, 2, 2, 2});
            expect(placement && placement->stop.width() >= scale(68, dpi) && placement->stop.height() >= scale(38, dpi) &&
                contains(placement->client, placement->title) && contains(placement->client, placement->status) &&
                !overlaps(placement->title, placement->status) && !overlaps(placement->toggle, placement->stop),
                "both modes keep separate native text and controls plus a DPI-scaled Stop");
            expect(placement->viewport.width() == viewport_width && placement->viewport.height() == viewport_height &&
                !overlaps(placement->viewport, placement->client), "rendering viewport stays nonempty and outside the panel");
        }
    }
    const auto shifted = dock({0, 0, 1710, 1038}, 96, true, frame);
    expect(shifted && shifted->window.right == collapsed->window.right - 210, "verified work-area changes move the same strip");
    expect(!dock(work, 0, false, frame) && !dock({0, 0, 200, 200}, 96, true, frame),
           "unknown DPI or too small a work area cannot clip Stop");
    expect(usable(*collapsed, *collapsed, visible), "collapsed panel is a fully verified sharing indicator");
    expect(!usable(*collapsed, *shifted, visible), "external movement is refused until a verified reposition");
    for (const auto flag : {&Presence::window, &Presence::title, &Presence::status, &Presence::stop, &Presence::toggle,
                           &Presence::viewport, &Presence::stop_hit, &Presence::toggle_hit, &Presence::unobscured}) {
        auto suspect = visible;
        suspect.*flag = false;
        expect(!usable(*collapsed, *collapsed, suspect), "hidden, replaced, covered or unverified controls must lose access");
    }
}

void capture_terminal_causes() {
    CaptureState short_worker(8'000);
    expect(short_worker.reason(7'999) == CaptureEnd::none && short_worker.reason(8'000) == CaptureEnd::deadline &&
           !short_worker.renew(53'000, 8'000), "a worker stops exactly at its existing deadline");
    short_worker.end(short_worker.reason(8'000));
    expect(short_worker.recorded() == CaptureEnd::deadline && !short_worker.renew(53'000, 7'999),
           "a late renewal cannot reactivate a worker that already observed expiry");

    for (const auto first : {CaptureEnd::desktop, CaptureEnd::primary, CaptureEnd::duplication_open,
                             CaptureEnd::duplication_read, CaptureEnd::delivery, CaptureEnd::internal, CaptureEnd::stopped}) {
        CaptureState worker(8'000);
        worker.end(first);
        worker.end(CaptureEnd::stopped);
        worker.end(CaptureEnd::deadline);
        expect(worker.recorded() == first && worker.reason(45'000) == first && !worker.renew(50'000, 200),
               "the first worker outcome survives cleanup, a cleared deadline and renewal");
    }
    CaptureState renewed(8'000);
    expect(renewed.renew(52'999, 7'999) && renewed.reason(8'000) == CaptureEnd::none &&
           renewed.reason(52'999) == CaptureEnd::deadline, "an eligible renewal uses exactly the supplied grant deadline");
}

void managed_stop_contract() {
    using namespace frontera::managed;
    static_assert(static_cast<int>(StopCause::unknown) == 1 && static_cast<int>(StopCause::local_stop) == 10 &&
                  static_cast<int>(StopCause::indicator_hidden) == 20 && static_cast<int>(StopCause::indicator_occluded) == 23 &&
                  static_cast<int>(StopCause::desktop_unavailable) == 30 && static_cast<int>(StopCause::session_locked) == 31 &&
                  static_cast<int>(StopCause::view_hidden) == 40 && static_cast<int>(StopCause::link_ended) == 41 &&
                  static_cast<int>(StopCause::session_expired) == 43 && static_cast<int>(StopCause::handoff_failed) == 44 &&
                  static_cast<int>(StopCause::worker_expired) == 50 && static_cast<int>(StopCause::worker_start) == 57 &&
                  static_cast<int>(StopCause::transport) == 60 && static_cast<int>(StopCause::media) == 61 &&
                  static_cast<int>(StopCause::input) == 62 && static_cast<int>(StopCause::page_stop) == 70,
                  "observer values are a stable contract");
    expect(std::wstring_view(stop_cause_property) == L"Frontera.Managed.StopCause.v1" &&
           std::wstring_view(stop_tick_property) == L"Frontera.Managed.StopTick.v1", "observer property names are fixed");
    std::set<int> values;
    for (const auto cause : stop_causes) {
        const auto value = static_cast<int>(cause);
        expect(value >= 1 && value < 80 && values.insert(value).second && allowlisted(cause),
               "each allowlisted cause is one distinct nonzero numeric value");
    }
    expect(stop_causes.size() == 30 && !allowlisted(static_cast<StopCause>(0)) && !allowlisted(static_cast<StopCause>(11)) &&
           !allowlisted(static_cast<StopCause>(99)), "only listed numbers can be published");

    FirstCause first;
    expect(!first.cause() && first.at() == 0, "no cause before a stop begins");
    expect(first.record(StopCause::local_stop, 41'000) && !first.record(StopCause::indicator_hidden, 41'001) &&
           !first.record(StopCause::page_stop, 41'002) && first.cause() == StopCause::local_stop && first.at() == 41'000,
           "the first cause and its monotonic time are immutable");
    FirstCause stray;
    expect(stray.record(static_cast<StopCause>(99), 0) && stray.cause() == StopCause::unknown && stray.at() == 1,
           "a value outside the allowlist is kept as unknown with a nonzero time");

    expect(capture_cause(CaptureEnd::deadline) == StopCause::worker_expired &&
           capture_cause(CaptureEnd::desktop) == StopCause::capture_desktop &&
           capture_cause(CaptureEnd::primary) == StopCause::capture_display &&
           capture_cause(CaptureEnd::duplication_open) == StopCause::duplication_start &&
           capture_cause(CaptureEnd::duplication_read) == StopCause::duplication_read &&
           capture_cause(CaptureEnd::delivery) == StopCause::worker_delivery &&
           capture_cause(CaptureEnd::internal) == StopCause::worker_stopped &&
           capture_cause(CaptureEnd::stopped) == StopCause::worker_stopped &&
           capture_cause(CaptureEnd::none) == StopCause::worker_stopped, "each capture outcome keeps a distinct worker cause");

    expect(std::wstring_view(local_stop_intent) == L"local-stop" && !parse_packet(local_stop_intent),
           "the local Stop intent is one fixed notice and never a page packet");
    expect(sends_local_stop_intent(StopCause::local_stop, true) && !sends_local_stop_intent(StopCause::local_stop, false),
           "the panel Stop asks for the requested stop only after the ticket was delivered");
    for (const auto cause : stop_causes) {
        if (cause != StopCause::local_stop) {
            expect(!sends_local_stop_intent(cause, true),
                   "hide, occlusion, desktop, expiry, link, transport, worker and page stops are never a local Stop");
        }
    }
}

void inline_placement() {
    using namespace frontera::managed;
    const auto verify = [] { return true; };
    const auto packet = [](const wchar_t* text) { return *parse_packet(text); };
    const auto admit = [&](InlineGate& target, const wchar_t* text) { return target.admit(packet(text), 1'000); };
    RequestPresentation panel;
    InlineGate gate;
    expect(panel.present(verify) && !gate.pending() && !gate.take(false), "nothing is owed before placement");

    expect(panel.update([&] {
        expect(panel.changing() && !panel.may_start() && gate.busy(panel.changing()), "placement keeps the host inactive");
        expect(admit(gate, L"frame") == Inline::defer && admit(gate, L"frame") == Inline::defer,
               "inline frame demands become one deferred answer and are never queued");
        for (const auto* dropped : {L"key 65 1", L"button 0 1", L"move 10 10", L"wheel 120"}) {
            expect(admit(gate, dropped) == Inline::drop, "inline presses and movement are never queued");
        }
        expect(admit(gate, L"key 16 0") == Inline::defer && admit(gate, L"button 0 0") == Inline::defer &&
               admit(gate, L"release") == Inline::defer, "an inline up or release becomes one release of held input");
        expect(admit(gate, L"consent") == Inline::defer, "a verified offer waits for the panel to be verified again");
        expect(admit(gate, L"lease 9 7000") == Inline::defer, "a renewal that the page never repeats is kept");
        expect(admit(gate, L"stop") == Inline::handle, "Stop is always handled inline");
        expect(!gate.take(panel.changing()) && gate.pending(), "nothing drains inside the placement");
        return true;
    }) && !panel.changing() && panel.may_start() && !gate.busy(panel.changing()), "placement returns after inline delivery");

    const auto drained = gate.take(panel.changing());
    expect(drained && drained->release && drained->consent && drained->frame && drained->lease && !drained->link,
           "release, the verified offer, the renewal and one frame answer drain after verification");
    expect(!gate.pending() && !gate.take(false), "each inline obligation drains once and no input is replayed");

    // A press can start a placement before it is dispatched. Its inline up must still release it afterward.
    InlineGate reordered;
    bool pressed = false;
    expect(panel.update([&] {
        expect(admit(reordered, L"key 65 0") == Inline::defer, "an up is owed even before its press is held");
        return true;
    }), "the placement started by a press returns");
    pressed = true;
    const auto release = reordered.take(panel.changing());
    expect(pressed && release && release->release && !release->consent && !release->frame,
           "the owed release drains after the press that started the placement");

    InlineGate nested;
    expect(admit(nested, L"button 1 0") == Inline::defer, "an inline button up is owed as a release");
    expect(panel.update([&] {
        expect(!nested.take(panel.changing()) && nested.pending(), "a drain that runs during a later placement waits for it");
        return true;
    }), "a later placement returns");
    const auto later = nested.take(panel.changing());
    expect(later && later->release && !later->consent && !later->frame, "the release drains after the later placement");

    InlineGate stopped;
    expect(admit(stopped, L"release") == Inline::defer && admit(stopped, L"frame") == Inline::defer &&
           admit(stopped, L"lease 9 7000") == Inline::defer, "obligations wait for the panel");
    stopped.clear();
    expect(!stopped.pending() && !stopped.take(false), "Stop discards inline obligations; final cleanup releases held input");

    RequestPresentation failing;
    InlineGate abandoned;
    expect(failing.present(verify) && !failing.update([&] {
        expect(admit(abandoned, L"button 2 0") == Inline::defer, "an up during a failing placement is owed");
        return false;
    }) && !failing.may_start(), "a failed placement ends access");
    abandoned.clear();
    expect(!abandoned.pending(), "a failed placement stops, and the stop owns the release");

    for (const auto* up : {L"key 65 0", L"button 1 0", L"release"}) {
        expect(releases_input(packet(up)), "an up that cannot be injected releases held input");
    }
    for (const auto* other : {L"key 65 1", L"button 1 1", L"move 1 1", L"wheel -120", L"frame", L"lease 1 10", L"consent", L"stop"}) {
        expect(!releases_input(packet(other)), "presses, movement, demands and control packets never release input");
    }
}

// Held input without a desktop. It counts what would be injected and can refuse a release.
struct SyntheticHeld {
    unsigned held = 0;
    unsigned injected = 0;
    bool blocked = false;
    bool empty() const { return held == 0; }
    bool release() {
        if (!blocked) {
            injected += held;
            held = 0;
        }
        return empty();
    }
};

void held_input_release() {
    using namespace frontera::managed;
    bool shared_desktop = false;
    unsigned desktop_checks = 0;
    SyntheticHeld input;
    const auto release = [&] {
        return release_held(input, [&] {
            ++desktop_checks;
            return shared_desktop;
        });
    };
    expect(release() == Release::settled && desktop_checks == 0 && input.injected == 0,
           "with nothing held, a release neither injects input nor depends on the desktop");

    WindowLifetime window(Opening::manual, 1'000);
    const auto receipt = [&](std::uint64_t now) { return window.complete_stop(now, true, release() == Release::settled); };
    input.held = 2;
    expect(release() == Release::desktop_lost && input.held == 2 && input.injected == 0,
           "a locked or different desktop receives no injected release, and the input stays owed");
    expect(!receipt(2'000) && input.injected == 0 && !window.close_due(60'000), "an owed release withholds the receipt");
    shared_desktop = input.blocked = true;
    expect(release() == Release::blocked && input.held == 2 && !receipt(3'000),
           "a release that Windows refuses also stays owed without a receipt");
    input.blocked = false;
    expect(receipt(4'000) && input.injected == 2 && input.empty() && !receipt(5'000),
           "one receipt follows the release on the shared desktop");
}

// The production worker state without a capture thread.
struct SyntheticWorker {
    explicit SyntheticWorker(std::uint64_t deadline) : state(deadline) {}
    CaptureEnd terminal_reason() const { return state.recorded(); }
    bool permitted(std::uint64_t now) const { return state.reason(now) == CaptureEnd::none; }
    CaptureState state;
};

// The host's checks before it posts a ticket, injects input or sends pixels, with a controlled clock.
// The session link has its own deadline and cancellation, apart from the media lease.
struct SyntheticAccess {
    std::uint64_t now = 1'000;
    std::uint64_t link_deadline = 60'000;
    bool linked = true;
    bool stopping = false;
    bool desktop = true;
    Session session;
    std::unique_ptr<SyntheticWorker> worker = std::make_unique<SyntheticWorker>(8'000);
    managed::Access last = managed::Access::gone;

    SyntheticAccess() {
        expect(session.request(now) && session.approve(now) && session.lease_until(1, 8'000, now), "a synthetic session is live");
    }

    bool link_current() const { return linked && now < link_deadline; }

    bool live(const SyntheticWorker* expected) {
        last = managed::managed_access(stopping, expected, worker.get(), session, now, [&] { return desktop; },
                                       [&] { return link_current(); });
        return last == managed::Access::live;
    }

    bool ticket() {
        last = managed::ticket_access(stopping, [&] { return desktop; }, [&] { return link_current(); });
        return last == managed::Access::live;
    }

    // The host's read directly before a managed idle, with the worker that the idle began with.
    bool idle(const SyntheticWorker* expected) {
        last = managed::idle_access(stopping, expected, worker.get(), session, now, [&] { return desktop; },
                                    [&] { return link_current(); });
        return last == managed::Access::live;
    }

    bool admitted(const std::function<void()>& validate) {
        const auto* expected = worker.get();
        return managed::valid_through([&] { return live(expected); }, [&] {
            validate();
            return true;
        });
    }
};

void reentrant_access() {
    using managed::Access;
    using Outcome = std::pair<bool, Access>;
    // `change` runs inside the panel and WebView validation, like a nested callback.
    const auto after = [](const std::function<void(SyntheticAccess&)>& change) {
        SyntheticAccess host;
        const bool admitted = host.admitted([&] { change(host); });
        return Outcome{admitted, host.last};
    };
    expect(after([](SyntheticAccess& host) { host.now = 7'999; }) == Outcome{true, Access::live},
           "access that is still live after validation admits input and pixels");
    expect(after([](SyntheticAccess& host) { host.now = 8'000; }) == Outcome{false, Access::session_expired},
           "a session lease that runs out during validation admits nothing");
    expect(after([](SyntheticAccess& host) {
        expect(host.worker->state.renew(5'000, host.now), "the worker lease can be shorter than the session lease");
        host.now = 5'000;
    }) == Outcome{false, Access::worker_expired}, "a worker lease that runs out during validation admits nothing");
    expect(after([](SyntheticAccess& host) { host.worker->state.end(CaptureEnd::duplication_read); }) ==
           Outcome{false, Access::worker_ended}, "a worker that ends during validation keeps its own outcome");
    expect(after([](SyntheticAccess& host) { host.desktop = false; }) == Outcome{false, Access::desktop_lost},
           "a desktop that is lost during validation admits nothing");
    expect(after([](SyntheticAccess& host) {
        host.link_deadline = 3'000;
        host.now = 2'999;
    }) == Outcome{true, Access::live}, "a link that is still current after validation admits input and pixels");
    expect(after([](SyntheticAccess& host) { host.now = host.link_deadline = 3'000; }) == Outcome{false, Access::link_ended},
           "a link that expires during validation admits nothing, although the media lease is valid");
    expect(after([](SyntheticAccess& host) { host.linked = false; }) == Outcome{false, Access::link_ended},
           "a link cancelled during validation admits nothing before its notice arrives");
    expect(after([](SyntheticAccess& host) { host.desktop = host.linked = false; }) == Outcome{false, Access::desktop_lost},
           "a lost desktop keeps its own cause when the link ends with it");
    expect(after([](SyntheticAccess& host) {
        host.stopping = true;
        host.session.stop();
        host.worker.reset();
    }) == Outcome{false, Access::gone}, "a worker that a nested stop destroyed is never used");
    std::unique_ptr<SyntheticWorker> replaced;
    expect(after([&](SyntheticAccess& host) {
        replaced = std::exchange(host.worker, std::make_unique<SyntheticWorker>(60'000));
    }) == Outcome{false, Access::gone}, "another worker cannot inherit the validated worker's access");

    SyntheticAccess lost;
    lost.desktop = false;
    bool validated = false;
    expect(!lost.admitted([&] { validated = true; }) && !validated && lost.last == Access::desktop_lost,
           "access that has already ended is not validated again");

    // A frame makes its own WebView2 calls after that validation, so the host asks again before it copies pixels.
    SyntheticAccess frame;
    const auto* worker = frame.worker.get();
    expect(frame.admitted([] {}) && frame.live(worker), "pixels may be copied while access is live");
    frame.now = 8'000;
    expect(!frame.live(worker) && frame.last == Access::session_expired,
           "a lease that runs out while a frame is prepared sends no pixels");
}

// Keys in the order that the host's held input uses. `send` stands for SendInput: it can run a callback
// before it returns, or refuse, and a key counts as down or up only afterward.
struct SyntheticKeys {
    std::array<bool, 4> down{};
    std::function<bool(unsigned, bool)> send = [](unsigned, bool) { return true; };
    bool empty() const { return down == std::array<bool, 4>{}; }
    bool dispatch(unsigned key, bool press) {
        if (!send(key, press)) return false;
        down[key] = press;
        return true;
    }
    bool release() {
        for (unsigned key = 0; key < down.size(); ++key) {
            if (down[key]) dispatch(key, false);
        }
        return empty();
    }
};

// The host's stop steps without a window or WebView. `callback` runs inside every guarded call,
// like the timer, worker result or WM_CLOSE that a real window or WebView call can dispatch.
struct SyntheticStop {
    managed::StopOrder order;
    managed::FrameFlight flight;
    managed::FirstCause first;
    managed::ReleaseGuard guard;
    SyntheticKeys keys;
    std::function<void()> callback = [] {};
    std::vector<std::string> log;
    bool stopping = false;
    bool placing = false;
    bool cleaned = true;
    bool desktop = true;
    bool closing = false;
    bool receipt = false;

    void stop(managed::StopCause cause) {
        if (stopping) return;
        stopping = true;
        first.record(cause, 1'000);
        log.push_back("revoked");
        release_during_frame();
        order.begin([&] {
            callback();
            log.push_back("shown");
        });
        finish();
    }

    managed::Release release_held() { return guard.release(keys, [&] { return desktop; }); }

    void release_during_frame() {
        if (flight.active()) release_held();
    }

    // An ordinary release, as for a release packet.
    void release() {
        const auto result = release_held();
        if (result == managed::Release::desktop_lost) stop(managed::StopCause::desktop_unavailable);
        if (result == managed::Release::blocked) stop(managed::StopCause::input);
    }

    // One press or up from the page.
    void inject(unsigned key, bool press) {
        if (!guard.inject([&] { return keys.dispatch(key, press); }, [&] { release(); })) stop(managed::StopCause::input);
    }

    // The watchdog, once the host is stopping.
    void tick() {
        release_during_frame();
        finish();
    }

    void finish() {
        if (flight.active()) return;
        order.settle([&](bool ticket_delivered) {
            callback();
            log.push_back(managed::sends_local_stop_intent(*first.cause(), ticket_delivered) ? "local-stop" : "no intent");
        }, [&] {
            if (placing || release_held() != managed::Release::settled || !cleaned) return;
            if (!std::exchange(receipt, true)) {
                callback();
                log.push_back("stopped");
            }
            if (std::exchange(closing, false)) log.push_back("closed");
        });
    }

    void close() {
        closing = true;
        if (stopping) finish();
        else stop(managed::StopCause::window_closed);
    }
};

void stop_ordering() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    for (const bool sent : {true, false}) {
        SyntheticStop host;
        host.callback = [&] {
            host.close();
            host.finish();
        };
        expect(host.order.post_ticket([&] {
            host.stop(StopCause::local_stop);
            host.callback();
            expect(host.log == Log{"revoked", "shown"}, "a click inside the ticket post ends access at once, then waits for the outcome");
            return sent;
        }) == sent, "the ticket outcome is reported unchanged");
        host.finish();
        host.finish();
        expect(host.log == Log{"revoked", "shown", sent ? "local-stop" : "no intent", "stopped", "closed"},
               "only a delivered ticket gets one intent, and nested callbacks never put the receipt or close first");
    }

    SyntheticStop shared;
    expect(shared.order.post_ticket([] { return true; }) && !shared.order.post_ticket([] { return true; }),
           "a ticket is posted at most once");
    shared.callback = [&] {
        shared.stop(StopCause::page_stop);
        shared.finish();
    };
    shared.cleaned = false;
    shared.stop(StopCause::local_stop);
    shared.finish();
    expect(shared.log == Log{"revoked", "shown", "local-stop"} && shared.first.cause() == StopCause::local_stop,
           "a click after the ticket sends its intent once, without a receipt while cleanup is pending");
    shared.cleaned = true;
    shared.finish();
    shared.finish();
    expect(shared.log == Log{"revoked", "shown", "local-stop", "stopped"}, "a later callback finishes the pending stop once");

    SyntheticStop early;
    early.stop(StopCause::local_stop);
    bool called = false;
    const bool sent = early.order.post_ticket([&] {
        called = true;
        return true;
    });
    expect(!sent && !called && early.log == Log{"revoked", "shown", "no intent", "stopped"},
           "a click before the ticket posts no ticket and sends no intent");

    for (const auto cause : {StopCause::page_stop, StopCause::session_locked, StopCause::worker_expired, StopCause::window_closed}) {
        SyntheticStop host;
        expect(host.order.post_ticket([&] {
            host.stop(cause);
            host.stop(StopCause::local_stop);
            return true;
        }), "the ticket is delivered");
        host.finish();
        expect(host.log == Log{"revoked", "shown", "no intent", "stopped"},
               "a remote, lock, worker or close cause inside the ticket post is never reported as the panel Stop");
    }

    SyntheticStop placed;
    expect(placed.order.post_ticket([] { return true; }), "the ticket is delivered");
    placed.placing = true;
    placed.stop(StopCause::local_stop);
    expect(placed.log == Log{"revoked", "shown", "local-stop"}, "the intent does not wait for placement, but cleanup does");
    placed.placing = false;
    placed.finish();
    expect(placed.log == Log{"revoked", "shown", "local-stop", "stopped"}, "cleanup finishes when placement returns");
}

// Placing the panel, checking the page, creating a shared buffer and copying pixels into it can each
// outlast the session link, or run the callback that cancels it, while everything else stays valid.
void link_loss_before_post() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    using Step = std::function<void(SyntheticAccess&)>;
    const Step none = [](SyntheticAccess&) {};
    const Step in_time = [](SyntheticAccess& host) { host.now = 2'999; };
    const Step outlasted = [](SyntheticAccess& host) { host.now = 3'000; };
    const Step cancelled = [](SyntheticAccess& host) { host.linked = false; };

    // The buffer is created first. The copy into it takes time as well.
    const auto frame = [](const Step& creating, const Step& copying, bool accepted) {
        SyntheticAccess host;
        host.link_deadline = 3'000;
        const auto* worker = host.worker.get();
        Log steps;
        creating(host);
        const bool sent = deliver_frame([&] { return host.live(worker); }, [&] {
            steps.push_back("copied");
            copying(host);
        }, [&] {
            steps.push_back("posted");
            return accepted;
        }, [&] { steps.push_back("wiped"); });
        expect(host.desktop && host.session.active(host.now) && worker->permitted(host.now),
               "the desktop, the session lease and the worker lease stay valid when only the link ends");
        return std::tuple{sent, host.last, steps};
    };
    expect(frame(in_time, in_time, true) == std::tuple{true, Access::live, Log{"copied", "posted"}},
           "a frame that is ready within the link's deadline is posted once and is not wiped");
    expect(frame(none, none, false) == std::tuple{false, Access::live, Log{"copied", "posted", "wiped"}},
           "a frame that WebView2 refuses is wiped and not retried");

    // The panel is placed before the ticket, and the page is checked inside its post. The host then
    // stops for the access it lost. A click on Stop runs inside that check or follows in every case.
    const auto ticket = [](const Step& placing, const Step& checking, bool accepted) {
        SyntheticAccess host;
        host.link_deadline = 3'000;
        SyntheticStop ending;
        auto page = Page::waiting;
        placing(host);
        const bool sent = ending.order.post_ticket([&] {
            return deliver_ticket(page, [&] { return host.ticket(); }, [&] {
                checking(host);
                if (host.stopping) ending.stop(StopCause::local_stop);
                return true;
            }, [&] {
                ending.log.push_back("ticket");
                return accepted;
            });
        });
        if (!sent) ending.stop(host.last == Access::link_ended ? StopCause::link_ended : StopCause::handoff_failed);
        ending.stop(StopCause::local_stop);
        ending.finish();
        return std::tuple{page, *ending.first.cause(), ending.log};
    };
    expect(ticket(in_time, in_time, true) == std::tuple{Page::delivered, StopCause::local_stop,
                                                        Log{"ticket", "revoked", "shown", "local-stop", "stopped"}},
           "a ticket that is ready within the link's deadline is posted, and a later click sends its intent");
    expect(ticket(none, none, false) == std::tuple{Page::ended, StopCause::handoff_failed,
                                                   Log{"ticket", "revoked", "shown", "no intent", "stopped"}},
           "a ticket that WebView2 refuses closes the page to signaling and is not retried");

    const Log without_ticket{"revoked", "shown", "no intent", "stopped"};
    for (const auto& ended : {outlasted, cancelled}) {
        expect(frame(ended, none, true) == std::tuple{false, Access::link_ended, Log{}},
               "a link that ends while the buffer is created lets no pixel be copied");
        expect(frame(none, ended, true) == std::tuple{false, Access::link_ended, Log{"copied", "wiped"}},
               "a link that ends during the copy has its pixels wiped and never posted");
        expect(ticket(ended, none, true) == std::tuple{Page::waiting, StopCause::link_ended, without_ticket},
               "a link that ends during placement gets no ticket, and a later click sends no intent");
        expect(ticket(none, ended, true) == std::tuple{Page::waiting, StopCause::link_ended, without_ticket},
               "a link that ends during the page check gets no ticket, and a later click sends no intent");
    }
    const Step clicked = [](SyntheticAccess& host) {
        host.stopping = true;
        host.linked = false;
    };
    expect(ticket(none, clicked, true) == std::tuple{Page::waiting, StopCause::local_stop, without_ticket},
           "a click during the page check cancels the link itself, so it posts no ticket and sends no intent");

    SyntheticAccess locked;
    locked.desktop = false;
    expect(!locked.ticket() && locked.last == Access::desktop_lost, "a ticket also needs the shared desktop");
}

// Closing or releasing a frame's shared buffer can run a click on Stop or WM_CLOSE, even after its
// preparation failed. The page already has its ticket, so a click that came first would send an intent.
void frame_loss_before_release() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    using Step = std::function<void(SyntheticAccess&, SyntheticStop&)>;
    // Each step runs inside that part of the frame. The flags are what the preparation and the post returned.
    struct Calls {
        Step creating{};
        Step copying{};
        Step posting{};
        Step releasing{};
        bool prepared = true;
        bool accepted = true;
    };
    // The host's order for one managed frame. "wiped" is the shared copy and "cleared" the host's own pixels.
    const auto deliver = [](const Calls& calls) {
        SyntheticAccess host;
        SyntheticStop ending;
        expect(ending.order.post_ticket([] { return true; }), "the ticket is delivered before any frame");
        const auto run = [&](const Step& step) {
            if (step) step(host, ending);
        };
        const auto* worker = host.worker.get();
        auto latest = Access::live;
        const auto refused = [&] {
            if (latest == Access::link_ended) ending.stop(StopCause::link_ended);
            ending.stop(StopCause::media);
        };
        ending.flight.run([&] {
            const bool sent = carry_frame([&] {
                run(calls.creating);
                return calls.prepared;
            }, [&] {
                return deliver_frame([&] {
                    host.stopping = ending.stopping;
                    const bool live = host.live(worker);
                    latest = host.last;
                    return live;
                }, [&] {
                    ending.log.push_back("copied");
                    run(calls.copying);
                }, [&] {
                    ending.log.push_back("posted");
                    run(calls.posting);
                    return calls.accepted;
                }, [&] { ending.log.push_back("wiped"); });
            }, refused, [&] {
                run(calls.releasing);
                ending.log.push_back("released");
            });
            if (!sent) refused();
            ending.log.push_back("cleared");
        }, [&] {
            if (ending.stopping) ending.finish();
        });
        ending.finish();
        return std::pair{ending.first.cause(), ending.log};
    };

    const Step link_lost = [](SyntheticAccess& host, SyntheticStop&) { host.linked = false; };
    const Step click_stop = [](SyntheticAccess&, SyntheticStop& ending) {
        ending.log.push_back("click");
        ending.stop(StopCause::local_stop);
    };
    const Step close_panel = [](SyntheticAccess&, SyntheticStop& ending) {
        ending.log.push_back("close");
        ending.close();
    };
    const auto joined = [](Log steps, const Log& rest) {
        steps.insert(steps.end(), rest.begin(), rest.end());
        return steps;
    };

    Calls before_copy, after_copy, unposted, unprepared;
    before_copy.creating = link_lost;
    after_copy.copying = link_lost;
    unposted.accepted = false;
    unprepared.prepared = false;
    const struct { Calls calls; StopCause cause; Log steps; } losses[] = {
        {before_copy, StopCause::link_ended, Log{}},
        {after_copy, StopCause::link_ended, Log{"copied", "wiped"}},
        {unposted, StopCause::media, Log{"copied", "posted", "wiped"}},
        {unprepared, StopCause::media, Log{}},
    };
    for (const auto& loss : losses) {
        auto calls = loss.calls;
        calls.releasing = click_stop;
        expect(deliver(calls) == std::pair{std::optional{loss.cause}, joined(loss.steps,
               Log{"revoked", "shown", "click", "released", "cleared", "no intent", "stopped"})},
               "a click inside the release finds the loss already recorded, and no intent or receipt overtakes the release");
        calls.releasing = close_panel;
        expect(deliver(calls) == std::pair{std::optional{loss.cause}, joined(loss.steps,
               Log{"revoked", "shown", "close", "released", "cleared", "no intent", "stopped", "closed"})},
               "WM_CLOSE inside the release keeps the loss as the cause and closes the panel last");
        calls.creating = [&](SyntheticAccess& host, SyntheticStop& ending) {
            click_stop(host, ending);
            if (loss.calls.creating) loss.calls.creating(host, ending);
        };
        expect(deliver(calls) == std::pair{std::optional{StopCause::local_stop},
               Log{"click", "revoked", "shown", "close", "released", "cleared", "local-stop", "stopped", "closed"}},
               "a click before the same failure stays the first cause, lets no pixel be copied and sends one intent");
    }
    unposted.posting = click_stop;
    unposted.releasing = close_panel;
    expect(deliver(unposted) == std::pair{std::optional{StopCause::local_stop},
           Log{"copied", "posted", "click", "revoked", "shown", "wiped", "close", "released", "cleared",
               "local-stop", "stopped", "closed"}},
           "a click inside a post that then fails came first, and the rejected copy is still wiped before the release");

    Calls posted;
    expect(deliver(posted) == std::pair{std::optional<StopCause>{}, Log{"copied", "posted", "released", "cleared"}},
           "a posted frame stops nothing and leaves the page its shared copy");
    posted.releasing = click_stop;
    expect(deliver(posted) == std::pair{std::optional{StopCause::local_stop},
           Log{"copied", "posted", "click", "revoked", "shown", "released", "cleared", "local-stop", "stopped"}},
           "a click inside the release of a posted frame is the first cause, and its intent waits for the release");
    posted.releasing = close_panel;
    expect(deliver(posted) == std::pair{std::optional{StopCause::window_closed},
           Log{"copied", "posted", "close", "revoked", "shown", "released", "cleared", "no intent", "stopped", "closed"}},
           "WM_CLOSE inside the release of a posted frame closes the panel only after the release");

    FrameFlight flight;
    Log frames;
    const auto finished = [&] { frames.push_back("finished"); };
    flight.run([&] {
        flight.run([&] { frames.push_back("inner"); }, finished);
        frames.push_back(flight.active() ? "outer" : "ended");
    }, finished);
    expect(!flight.active() && frames == Log{"inner", "outer", "finished"},
           "a frame delivered inside another one does not let a stop finish before the outer frame has ended");
}

// Both view checks call WebView2, which can run a click, WM_CLOSE or a fault before it returns. The first
// loss stops the host before another call can change its cause, and a fault can close the view meanwhile.
void view_loss() {
    using namespace frontera::managed;
    using Step = std::function<void(SyntheticStop&)>;
    using Asked = std::pair<unsigned, unsigned>;
    // What each check returns, and what runs inside it.
    struct Checks {
        bool current = true;
        bool rendering = true;
        Step inside_page{};
        Step inside_controller{};
    };
    const auto require = [](SyntheticStop& host, const Checks& checks) {
        Asked asked{};
        const bool passed = require_view([&] { return host.stopping; }, [&] {
            ++asked.first;
            if (checks.inside_page) checks.inside_page(host);
            return checks.current;
        }, [&] {
            ++asked.second;
            if (checks.inside_controller) checks.inside_controller(host);
            return checks.rendering;
        }, [&](StopCause loss) { host.stop(loss); });
        return std::tuple{passed, asked, host.first.cause()};
    };
    const Step click = [](SyntheticStop& host) { host.stop(StopCause::local_stop); };
    const Step fault = [](SyntheticStop& host) { host.stop(StopCause::transport); };

    SyntheticStop live;
    expect(require(live, {}) == std::tuple{true, Asked{1u, 1u}, std::optional<StopCause>{}} && live.log.empty(),
           "a live view is asked once for its page and once for its controller, and stops nothing");
    const struct { Checks checks; Asked asked; StopCause cause; } losses[] = {
        {{false, true}, {1u, 0u}, StopCause::transport},
        {{false, false}, {1u, 0u}, StopCause::transport},
        {{true, false}, {1u, 1u}, StopCause::view_hidden},
    };
    for (const auto& loss : losses) {
        SyntheticStop host;
        host.callback = [&] {
            click(host);
            host.close();
        };
        expect(require(host, loss.checks) == std::tuple{false, loss.asked, std::optional{loss.cause}} &&
               host.log == std::vector<std::string>{"revoked", "shown", "no intent", "stopped", "closed"},
               "a lost page is a transport loss, a current page that stopped rendering is a hidden view, and neither is "
               "asked again before the stop, so a later click or WM_CLOSE finds the cause recorded");
    }
    for (const bool answer : {true, false}) {
        SyntheticStop in_page, in_controller;
        expect(require(in_page, {answer, true, click}) ==
               std::tuple{false, Asked{1u, 0u}, std::optional{StopCause::local_stop}},
               "a click inside the page check is the cause whatever that check returns, and the controller is not asked");
        expect(require(in_controller, {true, answer, {}, click}) ==
               std::tuple{false, Asked{1u, 1u}, std::optional{StopCause::local_stop}},
               "a click inside the controller check is the cause whatever that check returns");
    }
    SyntheticStop faulted;
    expect(require(faulted, {true, false, {}, fault}) == std::tuple{false, Asked{1u, 1u}, std::optional{StopCause::transport}},
           "a fault inside the controller check stays a transport loss, although the view then stops rendering");
    SyntheticStop stopped;
    stopped.stop(StopCause::page_stop);
    expect(require(stopped, {false, false}) == std::tuple{false, Asked{}, std::optional{StopCause::page_stop}},
           "a stop that already began keeps its cause, and the view is not asked at all");

    // The fault inside call 1, 2 or 3 fails the view or also closes it. Without a fault all three run.
    for (const bool closes : {false, true}) {
        for (unsigned faulty = 1; faulty <= 4; ++faulty) {
            auto controller = std::make_unique<bool>(true);
            bool failed = false;
            unsigned calls = 0;
            const auto call = [&] {
                const bool answer = *controller;
                if (++calls == faulty) {
                    failed = true;
                    if (closes) controller.reset();
                }
                return answer;
            };
            const bool usable = while_open([&] { return controller && !failed; }, call, call, call, [] { return true; });
            expect(usable == (faulty == 4) && calls == (faulty == 4 ? 3u : faulty),
                   "a fault inside one WebView2 call lets no later call use the interface that a close resets");
        }
    }
    unsigned steps = 0;
    const auto step = [&](bool answer) {
        return [&steps, answer] {
            ++steps;
            return answer;
        };
    };
    expect(!while_open([] { return true; }, step(true), step(false), step(true)) && steps == 2,
           "a getter that fails or disagrees ends the check");
}

// An injection can run a click, WM_CLOSE or a timer before Windows returns, while its key still has the
// old state. The stop inside a frame, an ordinary packet and cleanup can all ask for a release just then.
void nested_release() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    using Step = std::function<void()>;
    const auto joined = [](Log steps, const Log& rest) {
        steps.insert(steps.end(), rest.begin(), rest.end());
        return steps;
    };
    // The page has its ticket, and keys 0 and 1 are down. `inside` runs within the first injection only.
    const auto hold = [](SyntheticStop& host, const Step& inside) {
        expect(host.order.post_ticket([] { return true; }), "the ticket is delivered before any input");
        host.keys.down = {true, true};
        host.keys.send = [&host, inside, ran = false](unsigned key, bool press) mutable {
            host.log.push_back((press ? "press " : "up ") + std::to_string(key));
            if (!std::exchange(ran, true)) inside();
            return true;
        };
    };
    // One managed frame. `during` runs inside its WebView2 calls, and "cleared" wipes the host's own pixels.
    const auto frame = [](SyntheticStop& host, const Step& during) {
        host.flight.run([&] {
            during();
            host.log.push_back("cleared");
        }, [&] {
            if (host.stopping) host.finish();
        });
    };
    const auto ask_again = [](SyntheticStop& host) {
        host.stop(StopCause::local_stop);
        host.close();
        host.release();
        host.tick();
    };

    SyntheticStop immediate;
    hold(immediate, [&] { ask_again(immediate); });
    frame(immediate, [&] {
        immediate.stop(StopCause::page_stop);
        immediate.log.push_back("slow call");
    });
    expect(immediate.log == Log{"revoked", "up 0", "up 1", "shown", "slow call", "cleared", "no intent", "stopped", "closed"} &&
           immediate.first.cause() == StopCause::page_stop,
           "a stop inside a frame releases each key once, after its record and before its own window calls. Requests "
           "nested in that release change neither the cause nor the order, and the receipt waits for the frame");

    SyntheticStop ordinary;
    hold(ordinary, [&] { ask_again(ordinary); });
    frame(ordinary, [&] {
        ordinary.release();
        ordinary.log.push_back("slow call");
    });
    expect(ordinary.log == Log{"up 0", "revoked", "shown", "up 1", "slow call", "cleared", "local-stop", "stopped", "closed"},
           "a stop inside an ordinary release in a frame repeats no up, and that release still finishes before the slow call");

    SyntheticStop outside;
    hold(outside, [&] { ask_again(outside); });
    outside.release();
    const Log unsettled{"up 0", "revoked", "shown", "local-stop", "up 1"};
    expect(outside.log == unsettled && outside.first.cause() == StopCause::local_stop,
           "cleanup inside an ordinary release finds it busy, so it neither repeats an up nor sends a receipt or closes");
    outside.tick();
    expect(outside.log == joined(unsettled, {"stopped", "closed"}), "the next watchdog tick settles that stop");

    SyntheticStop cleanup;
    hold(cleanup, [&] { ask_again(cleanup); });
    cleanup.stop(StopCause::page_stop);
    expect(cleanup.log == Log{"revoked", "shown", "no intent", "up 0", "up 1", "stopped", "closed"} &&
           cleanup.first.cause() == StopCause::page_stop,
           "a click, WM_CLOSE, packet or timer inside the release in cleanup repeats no up, and the receipt still follows it");

    for (const bool pressing : {false, true}) {
        SyntheticStop packet;
        hold(packet, [&] { ask_again(packet); });
        frame(packet, [&] {
            packet.inject(pressing ? 2u : 0u, pressing);
            packet.log.push_back("slow call");
        });
        const Log injected = pressing ? Log{"press 2", "revoked", "shown", "up 0", "up 1", "up 2"}
                                      : Log{"up 0", "revoked", "shown", "up 1"};
        expect(packet.log == joined(injected, {"slow call", "cleared", "local-stop", "stopped", "closed"}),
               "a stop inside an injected packet repeats no up, and everything else is released directly after that packet");
    }
    SyntheticStop pressed;
    hold(pressed, [&] { ask_again(pressed); });
    pressed.keys.down = {};
    pressed.inject(3, true);
    const Log made{"press 3", "revoked", "shown", "local-stop", "up 3"};
    expect(pressed.log == made, "a stop inside a press sends no receipt, although that key does not count as held yet");
    pressed.tick();
    expect(pressed.log == joined(made, {"stopped", "closed"}), "the receipt follows the release of that press");

    SyntheticStop partial;
    std::set<unsigned> refused{1u};
    hold(partial, [] {});
    partial.keys.down = {true, true, true};
    partial.keys.send = [&](unsigned key, bool) {
        const bool taken = !refused.contains(key);
        partial.log.push_back((taken ? "up " : "refused ") + std::to_string(key));
        return taken;
    };
    frame(partial, [&] {
        partial.stop(StopCause::local_stop);
        partial.tick();
    });
    const Log owed{"revoked", "up 0", "refused 1", "up 2", "shown", "refused 1", "cleared", "local-stop", "refused 1"};
    expect(partial.log == owed, "an up that Windows refuses stays owed without a receipt, and no retry repeats a completed up");
    refused.clear();
    partial.tick();
    partial.tick();
    expect(partial.log == joined(owed, {"up 1", "stopped"}), "the refused up is released once, and one receipt follows it");

    SyntheticStop locked;
    hold(locked, [] {});
    locked.desktop = false;
    frame(locked, [&] {
        locked.stop(StopCause::session_locked);
        locked.tick();
    });
    locked.tick();
    const Log withheld{"revoked", "shown", "cleared", "no intent"};
    expect(locked.log == withheld && locked.keys.down[0] && locked.keys.down[1],
           "a locked desktop gets no up, neither inside the frame nor after it, and the debt withholds the receipt");
    locked.desktop = true;
    locked.tick();
    expect(locked.log == joined(withheld, {"up 0", "up 1", "stopped"}), "the debt is released on the shared desktop before the receipt");

    for (const bool clicked : {false, true}) {
        SyntheticStop failing;
        hold(failing, [] {});
        failing.keys.send = [&](unsigned, bool) {
            if (clicked) failing.stop(StopCause::local_stop);
            return false;
        };
        failing.release();
        expect(failing.first.cause() == (clicked ? StopCause::local_stop : StopCause::input) && !failing.receipt &&
               failing.keys.down[0] && failing.keys.down[1],
               "a release that Windows refuses still stops the host for its input, unless a click inside it came first");
    }

    SyntheticKeys keys;
    ReleaseGuard guard;
    auto inner = Release::settled;
    const auto release = [&] { return guard.release(keys, [] { return true; }); };
    keys.down = {true};
    keys.send = [&](unsigned, bool) {
        inner = release();
        return true;
    };
    expect(release() == Release::settled && inner == Release::busy && release() == Release::settled,
           "a nested release is busy, not settled or refused, and leaves the guard free afterward");
}

// The session link's rules with a controlled clock: one waiting command, served once before its deadline.
struct SyntheticLink {
    std::uint64_t deadline = 5'000;
    bool waiting = true;
    bool open = true;
    unsigned served = 0;
    bool dispatch(std::uint64_t now) {
        open = open && waiting && now < deadline;
        if (!open) return false;
        waiting = false;
        ++served;
        return true;
    }
};

void deferred_link() {
    using namespace frontera::managed;
    InlineGate gate;
    // The host's notification handler and drain. Each returns false when the link has ended.
    const auto notify = [&](SyntheticLink& target, bool placing, std::uint64_t now) {
        return gate.defer_link(placing) || target.dispatch(now);
    };
    const auto drain = [&](SyntheticLink& target, bool placing, std::uint64_t now) {
        const auto owed = gate.take(placing);
        return !owed || !owed->link || target.dispatch(now);
    };

    SyntheticLink direct;
    expect(notify(direct, false, 1'000) && direct.served == 1 && !gate.pending(), "outside placement the link is served at once");

    SyntheticLink moved;
    expect(notify(moved, true, 1'000) && notify(moved, true, 1'001) && moved.waiting && moved.open && moved.served == 0,
           "a notification during placement neither consumes nor cancels its command");
    expect(drain(moved, true, 1'002) && moved.served == 0 && gate.pending(), "nothing is served inside a later placement");
    expect(drain(moved, false, 4'999) && moved.served == 1 && moved.open && !gate.pending(),
           "the same link serves the command once, under its unchanged deadline");

    SyntheticLink late;
    expect(notify(late, true, 4'000) && !drain(late, false, 5'000) && !late.open && late.served == 0,
           "a link that timed out during placement refuses the late command");

    SyntheticLink ended;
    expect(notify(ended, true, 1'000) && gate.pending(), "a notification waits for placement");
    gate.clear();
    expect(!gate.pending() && drain(ended, false, 2'000) && ended.served == 0,
           "a Stop or link end during placement drops the notification");
}

void inline_lease() {
    using namespace frontera::managed;
    const auto lease = [](std::uint32_t sequence, std::uint32_t ttl) { return Packet{PacketType::lease, sequence, ttl}; };
    const auto granted = [](Session& target, std::uint64_t now) { return target.request(now) && target.approve(now); };
    InlineGate gate;
    Session session;
    expect(granted(session, 9'000) && session.lease(8, 7'000, 9'000), "a session holds its current lease");
    expect(gate.admit(lease(9, 7'000), 10'000) == Inline::defer && gate.admit(lease(10, 5'000), 10'100) == Inline::defer,
           "renewals during placement are kept");
    for (const auto stale : {10u, 9u, 1u}) {
        expect(gate.admit(lease(stale, max_lease_ms), 10'200) == Inline::drop, "a repeated or older renewal cannot displace the newest");
    }
    const auto drained = gate.take(false);
    expect(drained && drained->lease && drained->lease->sequence == 10 && drained->lease->deadline == 15'100 && !gate.pending(),
           "only the newest renewal drains, with its receipt deadline");
    const auto apply = [&](const LeaseGrant& grant, std::uint64_t now) {
        return session.lease_until(grant.sequence, grant.deadline, now);
    };
    expect(apply(*drained->lease, 10'400) && session.deadline() == 15'100, "time spent waiting is not added to access");
    expect(!apply(*drained->lease, 10'500) && !session.lease_until(9, 60'000, 10'500) && session.deadline() == 15'100 &&
           session.active(10'500), "a replay or an older sequence changes nothing");
    const auto renewal = received_lease(lease(11, 7'000), 15'000);
    expect(!apply(renewal, 15'100) && session.phase() == Phase::stopped && !apply(renewal, 15'050),
           "a renewal received in time cannot reopen access that ran out while it waited");

    Session shortened;
    expect(granted(shortened, 1'000) && shortened.lease(1, 60'000, 1'000) && !shortened.lease_until(2, 3'000, 3'000) &&
           shortened.phase() == Phase::stopped, "the newest renewal ends access at its own deadline, not at the older one");

    constexpr auto latest = std::numeric_limits<std::uint64_t>::max();
    constexpr auto last_sequence = std::numeric_limits<std::uint32_t>::max();
    const auto final_grant = received_lease(lease(last_sequence, max_lease_ms), latest - 10);
    expect(final_grant.deadline == latest && received_lease(lease(1, 10), latest - 11).deadline == latest - 1,
           "a receipt deadline saturates instead of wrapping");
    Session edge;
    expect(granted(edge, latest - consent_timeout_ms) &&
           edge.lease_until(final_grant.sequence, final_grant.deadline, latest - 10) && edge.deadline() == latest &&
           edge.active(latest - 1) && !edge.lease_until(1, latest, latest - 1) && edge.active(latest - 1),
           "the last sequence and time cannot wrap into a fresh lease");
    expect(gate.admit(lease(last_sequence, 10), 1'000) == Inline::defer && gate.admit(lease(1, 7'000), 1'001) == Inline::drop,
           "a wrapped sequence is older than the last one");
}

void owed_release_order() {
    using namespace frontera::managed;
    using Log = std::vector<std::wstring>;
    const std::function<void()> none = [] {};
    InlineGate gate;
    RequestPresentation panel;
    expect(panel.present([] { return true; }), "the panel is shown once");
    Log injected;
    const auto release = [&] { injected.push_back(L"release"); };
    // The host's order for one page packet. `checks` stands for its panel and WebView validation.
    const std::function<void(const wchar_t*, const std::function<void()>&)> receive =
        [&](const wchar_t* text, const std::function<void()>& checks) {
            const auto packet = *parse_packet(text);
            if (gate.busy(panel.changing())) {
                gate.admit(packet, 1'000);
                return;
            }
            gate.run([&] {
                checks();
                injected.push_back(text);
            }, release);
        };
    // The host's order for one placement that delivers packets inline.
    const auto place = [&](const std::function<void()>& deliver) {
        const bool placed = panel.update([&] {
            deliver();
            return true;
        });
        gate.settle(panel.changing(), release);
        return placed;
    };

    receive(L"key 65 1", [&] {
        expect(place([&] {
            receive(L"key 65 0", none);
            receive(L"key 66 1", none);
        }), "a placement started by a press returns");
        receive(L"key 67 1", none);
        expect(injected.empty(), "the owed release waits for its press, and no other press passes either");
    });
    expect(injected == Log{L"key 65 1", L"release"}, "the press is followed directly by its owed release");
    receive(L"key 68 1", none);
    expect(injected == Log{L"key 65 1", L"release", L"key 68 1"} && !gate.take(false),
           "a press that arrives before the posted drain follows the release, and that drain owes nothing more");

    injected.clear();
    expect(place([&] { receive(L"key 16 0", none); }), "a placement started by a timer returns");
    receive(L"key 65 1", none);
    expect(injected == Log{L"release", L"key 65 1"}, "a fresh press never arrives with a stale modifier");

    injected.clear();
    gate.admit(*parse_packet(L"key 16 0"), 1'000);
    receive(L"key 65 1", none);
    expect(injected == Log{L"release", L"key 65 1"}, "a release that is still owed completes before the next press");

    injected.clear();
    bool stopping = false;
    gate.admit(*parse_packet(L"release"), 1'000);
    gate.admit(*parse_packet(L"frame"), 1'000);
    gate.run([&] {
        if (!stopping) injected.push_back(L"key 65 1");
    }, [&] {
        stopping = true;
        gate.clear();
    });
    expect(stopping && injected.empty() && !gate.pending() && !gate.busy(false),
           "a release that fails stops the host before the next press");
}

// SyntheticStop with the production gate before its input, in the host's order for one page packet. `inside`
// runs within the next injection only, like the packets that Windows can deliver before it returns.
struct SyntheticInput : SyntheticStop {
    managed::InlineGate gate;
    std::function<void()> inside;

    SyntheticInput() {
        keys.send = [this](unsigned key, bool press) {
            log.push_back((press ? "press " : "up ") + std::to_string(key));
            if (inside) std::exchange(inside, nullptr)();
            return true;
        };
    }

    void receive(const Packet& packet) {
        if (stopping || (gate.busy(placing) && gate.admit(packet, 1'000) != managed::Inline::handle)) return;
        if (packet.type == PacketType::stop) {
            gate.clear();
            stop(managed::StopCause::page_stop);
            return;
        }
        gate.run([&] {
            if (!stopping && packet.type == PacketType::key) inject(packet.first, packet.second == 1);
        }, [&] { release(); });
    }
};

// An owed release is an injection too, so page packets can arrive before its ups return. None of them enters
// as new input there, and the release already covers every nested up.
void nested_settlement() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    const auto press = [](std::uint32_t code) { return Packet{PacketType::key, code, 1}; };
    const auto up = [](std::uint32_t code) { return Packet{PacketType::key, code, 0}; };
    const auto lease = [](std::uint32_t sequence) { return Packet{PacketType::lease, sequence, 7'000}; };

    // Key 0 is held with key 1 as its modifier, and a placement leaves one of each obligation. The owed release
    // settles directly after that placement, or only before the next press.
    for (const bool directly : {true, false}) {
        SyntheticInput host;
        bool drained = false;
        host.keys.down = {true, true};
        host.placing = true;
        for (const auto& packet : {up(0), lease(9), Packet{PacketType::consent}, Packet{PacketType::frame}}) host.receive(packet);
        host.gate.defer_link(host.placing);
        host.placing = false;
        host.inside = [&] {
            for (const auto& packet : {up(0), press(2), lease(10), Packet{PacketType::release}}) host.receive(packet);
            drained = host.gate.take(host.placing).has_value();
        };
        if (directly) host.gate.settle(host.placing, [&] { host.release(); });
        host.receive(press(3));
        expect(host.log == Log{"up 0", "up 1", "press 3"} && host.keys.down == std::array{false, false, false, true},
               "inside a settlement no up repeats and no press arrives with a stale modifier, and the next press stays down");
        const auto rest = host.gate.take(host.placing);
        expect(!drained && rest && !rest->release && rest->link && rest->consent && rest->frame && rest->lease &&
               rest->lease->sequence == 10, "a settlement clears only its release, and everything else still drains after it");
    }

    // The same packets arrive inside a press, and once more inside the release that follows it.
    SyntheticInput quick;
    const auto deliver = [&] {
        quick.receive(up(0));
        quick.receive(press(2));
    };
    quick.inside = [&] {
        quick.inside = deliver;
        deliver();
    };
    quick.receive(press(0));
    quick.receive(press(2));
    expect(quick.log == Log{"press 0", "up 0", "press 2"} && quick.keys.down[2] && !quick.gate.pending(),
           "a press whose up arrives early is released once, and a later press is neither lost nor released");

    SyntheticInput stopped;
    stopped.keys.down = {true, true};
    stopped.gate.admit(up(0), 1'000);
    stopped.gate.admit(Packet{PacketType::frame}, 1'000);
    stopped.inside = [&] {
        for (const auto& packet : {Packet{PacketType::stop}, up(0), press(2)}) stopped.receive(packet);
    };
    stopped.receive(press(3));
    expect(stopped.first.cause() == StopCause::page_stop && !stopped.gate.pending() && !stopped.gate.busy(false),
           "Stop inside a settlement is handled at once and leaves nothing owed at the gate");
    stopped.tick();
    expect(stopped.log == Log{"up 0", "revoked", "shown", "no intent", "up 1", "stopped"},
           "after that Stop no press passes, and the receipt follows the release that was still running");
}

void stop_publication() {
    using namespace frontera::managed;
    using Write = std::pair<std::wstring, std::uint64_t>;
    using Writes = std::vector<Write>;
    Writes writes;
    unsigned accepted = 0;
    FirstCause first;
    const auto attempt = [&](StopPublication& target) {
        return target.attempt(first, [&](const wchar_t* property, std::uint64_t value) {
            writes.emplace_back(property, value);
            if (!accepted) return false;
            --accepted;
            return true;
        });
    };
    const Write tick{stop_tick_property, std::uint64_t{41'000}};
    const Write cause{stop_cause_property, static_cast<std::uint64_t>(StopCause::session_locked)};

    StopPublication publication;
    expect(!attempt(publication) && writes.empty(), "nothing is published before a stop");
    expect(first.record(StopCause::session_locked, 41'000) && !attempt(publication) && writes == Writes{tick},
           "a failed tick is not followed by a cause");
    accepted = 1;
    expect(!attempt(publication) && !publication.committed() && writes == Writes{tick, tick, cause},
           "the cause is written last, so a failed cause leaves the pair uncommitted");
    expect(!first.record(StopCause::page_stop, 42'000), "a later cause cannot enter the retry");
    accepted = 2;
    expect(attempt(publication) && publication.committed() && writes == Writes{tick, tick, cause, tick, cause},
           "a later attempt commits the same first pair");
    accepted = 2;
    expect(attempt(publication) && writes.size() == 5 && accepted == 2, "a committed pair is never written again");

    StopPublication exiting;
    writes.clear();
    accepted = 1;
    expect(!attempt(exiting) && writes == Writes{tick, cause}, "a partial pair has no commit marker");
    exiting.close();
    accepted = 2;
    expect(!attempt(exiting) && !exiting.due(first) && writes.size() == 2, "nothing is written after the panel ends");

    StopPublication failing;
    writes.clear();
    accepted = 0;
    for (unsigned index = 0; index < 3 * StopPublication::attempt_limit; ++index) attempt(failing);
    expect(writes.size() == StopPublication::attempt_limit && !failing.committed(), "a write that keeps failing is retried within a limit");
}

// Each inspection is classified from fresh facts. Structure decides first, and only a positively verified
// cover by a window above is a cover. A failed query, a failed step or the traversal limit never is.
void panel_inspection() {
    using namespace frontera::managed_panel;
    constexpr Rect work{0, 0, 1920, 1038};
    constexpr Insets frame{1, 1, 1, 1};
    constexpr Presence intact{true, true, true, true, true, true, true, true, true};
    bool Presence::* const structure[] = {&Presence::window, &Presence::title, &Presence::status, &Presence::toggle,
                                          &Presence::stop, &Presence::viewport};
    bool Presence::* const facts[] = {&Presence::window, &Presence::title, &Presence::status, &Presence::toggle,
                                      &Presence::stop, &Presence::viewport, &Presence::stop_hit, &Presence::toggle_hit};
    // What the host builds: unobscured is exactly a clear scan.
    const auto seen = [](Presence known, Scan result) {
        known.unobscured = result == Scan::clear;
        return known;
    };
    for (const bool collapsed : {false, true}) {
        const auto placed = dock(work, 96, collapsed, frame);
        const auto moved = dock({0, 0, 1700, 1038}, 96, collapsed, frame);
        expect(placed && moved, "both layouts dock in both work areas");
        expect(classify(*placed, *placed, seen(intact, Scan::clear), Scan::clear) == Check::clear,
               "an intact panel with both hits and a clear scan is clear in both layouts");
        expect(classify(*placed, *placed, seen(intact, Scan::covered), Scan::covered) == Check::covered,
               "a disabled overlay passes both hits, and the scan still finds it covering");
        expect(classify(*placed, *placed, seen(intact, Scan::uncertain), Scan::uncertain) == Check::uncertain,
               "a scan error or exhaustion is uncertain, never a cover");
        for (const auto result : {Scan::clear, Scan::uncertain, Scan::covered}) {
            expect(classify(*placed, *moved, seen(intact, result), result) == Check::structural,
                   "moved geometry is structural whatever the scan found");
            for (const auto flag : structure) {
                auto lost = seen(intact, result);
                lost.*flag = false;
                expect(classify(*placed, *placed, lost, result) == Check::structural,
                       "a wrong identity, or a lost control, caption or viewport, is structural and never covered");
            }
            for (const auto flag : {&Presence::stop_hit, &Presence::toggle_hit}) {
                auto missed = seen(intact, result);
                missed.*flag = false;
                const auto expected = result == Scan::clear ? Check::missed
                                    : result == Scan::covered ? Check::covered : Check::uncertain;
                expect(classify(*placed, *placed, missed, result) == expected,
                       "a missed center hit counts only with a clear scan, and a verified cover or uncertainty decides first");
            }
        }
        for (unsigned bits = 0; bits < (1u << 8); ++bits) {
            for (const auto result : {Scan::clear, Scan::uncertain, Scan::covered}) {
                auto known = intact;
                for (unsigned index = 0; index < 8; ++index) known.*facts[index] = ((bits >> index) & 1u) != 0;
                known = seen(known, result);
                const auto check = classify(*placed, *placed, known, result);
                const bool built = known.window && known.title && known.status && known.toggle && known.stop && known.viewport;
                expect((check == Check::clear) == usable(*placed, *placed, known),
                       "only what the original rule accepts is clear, so no check was weakened");
                expect(occluded(check) == (built && check != Check::clear),
                       "only an intact panel can stop as covered, and a structural loss keeps its own cause");
            }
        }
    }

    const auto placed = dock(work, 96, false, frame);
    const Protected areas{{placed->title.left, placed->title.top, placed->status.right, placed->status.bottom},
                          placed->toggle, placed->stop};
    const auto& button = placed->stop;
    const Rect corner{button.right - 1, button.bottom - 1, button.right + 40, button.bottom + 40};
    const Rect beside{button.right, button.top, button.right + 40, button.bottom};
    const auto shown = [](const Rect& bounds) { return Above{true, bounds, bounds, false}; };
    expect(judge(shown(corner), areas) == Scan::covered, "a visible, uncloaked window over one pixel of Stop covers it");
    for (const auto& area : {areas.text, areas.toggle, areas.stop}) {
        expect(judge(shown({area.left, area.top, area.left + 1, area.top + 1}), areas) == Scan::covered,
               "a partial cover of the captions, the toggle or Stop is a cover");
    }
    expect(judge(shown(beside), areas) == Scan::clear, "an adjacent window covers nothing");
    expect(judge(Above{false, corner, corner, false}, areas) == Scan::clear, "a hidden or minimized window is skipped");
    expect(judge(Above{true, corner, beside, false}, areas) == Scan::clear, "an overlapping invisible border alone is not a cover");
    expect(judge(Above{true, corner, corner, true}, areas) == Scan::clear &&
           judge(Above{true, corner, std::nullopt, true}, areas) == Scan::clear, "a cloaked window is skipped");
    expect(judge(Above{true, std::nullopt, corner, false}, areas) == Scan::uncertain &&
           judge(Above{true, corner, std::nullopt, false}, areas) == Scan::uncertain &&
           judge(Above{true, corner, corner, std::nullopt}, areas) == Scan::uncertain,
           "an unread rectangle, visible frame or cloaking is uncertain, never a cover");

    struct Step { Walk walk; Above above; };
    unsigned asked = 0;
    const auto scanned = [&](const std::vector<Step>& stack) {
        asked = 0;
        return scan_above(areas, [&](Above& above) {
            const auto index = asked++;
            if (index >= stack.size()) return Walk::top;
            above = stack[index].above;
            return stack[index].walk;
        });
    };
    const Step clear{Walk::window, shown(beside)};
    const Step hidden{Walk::window, Above{false, corner, corner, false}};
    const Step cover{Walk::window, shown(corner)};
    const Step unread{Walk::window, Above{true, corner, std::nullopt, std::nullopt}};
    const Step failed{Walk::failed, Above{}};
    expect(scanned({}) == Scan::clear && asked == 1, "nothing above the panel is clear");
    expect(scanned({clear, hidden}) == Scan::clear && asked == 3, "the scan reads every window up to the top");
    expect(scanned({clear, cover, clear}) == Scan::covered && asked == 4, "a verified cover is reported only after the whole scan");
    expect(scanned({cover, unread}) == Scan::uncertain && scanned({unread, cover}) == Scan::uncertain && asked == 1,
           "any uncertainty decides the scan, so a cover is never reported from an incomplete one");
    expect(scanned({clear, failed, cover}) == Scan::uncertain && asked == 2, "a failed step is neither clear nor covered");
    const auto limit = static_cast<std::size_t>(scan_limit);
    std::vector<Step> crowded(limit, clear);
    expect(scanned(crowded) == Scan::uncertain && asked == limit, "an exhausted traversal is uncertain");
    crowded.pop_back();
    expect(scanned(crowded) == Scan::clear && asked == limit, "reaching the top within the limit is clear");
}

// The production walk with synthetic handles. 1 is the panel and 0 is no window. `order` is the z-order
// from the top down to the panel, and each window above reads as `facts(window)`. `inside_read` runs
// within a read, like another process changing the z-order meanwhile.
struct SyntheticZOrder {
    std::vector<int> order;
    std::function<managed_panel::Above(int)> facts;
    std::function<void(int)> inside_read = [](int) {};
    std::optional<int> first_answer; // what a query for the top answers instead, if set
    int broken = 0;                  // a valid window whose step up finds no window
    int loops = 0;                   // a window whose step up returns the panel
    unsigned reads = 0;

    int top() const { return order.empty() ? 0 : order.front(); }
    bool valid(int window) const { return std::find(order.begin(), order.end(), window) != order.end(); }

    managed_panel::Scan scan(const managed_panel::Protected& areas) {
        reads = 0;
        return managed_panel::walk_above(1, areas, [&] { return first_answer ? *first_answer : top(); },
            [&](int window) {
                if (window == loops) return 1;
                const auto at = std::find(order.begin(), order.end(), window);
                return window == broken || at == order.end() || at == order.begin() ? 0 : *(at - 1);
            },
            [&](int known) { return valid(1) && valid(known) && top() == known; },
            [&](int window) {
                ++reads;
                inside_read(window);
                return facts(window);
            });
    }
};

// The scan ends only on the top that was asked for first, once it is confirmed afresh. A missing top, a
// failed step on a valid window, a step back to the panel, a changed top and the traversal limit are
// uncertain, even after a cover. DWM is asked only about windows that touch a protected area.
void panel_walk() {
    using namespace frontera::managed_panel;
    const auto placed = dock({0, 0, 1920, 1038}, 96, false, {1, 1, 1, 1});
    expect(placed.has_value(), "the panel docks");
    const Protected areas{{placed->title.left, placed->title.top, placed->status.right, placed->status.bottom},
                          placed->toggle, placed->stop};
    const auto& button = placed->stop;
    const Rect corner{button.right - 1, button.bottom - 1, button.right + 40, button.bottom + 40};
    const Rect beside{button.right, button.top, button.right + 40, button.bottom};
    // Window 2 covers a corner of Stop. Every other window is beside it.
    const auto facts = [corner, beside](int window) {
        const auto& at = window == 2 ? corner : beside;
        return Above{true, at, at, false};
    };
    const auto stack = [&](std::vector<int> order) {
        SyntheticZOrder z;
        z.order = std::move(order);
        z.facts = facts;
        return z;
    };

    auto alone = stack({1});
    expect(alone.scan(areas) == Scan::clear && alone.reads == 0, "a panel that is the confirmed top has nothing above it");
    auto clear = stack({4, 3, 1});
    expect(clear.scan(areas) == Scan::clear && clear.reads == 2, "the walk reads every window up to the known top");
    auto covered = stack({4, 2, 3, 1});
    expect(covered.scan(areas) == Scan::covered && covered.reads == 3, "a cover counts once the walk reached the confirmed top");
    auto top_covers = stack({2, 3, 1});
    expect(top_covers.scan(areas) == Scan::covered && top_covers.reads == 2, "the top window itself is judged");

    auto unknown = stack({4, 2, 1});
    unknown.first_answer = 0;
    expect(unknown.scan(areas) == Scan::uncertain && unknown.reads == 0, "without a known top nothing is read or clear");
    auto broken = stack({4, 2, 3, 1});
    broken.broken = 2;
    expect(broken.scan(areas) == Scan::uncertain && broken.reads == 2,
           "a failed step from a valid window below the top is uncertain, even after a cover");
    auto early = stack({2, 3, 1});
    early.first_answer = 9;
    expect(early.scan(areas) == Scan::uncertain && early.reads == 2,
           "a walk that runs out of windows before the reported top is uncertain, even after a cover");
    auto looped = stack({4, 3, 1});
    looped.loops = 3;
    expect(looped.scan(areas) == Scan::uncertain && looped.reads == 1, "a step back to the panel is contradictory");
    auto changed = stack({2, 3, 1});
    changed.inside_read = [&](int window) {
        if (window == 2) changed.order.insert(changed.order.begin(), 5);
    };
    expect(changed.scan(areas) == Scan::uncertain && changed.reads == 2,
           "a top that changed during the walk is not confirmed, even after a cover");
    auto vanished = stack({4, 3, 1});
    vanished.inside_read = [&](int window) {
        if (window == 4) vanished.order.pop_back();
    };
    expect(vanished.scan(areas) == Scan::uncertain, "a panel that is gone when the top is reached is not confirmed");

    const auto crowd = [&](int count) {
        std::vector<int> order;
        for (int window = count + 2; window >= 3; --window) order.push_back(window);
        order.push_back(1);
        return stack(std::move(order));
    };
    auto within = crowd(scan_limit - 1);
    expect(within.scan(areas) == Scan::clear && within.reads == static_cast<unsigned>(scan_limit - 1),
           "a top reached within the traversal limit is clear");
    auto beyond = crowd(scan_limit);
    beyond.order[beyond.order.size() - 2] = 2;
    expect(beyond.scan(areas) == Scan::uncertain && beyond.reads == static_cast<unsigned>(scan_limit),
           "the traversal limit is uncertain, even after a cover");

    using Asked = std::pair<unsigned, unsigned>;
    const auto asked = [&](const Above& truth) {
        Asked counted{};
        const auto seen = read_above(areas, [&] { return truth.shown; }, [&] { return truth.bounds; },
            [&] {
                ++counted.first;
                return truth.frame;
            },
            [&] {
                ++counted.second;
                return truth.cloaked;
            });
        expect(judge(seen, areas) == judge(truth, areas), "reading only what is needed never changes the verdict");
        return counted;
    };
    expect(asked(Above{false, corner, corner, false}) == Asked{0, 0} && asked(Above{true, beside, beside, false}) == Asked{0, 0} &&
           asked(Above{true, std::nullopt, corner, false}) == Asked{0, 0},
           "a hidden window, one beside every protected area and one without a rectangle are not asked about");
    expect(asked(Above{true, corner, beside, false}) == Asked{1, 0}, "a visible frame that misses needs no cloaking");
    expect(asked(Above{true, corner, corner, false}) == Asked{1, 1} && asked(Above{true, corner, std::nullopt, true}) == Asked{1, 1},
           "an overlapping window is asked for its visible frame and cloaking");
}

// A proven disjoint window region clears only an otherwise definite cover, and the geometry that proves
// it clips, translates and bounds every rectangle before any GDI call.
void panel_region() {
    using namespace frontera::managed_panel;
    const auto placed = dock({0, 0, 1920, 1038}, 96, false, {1, 1, 1, 1});
    expect(placed.has_value(), "the panel docks");
    const Protected areas{{placed->title.left, placed->title.top, placed->status.right, placed->status.bottom},
                          placed->toggle, placed->stop};
    const auto& button = placed->stop;
    const Rect corner{button.right - 1, button.bottom - 1, button.right + 40, button.bottom + 40};
    const Rect beside{button.right, button.top, button.right + 40, button.bottom};

    // The trailing fact defaults to false, so every existing reading keeps its verdict.
    expect(!Above{true, corner, corner, false}.region_disjoint && judge(Above{true, corner, corner, false}, areas) == Scan::covered,
           "an Above without the region fact is unchanged");
    expect(judge(Above{true, corner, corner, false, true}, areas) == Scan::clear,
           "a proven disjoint region clears a definite cover");
    expect(judge(Above{true, corner, corner, std::nullopt, true}, areas) == Scan::uncertain &&
           judge(Above{true, corner, std::nullopt, false, true}, areas) == Scan::uncertain &&
           judge(Above{true, corner, std::nullopt, std::nullopt, true}, areas) == Scan::uncertain &&
           judge(Above{true, std::nullopt, corner, false, true}, areas) == Scan::uncertain,
           "a region fact never clears an unread rectangle, frame or cloaking");
    expect(judge(Above{false, corner, corner, false, true}, areas) == Scan::clear &&
           judge(Above{true, corner, corner, true, true}, areas) == Scan::clear &&
           judge(Above{true, corner, beside, false, true}, areas) == Scan::clear &&
           judge(Above{true, beside, beside, false, true}, areas) == Scan::clear,
           "hidden, cloaked and missing windows stay clear");
    const auto generic = read_above(areas, [] { return true; }, [&] { return std::optional<Rect>{corner}; },
        [&] { return std::optional<Rect>{corner}; }, [] { return std::optional<bool>{false}; });
    expect(!generic.region_disjoint && judge(generic, areas) == Scan::covered, "the generic reader never proves a region");

    // Only the proven window is cleared. Another cover or any uncertainty still decides the scan.
    const auto scanned = [&](const std::vector<Above>& stack) {
        std::size_t index = 0;
        return scan_above(areas, [&](Above& above) {
            if (index >= stack.size()) return Walk::top;
            above = stack[index++];
            return Walk::window;
        });
    };
    const Above proven{true, corner, corner, false, true};
    const Above cover{true, corner, corner, false};
    const Above unread{true, corner, corner, std::nullopt, true};
    expect(scanned({proven}) == Scan::clear && scanned({proven, proven}) == Scan::clear, "proven windows alone are clear");
    expect(scanned({proven, cover}) == Scan::covered && scanned({cover, proven}) == Scan::covered,
           "another cover still covers beside a proven window");
    expect(scanned({proven, unread}) == Scan::uncertain && scanned({unread, cover}) == Scan::uncertain,
           "uncertainty still decides beside a proven window");

    // Clipping to the window, then translating from the window rectangle's own origin.
    static_assert(gdi_min == -67108864 && gdi_max == 67108863, "GDI region coordinates are signed 27-bit");
    expect(gdi_min == -67108864 && gdi_max == 67108863, "GDI coordinates are signed 27-bit");
    expect(gdi_point(-67108864, -67108864) && gdi_point(67108863, 67108863) &&
           gdi_point(-67108864, 67108863) && gdi_point(67108863, -67108864) && gdi_point(0, 0),
           "GDI coordinates accept -67108864 through 67108863 on both axes");
    expect(!gdi_point(-67108865, 0) && !gdi_point(0, -67108865) &&
           !gdi_point(-67108865, -67108864) && !gdi_point(-67108864, -67108865) &&
           !gdi_point(67108864, 0) && !gdi_point(0, 67108864) &&
           !gdi_point(67108864, 67108863) && !gdi_point(67108863, 67108864),
           "points just outside -67108864 through 67108863 on either axis are rejected");
    const Rect window{100, 200, 300, 260};
    expect(window_local(window) == Rect{0, 0, 200, 60}, "a window's own rectangle starts at its upper-left corner");
    expect(window_part(window, {150, 210, 160, 220}) == Rect{50, 10, 60, 20}, "an inner area is translated");
    expect(window_part(window, {50, 190, 120, 205}) == Rect{0, 0, 20, 5} &&
           window_part(window, {290, 250, 400, 400}) == Rect{190, 50, 200, 60} &&
           window_part(window, {0, 0, 1000, 1000}) == Rect{0, 0, 200, 60},
           "an area beyond any edge is clipped to the window first");
    expect(window_part(window, {300, 200, 310, 260}) == Rect{} && window_part(window, {100, 260, 300, 270}) == Rect{} &&
           window_part(window, {0, 0, 100, 200}) == Rect{},
           "an adjacent area misses the window and leaves nothing to check");
    const Rect negative{-500, -300, -100, -50};
    expect(window_part(negative, {-120, -60, 50, 50}) == Rect{380, 240, 400, 250} &&
           window_part(negative, {-600, -400, -499, -299}) == Rect{0, 0, 1, 1},
           "negative screen coordinates translate from the window origin");
    const auto pixel = window_part(window, {299, 259, 300, 260});
    expect(pixel == Rect{199, 59, 200, 60}, "a single edge pixel is kept, not rounded away");

    // Empty, inverted and unrepresentable rectangles are unusable and never reach arithmetic.
    const auto int_min = static_cast<std::int64_t>(std::numeric_limits<std::int32_t>::min());
    const auto int_max = static_cast<std::int64_t>(std::numeric_limits<std::int32_t>::max());
    const auto huge = std::numeric_limits<std::int64_t>::max();
    const auto tiny = std::numeric_limits<std::int64_t>::min();
    expect(!window_part(window, {150, 210, 150, 220}) && !window_part(window, {150, 220, 160, 210}) &&
           !window_part({100, 200, 100, 260}, {150, 210, 160, 220}) && !window_local({100, 260, 300, 200}),
           "an empty or inverted rectangle is unusable");
    expect(!window_part(window, {150, 210, int_max + 1, 220}) && !window_part(window, {int_min - 1, 210, 160, 220}) &&
           !window_part(window, {tiny, tiny, huge, huge}) && !window_local({tiny, tiny, huge, huge}) &&
           !window_local({int_min, 0, int_max, 1}),
           "values outside LONG, and a window wider than GDI coordinates, are unusable without overflow");
    static_assert(!window_part({100, 200, 300, 260}, {std::numeric_limits<std::int64_t>::min(), 0,
                                                       std::numeric_limits<std::int64_t>::max(), 1}),
                  "the extremes are rejected in constant evaluation, so no arithmetic overflowed");
    expect(window_local({int_min, int_max - 1, int_min + 1, int_max}) == Rect{0, 0, 1, 1},
           "a window at the LONG limits is usable when its own size fits");

    // The exact GDI limit is usable, one beyond is not, including the exclusive right and bottom.
    const auto max_local = window_local({-7, -9, 67108856, 67108854});
    expect(window_local({0, 0, 67108863, 1}) == Rect{0, 0, 67108863, 1} &&
           window_local({0, 0, 1, 67108863}) == Rect{0, 0, 1, 67108863} &&
           window_local({-67108864, -67108864, -1, -1}) == Rect{0, 0, 67108863, 67108863} &&
           max_local == Rect{0, 0, 67108863, 67108863} &&
           max_local->width() == 67108863 && max_local->height() == 67108863,
           "a window with exact 67108863 width, height and exclusive right and bottom endpoints is usable");
    expect(!window_local({0, 0, 67108864, 1}) && !window_local({0, 0, 1, 67108864}) &&
           !window_local({-7, 0, 67108857, 1}) && !window_local({0, -9, 1, 67108855}) &&
           !window_local({-67108864, 0, 0, 1}) && !window_local({0, -67108864, 1, 0}) &&
           !window_local({-67108865, 0, -1, 1}) && !window_local({0, -67108865, 1, -1}),
           "a window with 67108864 width, height or exclusive right or bottom endpoint is unusable");
    const auto max_part = window_part({-7, -9, 67108856, 67108854}, {-7, -9, 67108856, 67108854});
    expect(window_part({0, 0, 67108863, 1}, {67108862, 0, 67108863, 1}) == Rect{67108862, 0, 67108863, 1} &&
           window_part({0, 0, 1, 67108863}, {0, 67108862, 1, 67108863}) == Rect{0, 67108862, 1, 67108863} &&
           window_part({0, 0, 67108863, 1}, {67108862, 0, int_max, 1}) == Rect{67108862, 0, 67108863, 1} &&
           window_part({0, 0, 1, 67108863}, {0, 67108862, 1, int_max}) == Rect{0, 67108862, 1, 67108863} &&
           max_part == Rect{0, 0, 67108863, 67108863} &&
           max_part->width() == 67108863 && max_part->height() == 67108863 &&
           window_part({int_min, 0, int_min + 67108863, 1}, {int_min, 0, int_min + 1, 1}) == Rect{0, 0, 1, 1} &&
           window_part({0, int_min, 1, int_min + 67108863}, {0, int_min, 1, int_min + 1}) == Rect{0, 0, 1, 1},
           "a part ending at 67108863, and screen coordinates beyond GDI, translate into range");
    expect(!window_part({0, 0, 67108864, 1}, {0, 0, 1, 1}) &&
           !window_part({0, 0, 1, 67108864}, {0, 0, 1, 1}) &&
           !window_part({0, 0, 67108864, 1}, {67108863, 0, 67108864, 1}) &&
           !window_part({0, 0, 1, 67108864}, {0, 67108863, 1, 67108864}),
           "no part is checked in a window with a 67108864 endpoint, even one near its origin");
}

// One repair with the production recovery: exactly one fresh inspection, on the ground read directly
// before and after it. The ground is the desktop, primary monitor and work area that the panel was
// placed in. `inside` runs within the inspection, like a callback or another process.
struct SyntheticGround {
    using Check = managed_panel::Check;
    managed::RequestPresentation panel;
    managed::FirstCause first;
    managed_panel::Rect work{0, 0, 1920, 1040};   // the work area now
    managed_panel::Rect placed{0, 0, 1920, 1040}; // what the last placement recorded
    bool desktop = true;
    bool display = true;
    bool stopping = false;
    Check found = Check::clear;
    std::function<void()> inside = [] {};
    unsigned inspected = 0;
    unsigned grounds = 0;

    explicit SyntheticGround(bool shown = true) {
        if (shown) expect(panel.present([] { return true; }), "the panel is shown before any repair");
    }

    void stop(managed::StopCause cause) {
        if (stopping) return;
        stopping = true;
        first.record(cause, 1'000);
        panel.stop();
    }

    // The host's placed_ground(): a lost desktop or display stops with its own cause.
    bool ground() {
        ++grounds;
        if (stopping) return false;
        if (!desktop) {
            stop(managed::StopCause::desktop_unavailable);
            return false;
        }
        if (!display) {
            stop(managed::StopCause::display_changed);
            return false;
        }
        return work == placed;
    }

    bool reinspect(Check& failure) {
        return managed_panel::recover(failure, [&] { return ground(); }, [&] {
            ++inspected;
            inside();
            return found;
        }, [&] { return stopping; });
    }

    // The host's settle_panel(): a failure stops with the class of what was last found.
    bool settle(bool ok, Check failure) {
        if (!ok) stop(managed_panel::occluded(failure) ? managed::StopCause::indicator_occluded
                                                       : managed::StopCause::indicator_unusable);
        return ok && !stopping;
    }

    // The host's repair_panel(): its own update.
    bool repair(Check seen) {
        auto failure = seen;
        const bool ok = panel.repair([&] { return reinspect(failure); });
        return settle(ok, failure);
    }

    // The host's change_panel(): the placement records the work area it read, then finds `seen` and
    // repairs in place, as place_panel does.
    bool place(Check seen, bool shown_first = false) {
        auto failure = Check::structural;
        const auto verify = [&] {
            placed = work;
            failure = seen;
            return failure == Check::clear ||
                   (managed_panel::occluded(failure) && panel.repair([&] { return reinspect(failure); }));
        };
        // `failure` is read only after the placement, which sets it, has returned.
        const bool ok = shown_first ? panel.present(verify) : panel.update(verify);
        return settle(ok, failure);
    }

    // The host's require_managed_panel(): one reading of the work area, then the check. A clear panel in a
    // new work area is moved. After a visibility failure only the repair's own readings decide.
    bool require(Check check) {
        const auto read = work;
        if (check == Check::clear) return read == placed || place(Check::clear);
        if (!managed_panel::occluded(check)) return settle(false, check);
        return repair(check);
    }
};

// Exactly one fresh inspection, and recovery only when it is clear on the ground the panel was placed
// in. A work area that changed before or during a standalone or nested repair is not recovered, and a
// genuine desktop or display loss keeps its own first cause.
void panel_recovery() {
    using managed::StopCause;
    using Check = managed_panel::Check;
    const managed_panel::Rect moved{0, 0, 1920, 1000};
    const managed_panel::Rect shrunk{0, 0, 1920, 980};

    SyntheticGround fleeting;
    fleeting.found = Check::clear;
    expect(fleeting.repair(Check::covered) && fleeting.inspected == 1 && fleeting.grounds == 2 &&
           fleeting.panel.may_start() && !fleeting.first.cause(), "a fleeting failure recovers on one clear inspection");
    const struct { Check found; StopCause cause; } persistent[] = {
        {Check::covered, StopCause::indicator_occluded}, {Check::missed, StopCause::indicator_occluded},
        {Check::uncertain, StopCause::indicator_occluded}, {Check::structural, StopCause::indicator_unusable},
    };
    for (const auto& outcome : persistent) {
        SyntheticGround still;
        still.found = outcome.found;
        expect(!still.repair(Check::covered) && still.inspected == 1 && still.first.cause() == outcome.cause &&
               !still.panel.may_start() && !still.panel.repair([] { return true; }),
               "a persistent cover, missed hit or uncertain scan stops as an occlusion and a structural loss as unusable, "
               "after one inspection and without another attempt");
    }

    SyntheticGround changed_before;
    changed_before.work = moved;
    expect(!changed_before.repair(Check::covered) && changed_before.inspected == 0 &&
           changed_before.first.cause() == StopCause::indicator_occluded,
           "a work area that changed before a standalone repair is not recovered, and the occlusion stops as one");
    SyntheticGround changed_during;
    changed_during.inside = [&] { changed_during.work = moved; };
    expect(!changed_during.repair(Check::covered) && changed_during.inspected == 1 && changed_during.grounds == 2 &&
           changed_during.first.cause() == StopCause::indicator_occluded,
           "a work area that changed during a standalone repair is not recovered, although the panel looked clear");

    SyntheticGround redocked;
    redocked.work = moved;
    expect(redocked.place(Check::covered) && redocked.placed == moved && redocked.inspected == 1 && redocked.panel.may_start(),
           "a repair nested in an update recovers on the work area that the update recorded");
    SyntheticGround nested;
    nested.work = moved;
    nested.inside = [&] { nested.work = shrunk; };
    expect(!nested.place(Check::covered) && nested.placed == moved && nested.inspected == 1 &&
           nested.first.cause() == StopCause::indicator_occluded, "a work area that changed during a nested repair is not recovered");
    SyntheticGround initial(false);
    initial.inside = [&] { initial.work = moved; };
    expect(!initial.place(Check::covered, true) && initial.first.cause() == StopCause::indicator_occluded && !initial.panel.may_start(),
           "a work area that changed during the repair inside the first placement is not recovered either");

    // The reading before the check is older than the repair's. It can neither pass the repair nor move the panel.
    SyntheticGround older;
    older.work = moved;
    expect(!older.require(Check::covered) && older.placed != moved && older.first.cause() == StopCause::indicator_occluded,
           "a visibility failure in a changed work area stops, and the older reading does not move the panel");
    SyntheticGround healthy;
    healthy.work = moved;
    expect(healthy.require(Check::clear) && healthy.placed == moved && healthy.inspected == 0 && !healthy.first.cause(),
           "a clear panel in a new work area is still moved there");

    SyntheticGround locked;
    locked.inside = [&] { locked.desktop = false; };
    expect(!locked.repair(Check::covered) && locked.first.cause() == StopCause::desktop_unavailable,
           "a desktop lost during the repair keeps its own first cause");
    SyntheticGround display;
    display.display = false;
    expect(!display.repair(Check::covered) && display.inspected == 0 && display.first.cause() == StopCause::display_changed,
           "a primary monitor that changed before the repair stops as a display change, never as an occlusion");
    SyntheticGround clicked;
    clicked.inside = [&] { clicked.stop(StopCause::local_stop); };
    expect(!clicked.repair(Check::covered) && clicked.grounds == 1 && clicked.first.cause() == StopCause::local_stop,
           "a Stop inside the inspection wins, and nothing is read again");
}

// A repair runs inside the placement transaction: in place inside a placement, or as its own update.
// Access stays suspended inside it, inline packets are handled as during placement, and a stop wins.
void repair_transaction() {
    using namespace frontera::managed;
    const auto verify = [] { return true; };
    RequestPresentation panel;
    expect(!panel.repair(verify) && panel.repairs() == 0, "nothing is repaired before the panel is shown");
    expect(panel.present(verify), "the panel is shown once");
    SyntheticAccess host;
    const auto* worker = host.worker.get();
    const auto suspended = [&] {
        const auto ticket = ticket_access(panel.changing(), [] { return true; }, [] { return true; });
        const auto media = managed_access(panel.changing(), worker, host.worker.get(), host.session, host.now,
                                          [] { return true; }, [] { return true; });
        return panel.changing() && !panel.may_start() && !panel.update(verify) && ticket == Access::gone && media == Access::gone;
    };
    expect(panel.repair([&] {
        expect(suspended(), "a repair outside placement suspends tickets, input and pixels while it checks");
        return true;
    }) && panel.repairs() == 1 && panel.may_start(), "a clear repair keeps the panel");
    expect(panel.update([&] {
        return panel.repair([&] {
            expect(suspended(), "a repair inside a placement stays inside it");
            return true;
        });
    }) && panel.repairs() == 2 && panel.may_start(), "a repair inside a placement runs in place, not as a nested one");

    InlineGate gate;
    const auto admit = [&](const wchar_t* text) { return gate.admit(*parse_packet(text), 1'000); };
    expect(panel.repair([&] {
        expect(gate.busy(panel.changing()), "page packets wait while the panel is repaired");
        for (const auto* dropped : {L"key 65 1", L"button 0 1", L"move 9 9", L"wheel 120"}) {
            expect(admit(dropped) == Inline::drop, "presses and movement during a repair are dropped and never replayed");
        }
        expect(admit(L"key 16 0") == Inline::defer && admit(L"frame") == Inline::defer && admit(L"stop") == Inline::handle,
               "an up becomes one owed release, a frame demand one obligation, and Stop is handled at once");
        return true;
    }), "the repair returns after inline delivery");
    unsigned released = 0;
    gate.settle(panel.changing(), [&] { ++released; });
    const auto drained = gate.take(panel.changing());
    expect(released == 1 && drained && drained->frame && !drained->release && !gate.pending(),
           "the owed release completes after the repair, and the frame demand drains once");

    expect(!panel.repair([&] {
        panel.stop();
        return true;
    }) && !panel.may_start() && !panel.repair(verify) && !panel.update(verify) && panel.repairs() == 4,
           "a stop inside a repair is terminal, and no later repair or placement can reverse it");
    RequestPresentation failing;
    expect(failing.present(verify) && !failing.repair([] { return false; }) && !failing.may_start() &&
           !failing.repair(verify) && failing.repairs() == 1, "an unresolved repair ends access, without another attempt");
}

// SyntheticInput whose packet checks can find the panel failing. The checks then repair it inside the
// placement transaction, and `during` runs within that repair like a nested callback. The worker, link
// and leases are SyntheticAccess, read before and after the checks through valid_through as the host
// does. Each packet carries the snapshot that the view read as it began to arrive.
struct SyntheticRepair : SyntheticInput {
    managed::RequestPresentation panel;
    SyntheticAccess access;
    std::function<void()> during = [] {};
    std::function<void()> earlier = [] {}; // a drain's work before its frame answer
    // One call each, which can run anything: inside the view's own check before an idle, inside the
    // preparation of a frame's shared buffer, inside the copy (stricter than the host's plain copy), inside
    // the post of pixels or idle, and inside the release of the shared buffer.
    std::function<void()> viewing, preparing, copying, posting, releasing;
    managed::Page page = managed::Page::delivered; // frame demands follow the delivered ticket
    bool failing = false;
    bool rejecting = false;      // the pixel post itself fails
    bool capturing = false;      // the host's frame_pending_
    std::uint64_t requested = 0; // the host's frame_repairs_

    SyntheticRepair() { expect(panel.present([] { return true; }), "the panel is shown before any packet"); }

    static void once(std::function<void()>& call) {
        if (call) std::exchange(call, nullptr)();
    }

    // The host's stop() also clears the gate with any claimed frame demand, ends the page, and ends the
    // presentation, so no later repair or placement can reverse it.
    void stop(managed::StopCause cause) {
        if (!stopping) {
            gate.clear();
            capturing = false;
            page = managed::Page::ended;
        }
        panel.stop();
        SyntheticStop::stop(cause);
    }

    // The host's stop_access(): access that was lost stops with its own cause.
    void lose(managed::Access lost) {
        using managed::Access;
        switch (lost) {
        case Access::worker_ended:
            stop(managed::capture_cause(access.worker->terminal_reason()));
            break;
        case Access::session_expired:
            stop(managed::StopCause::session_expired);
            break;
        case Access::worker_expired:
            stop(managed::capture_cause(CaptureEnd::deadline));
            break;
        case Access::desktop_lost:
            stop(managed::StopCause::desktop_unavailable);
            break;
        case Access::link_ended:
            stop(managed::StopCause::link_ended);
            break;
        default:
            break;
        }
    }

    // The host's require_managed(): the panel, repaired once inside the placement transaction when it fails.
    bool checked() {
        if (std::exchange(failing, false)) {
            const bool clear = panel.repair([&] {
                placing = panel.changing();
                during();
                return !stopping;
            });
            placing = panel.changing();
            if (!clear) stop(managed::StopCause::indicator_occluded);
            finish();
        }
        return !stopping;
    }

    // The host's active(): access, the checks, then access again. A repair inside the checks drops
    // whatever waited on them.
    bool active() {
        const auto seen = panel.repairs();
        const auto* worker = access.worker.get();
        return managed::valid_through([&] {
            access.stopping = stopping || panel.changing();
            if (access.live(worker)) return true;
            lose(access.last);
            return false;
        }, [&] { return checked(); }) && seen == panel.repairs();
    }

    // The host's send_idle(): the view's own check can run anything, so the page and access are read after
    // it, through the production decision with the worker that the idle began with. The claim ends directly
    // before the post, inside which the page's next demand can arrive.
    void idle() {
        auto latest = managed::Access::live;
        const auto* worker = access.worker.get();
        if (managed::deliver_idle(page, [&] {
            once(viewing);
            return true;
        }, [&] {
            access.stopping = stopping || panel.changing();
            access.idle(worker);
            latest = access.last;
            if (latest != managed::Access::live) return false;
            gate.answer_frame();
            return true;
        }, [&] {
            log.push_back("idle");
            once(posting);
            return true;
        })) return;
        lose(latest);
        stop(managed::StopCause::transport);
    }

    // The host's serve_frame(): idle while the session is still live, and a capture request only for a
    // demand that is not stale. The request keeps the demand claimed.
    void serve_frame(const managed::Ingress& seen) {
        const bool live = active();
        if (stopping) return;
        if (!live || panel.stale(seen)) {
            idle();
            return;
        }
        capturing = true;
        requested = panel.repairs();
        log.push_back("capture");
    }

    // The host's deliver_capture() for one pixel result: the checks, the shared buffer from its preparation
    // to its release, idle when only a repair refused the pixels, and the host's own copy wiped last.
    void capture() {
        if (!capturing) return;
        flight.run([&] {
            const auto* worker = access.worker.get();
            const auto asked = requested; // a demand served inside the post requests its own capture
            const auto unrepaired = [&] { return asked == panel.repairs(); };
            const bool live = active() && unrepaired();
            if (!stopping) {
                capturing = false;
                auto latest = managed::Access::live;
                bool repaired = false;
                // As in the host, only the post itself ends the claim, never either check.
                const auto permitted = [&] {
                    access.stopping = stopping || panel.changing();
                    access.live(worker);
                    latest = access.last;
                    repaired = !unrepaired();
                    return latest == managed::Access::live && !repaired;
                };
                const auto refused = [&] {
                    if (repaired && latest == managed::Access::live) return;
                    lose(latest);
                    stop(managed::StopCause::media);
                };
                if (!live) {
                    idle();
                } else if (!managed::carry_frame([&] {
                    once(preparing);
                    return true;
                }, [&] {
                    return managed::deliver_frame(permitted, [&] {
                        log.push_back("copied");
                        once(copying);
                    }, [&] {
                        gate.answer_frame(); // WebSurface::send_frame's `posting`, directly before the post
                        log.push_back("pixels");
                        once(posting);
                        return !rejecting;
                    }, [&] { log.push_back("wiped"); });
                }, refused, [&] {
                    once(releasing);
                    log.push_back("released");
                })) {
                    refused();
                }
                if (repaired && latest == managed::Access::live && !stopping) idle();
            }
            log.push_back("cleared");
        }, [&] {
            if (stopping) finish();
        });
    }

    // The host's order for one page packet: the gate, then the checks, then any injection or answer.
    void deliver(const Packet& packet, const managed::Ingress& seen) {
        if (stopping || (gate.busy(placing) && gate.admit(packet, 1'000, seen) != managed::Inline::handle)) return;
        if (packet.type == PacketType::stop) {
            gate.clear();
            stop(managed::StopCause::page_stop);
            return;
        }
        gate.run([&] {
            // As in the host's handle_packet(), a release is never input, fresh or stale.
            if (packet.type == PacketType::release) {
                release();
                return;
            }
            if (packet.type == PacketType::frame) {
                if (gate.claim_frame(seen)) serve_frame(seen);
                return;
            }
            if (panel.stale(seen) || !active()) {
                if (!stopping && managed::releases_input(packet)) release();
                return;
            }
            if (packet.type == PacketType::key) inject(packet.first, packet.second == 1);
            else log.push_back("input");
        }, [&] { release(); });
    }

    // A packet whose view calls ran nothing else.
    void deliver(const Packet& packet) { deliver(packet, panel.ingress()); }

    // WebSurface::receive(): the snapshot first, then the view's own calls, which can run anything.
    void arrive(const Packet& packet, const std::function<void()>& view_calls) {
        const auto seen = panel.ingress();
        view_calls();
        deliver(packet, seen);
    }

    // The host's drain_inline(): its earlier work, then at most one frame answer.
    void drain() {
        const auto owed = gate.take(placing);
        if (!owed || stopping) return;
        gate.run([&] {
            if (owed->release) release();
            earlier();
            // A repeat during the work above was ignored: the demand stays claimed until its answer begins.
            if (owed->frame && !stopping) serve_frame(*owed->frame);
        }, [&] { release(); });
    }
};

// Packets whose checks needed a repair, and packets that arrive inside it. Nothing that waited is replayed,
// an owed up still releases, and a stop inside the repair keeps its cause through cleanup and receipt.
void repaired_input() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    const auto key = [](std::uint32_t code, std::uint32_t down) { return Packet{PacketType::key, code, down}; };

    SyntheticRepair host;
    host.keys.down = {true};
    host.failing = true;
    host.during = [&] {
        for (const auto& packet : {key(0, 0), key(2, 1), Packet{PacketType::frame}}) host.deliver(packet);
    };
    host.deliver(key(1, 1));
    expect(host.log == Log{"up 0"} && host.keys.empty() && !host.stopping,
           "a press whose check needed a repair is dropped, so is a press inside it, and the up owed inside it releases");
    const auto rest = host.gate.take(host.placing);
    expect(rest && rest->frame && host.panel.stale(*rest->frame) && !rest->release && !host.gate.pending(),
           "the frame demand from inside the repair drains once, and it is stale");
    host.during = [] {};
    host.deliver(key(3, 1));
    expect(host.log == Log{"up 0", "press 3"}, "the next press after a clean check is injected");
    host.failing = true;
    host.deliver(key(3, 0));
    expect(host.log == Log{"up 0", "press 3", "up 3"} && host.keys.empty(),
           "an up whose check needed a repair releases all held input instead of being replayed");

    for (const auto cause : {StopCause::indicator_hidden, StopCause::window_closed, StopCause::local_stop}) {
        SyntheticRepair faulted;
        expect(faulted.order.post_ticket([] { return true; }), "the ticket is delivered before any input");
        faulted.keys.down = {true};
        faulted.failing = true;
        faulted.during = [&] {
            faulted.stop(cause);
            faulted.stop(StopCause::local_stop);
            faulted.deliver(Packet{PacketType::stop});
            faulted.deliver(key(2, 1));
        };
        faulted.deliver(key(1, 1));
        expect(faulted.first.cause() == cause && !faulted.panel.may_start() && !faulted.panel.repair([] { return true; }),
               "a hide, close or Stop inside the repair is the first cause, and no later check clears it");
        expect(faulted.log == Log{"revoked", "shown", cause == StopCause::local_stop ? "local-stop" : "no intent", "up 0", "stopped"},
               "cleanup waits for the repair, then releases held input before the one receipt");
    }

    // A link, lease or worker that ends inside the repair is found by the production access rules through
    // valid_through after the checks, and stops with that access's own cause. A later Stop cannot replace it.
    using Loss = std::function<void(SyntheticAccess&)>;
    const struct { Loss end; StopCause cause; } losses[] = {
        {[](SyntheticAccess& target) { target.linked = false; }, StopCause::link_ended},
        {[](SyntheticAccess& target) { target.now = target.link_deadline = 3'000; }, StopCause::link_ended},
        {[](SyntheticAccess& target) { target.now = 8'000; }, StopCause::session_expired},
        {[](SyntheticAccess& target) {
            expect(target.worker->state.renew(5'000, target.now), "the worker lease can be shorter than the session lease");
            target.now = 5'000;
        }, StopCause::worker_expired},
        {[](SyntheticAccess& target) { target.worker->state.end(CaptureEnd::duplication_read); }, StopCause::duplication_read},
    };
    for (const auto& loss : losses) {
        SyntheticRepair faulted;
        expect(faulted.order.post_ticket([] { return true; }), "the ticket is delivered before any input");
        faulted.keys.down = {true};
        faulted.failing = true;
        faulted.during = [&] {
            loss.end(faulted.access);
            faulted.deliver(key(2, 1));
        };
        faulted.deliver(key(1, 1));
        faulted.stop(StopCause::local_stop);
        faulted.deliver(Packet{PacketType::stop});
        expect(faulted.first.cause() == loss.cause && faulted.access.last != Access::live && !faulted.panel.may_start() &&
               !faulted.panel.repair([] { return true; }),
               "a link that is cancelled or outlasted, a session or worker lease that runs out, or a worker that ends "
               "inside the repair is the first cause");
        expect(faulted.log == Log{"revoked", "shown", "no intent", "up 0", "stopped"},
               "no press passes, and held input is released before the one receipt");
    }
}

// The host's order for one managed frame. A repair since its request, or inside its own WebView2 calls,
// refuses only the pixels: any copy is wiped, the shared buffer is released, and then idle answers the
// demand. A stop keeps its cause, and its receipt still waits for the frame.
void repaired_frame() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    using Step = std::function<void(RequestPresentation&, SyntheticStop&)>;
    struct Calls {
        Step before{};
        Step creating{};
        Step copying{};
        Step releasing{};
    };
    const auto deliver = [](const Calls& calls) {
        SyntheticAccess host;
        SyntheticStop ending;
        RequestPresentation panel;
        expect(panel.present([] { return true; }) && ending.order.post_ticket([] { return true; }),
               "the panel is shown and the ticket delivered before any frame");
        const auto run = [&](const Step& step) {
            if (step) step(panel, ending);
        };
        const auto requested = panel.repairs();
        run(calls.before);
        const auto* worker = host.worker.get();
        const auto unrepaired = [&] { return requested == panel.repairs(); };
        ending.flight.run([&] {
            const bool live = !ending.stopping && unrepaired();
            auto latest = Access::live;
            bool repaired = false;
            const auto permitted = [&] {
                host.stopping = ending.stopping || panel.changing();
                const bool access = host.live(worker);
                latest = host.last;
                repaired = !unrepaired();
                return access && !repaired;
            };
            const auto refused = [&] {
                if (repaired && latest == Access::live) return;
                ending.stop(StopCause::media);
            };
            if (live) {
                const bool sent = carry_frame([&] {
                    run(calls.creating);
                    return true;
                }, [&] {
                    return deliver_frame(permitted, [&] {
                        ending.log.push_back("copied");
                        run(calls.copying);
                    }, [&] {
                        ending.log.push_back("posted");
                        return true;
                    }, [&] { ending.log.push_back("wiped"); });
                }, refused, [&] {
                    run(calls.releasing);
                    ending.log.push_back("released");
                });
                if (!sent) refused();
            } else {
                ending.log.push_back("idle");
            }
            if (repaired && latest == Access::live && !ending.stopping) ending.log.push_back("idle");
            ending.log.push_back("cleared");
        }, [&] {
            if (ending.stopping) ending.finish();
        });
        ending.finish();
        return std::pair{ending.first.cause(), ending.log};
    };

    const Step repair = [](RequestPresentation& panel, SyntheticStop&) {
        expect(panel.repair([] { return true; }), "a fleeting failure is repaired");
    };
    const Step failed_repair = [](RequestPresentation& panel, SyntheticStop& ending) {
        expect(!panel.repair([&] {
            ending.stop(StopCause::indicator_occluded);
            return false;
        }), "a persistent cover ends the repair with an occlusion");
    };
    const Step click_stop = [](RequestPresentation&, SyntheticStop& ending) {
        ending.log.push_back("click");
        ending.stop(StopCause::local_stop);
    };
    using Result = std::pair<std::optional<StopCause>, Log>;
    const std::optional<StopCause> none;
    expect(deliver({}) == Result{none, Log{"copied", "posted", "released", "cleared"}},
           "without a repair the frame is posted and nothing stops");
    expect(deliver({repair}) == Result{none, Log{"idle", "cleared"}},
           "a frame requested before a repair is answered with idle, and its pixels are never copied");
    Calls in_creation;
    in_creation.creating = repair;
    expect(deliver(in_creation) == Result{none, Log{"released", "idle", "cleared"}},
           "a repair while the buffer is prepared copies nothing, releases the buffer, then answers idle");
    Calls in_copy;
    in_copy.copying = repair;
    expect(deliver(in_copy) == Result{none, Log{"copied", "wiped", "released", "idle", "cleared"}},
           "a repair after the copy wipes it before the buffer is released, then answers idle");
    in_creation.releasing = click_stop;
    expect(deliver(in_creation) == Result{StopCause::local_stop,
           Log{"click", "revoked", "shown", "released", "cleared", "local-stop", "stopped"}},
           "a click inside the release of a refused frame is the first cause, and no idle or receipt overtakes the release");
    Calls failed;
    failed.creating = failed_repair;
    expect(deliver(failed) == Result{StopCause::indicator_occluded,
           Log{"revoked", "shown", "released", "cleared", "no intent", "stopped"}},
           "a repair that fails inside the frame keeps the occlusion as the cause, and the receipt follows the release");
}

// Messages whose own view calls ran a whole repair before they reached the host. The snapshot was read
// first, so each is stale: movement, presses and the wheel are dropped, an up or release still releases
// held input, a frame demand gets idle once, and Stop still stops at once. Fresh messages are served.
void stale_ingress() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    const auto key = [](std::uint32_t code, std::uint32_t down) { return Packet{PacketType::key, code, down}; };
    SyntheticRepair host;
    const auto repaired = [&] {
        expect(host.panel.repair([] { return true; }) && !host.panel.changing(), "a repair completes inside the view's calls");
    };
    const auto quiet = [] {};

    host.keys.down = {true};
    for (const auto& input : {key(1, 1), *parse_packet(L"move 9 9"), *parse_packet(L"wheel 120"), *parse_packet(L"button 0 1")}) {
        host.arrive(input, repaired);
    }
    expect(host.log.empty() && host.keys.down[0] && !host.stopping && !host.gate.pending(),
           "stale presses, movement and the wheel are dropped without a queue, and held input stays held");
    host.arrive(key(0, 0), repaired);
    expect(host.log == Log{"up 0"} && host.keys.empty(), "a stale up releases all held input");
    host.arrive(Packet{PacketType::frame}, repaired);
    expect(host.log == Log{"up 0", "idle"} && !host.gate.pending(), "a stale frame demand is answered once with idle");

    host.arrive(key(2, 1), quiet);
    host.arrive(*parse_packet(L"move 9 9"), quiet);
    host.arrive(Packet{PacketType::frame}, quiet);
    expect(host.log == Log{"up 0", "idle", "press 2", "input", "capture"},
           "messages that began to arrive after the repair are injected or captured as before");
    host.arrive(Packet{PacketType::release}, repaired);
    expect(host.log == Log{"up 0", "idle", "press 2", "input", "capture", "up 2"} && host.keys.empty(),
           "a stale release still settles held input");

    // A message that began to arrive while a repair was underway is stale even if no other repair follows.
    host.keys.down = {true};
    expect(host.panel.repair([&] {
        host.placing = host.panel.changing();
        host.arrive(key(3, 1), quiet);
        host.arrive(key(0, 0), quiet);
        return true;
    }), "the repair returns");
    host.placing = host.panel.changing();
    host.gate.settle(host.placing, [&] { host.release(); });
    expect(host.log.back() == "up 0" && host.keys.empty() && !host.gate.pending(),
           "inside the repair the press is dropped, and the owed up releases after it");

    host.arrive(Packet{PacketType::stop}, repaired);
    const auto stopped = host.log.size();
    host.arrive(key(4, 1), quiet);
    host.arrive(Packet{PacketType::frame}, quiet);
    expect(host.first.cause() == StopCause::page_stop && host.log.size() == stopped && host.log.back() == "stopped",
           "a stale Stop stops at once, and nothing is served afterward");
}

// The one frame demand that waited at the gate during an ordinary placement. A repair after it began to
// arrive, before the drain or during the drain's earlier work, makes it stale: it gets idle once, never
// a capture. A demand admitted again meanwhile is the same obligation, and nothing answers after a stop.
void deferred_frame() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    const auto waiting = [](SyntheticRepair& host, const std::function<void()>& meanwhile) {
        expect(host.panel.update([&] {
            host.placing = host.panel.changing();
            host.deliver(Packet{PacketType::frame});
            meanwhile();
            return true;
        }), "the placement returns");
        host.placing = host.panel.changing();
        expect(host.gate.pending(), "the demand waits for the drain");
    };
    const auto repair = [](SyntheticRepair& host) {
        expect(host.panel.repair([] { return true; }), "a fleeting failure is repaired");
    };

    SyntheticRepair fresh;
    waiting(fresh, [] {});
    fresh.drain();
    expect(fresh.log == Log{"capture"} && !fresh.gate.pending(), "without a repair the demand is captured once");

    SyntheticRepair before;
    waiting(before, [] {});
    repair(before);
    before.drain();
    expect(before.log == Log{"idle"} && !before.gate.pending(), "a repair before the drain makes the demand idle once");

    SyntheticRepair nested;
    waiting(nested, [&] { repair(nested); });
    nested.drain();
    expect(nested.log == Log{"idle"}, "a repair later in the same placement makes the demand idle once");

    SyntheticRepair inside;
    expect(inside.panel.repair([&] {
        inside.placing = inside.panel.changing();
        inside.deliver(Packet{PacketType::frame});
        return true;
    }), "the repair returns");
    inside.placing = inside.panel.changing();
    inside.drain();
    expect(inside.log == Log{"idle"} && !inside.gate.pending(), "a demand that arrived inside a repair is idle once");

    SyntheticRepair taken;
    waiting(taken, [] {});
    taken.earlier = [&] {
        repair(taken);
        taken.deliver(Packet{PacketType::frame});
    };
    taken.drain();
    expect(taken.log == Log{"idle"} && !taken.gate.pending(),
           "a repair in the drain's earlier work, after the take, makes the demand idle once, and the same demand "
           "admitted again meanwhile gets no second answer");

    SyntheticRepair repeated;
    waiting(repeated, [] {});
    repeated.earlier = [&] { repeated.deliver(Packet{PacketType::frame}); };
    repeated.drain();
    expect(repeated.log == Log{"capture"} && !repeated.gate.pending(), "a demand admitted again during the drain is answered once");

    SyntheticRepair expired;
    waiting(expired, [] {});
    repair(expired);
    expired.access.linked = false;
    expired.drain();
    expect(expired.first.cause() == StopCause::link_ended &&
           std::find(expired.log.begin(), expired.log.end(), "idle") == expired.log.end(),
           "a stale demand whose link ended gets no idle: the access check stops the session first");

    SyntheticRepair ended;
    waiting(ended, [] {});
    expect(!ended.panel.repair([&] {
        ended.stop(StopCause::indicator_occluded);
        return false;
    }), "a persistent cover ends the repair");
    ended.drain();
    expect(ended.log == Log{"revoked", "shown", "no intent", "stopped"}, "after a stop the demand gets neither idle nor pixels");
}

// The page keeps one frame demand outstanding, and each gets exactly one answer. The first claims it with its
// snapshot, through any deferral, the checks and a capture. A repeat is ignored until the answer begins,
// directly before its pixels or idle are posted, so the page's next demand can arrive inside that post.
// Stop clears the claim, and no idle or pixels are posted after it.
void frame_demand() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    const Packet demand{PacketType::frame};
    const auto repair = [](SyntheticRepair& host) {
        expect(host.panel.repair([] { return true; }), "a fleeting failure is repaired");
    };

    InlineGate gate;
    const Ingress first{}, later{1, false};
    expect(gate.admit(demand, 1'000, first) == Inline::defer && gate.admit(demand, 1'000, later) == Inline::defer,
           "an inline demand claims the page's one demand, and a repeat is the same demand");
    const auto owed = gate.take(false);
    expect(owed && owed->frame == first && !gate.pending(), "the claimed demand drains once, with the first snapshot");
    expect(!gate.claim_frame(later) && gate.admit(demand, 1'000, later) == Inline::defer && !gate.pending(),
           "until its answer begins, a drained demand stays claimed and a repeat is ignored");
    gate.answer_frame();
    expect(gate.claim_frame(later) && !gate.claim_frame(first), "once the answer begins, the next demand is claimed");
    gate.clear();
    expect(gate.claim_frame(first), "Stop clears the claim");

    SyntheticRepair repeated;
    repeated.failing = true;
    repeated.during = [&] { repeated.deliver(demand); };
    repeated.deliver(demand);
    expect(repeated.log == Log{"idle"} && !repeated.gate.pending(),
           "a repeat inside the repair of the demand's own checks is not deferred, and the demand is idle once");
    repeated.drain();
    repeated.deliver(demand);
    expect(repeated.log == Log{"idle", "capture"}, "the drain answers nothing more, and the next demand is served");

    SyntheticRepair deferred;
    expect(deferred.panel.update([&] {
        deferred.placing = deferred.panel.changing();
        deferred.deliver(demand);
        return deferred.panel.repair([] { return true; });
    }), "the placement and its repair return");
    deferred.placing = deferred.panel.changing();
    deferred.deliver(demand);
    expect(deferred.log.empty() && deferred.gate.pending(), "a repeat after the placement but before the drain is ignored");
    deferred.drain();
    expect(deferred.log == Log{"idle"} && !deferred.gate.pending(), "the deferred stale demand is answered once, with idle");

    SyntheticRepair prepared;
    prepared.deliver(demand);
    prepared.preparing = [&] { prepared.deliver(demand); };
    prepared.capture();
    prepared.deliver(demand);
    expect(prepared.log == Log{"capture", "copied", "pixels", "released", "cleared", "capture"},
           "a repeat while the buffer is prepared gets no answer, and the next demand after the pixels is served");

    SyntheticRepair pixels;
    pixels.deliver(demand);
    pixels.posting = [&] { pixels.deliver(demand); };
    pixels.capture();
    expect(pixels.log == Log{"capture", "copied", "pixels", "capture", "released", "cleared"} && pixels.capturing,
           "the next demand inside the pixel post is served, and the buffer is still released after the post");
    pixels.capture();
    expect(pixels.log == Log{"capture", "copied", "pixels", "capture", "released", "cleared", "copied", "pixels", "released",
                             "cleared"}, "each demand gets its own pixels once");

    SyntheticRepair idled;
    idled.posting = [&] { idled.deliver(demand); };
    idled.arrive(demand, [&] { repair(idled); });
    expect(idled.log == Log{"idle"} && idled.gate.pending(), "the next demand inside the idle post is claimed and deferred");
    idled.drain();
    expect(idled.log == Log{"idle", "capture"} && !idled.gate.pending(), "and it is then served once");

    SyntheticRepair refused;
    refused.deliver(demand);
    refused.preparing = [&] { repair(refused); };
    refused.viewing = [&] { refused.deliver(demand); };
    refused.capture();
    refused.drain();
    expect(refused.log == Log{"capture", "released", "idle", "cleared"} && !refused.gate.pending(),
           "pixels refused by a repair keep the demand until the idle that answers it, and a repeat before it gets nothing");

    SyntheticRepair viewed;
    expect(viewed.order.post_ticket([] { return true; }), "the ticket is delivered before any frame");
    viewed.viewing = [&] { viewed.stop(StopCause::local_stop); };
    viewed.arrive(demand, [&] { repair(viewed); });
    viewed.deliver(demand);
    expect(viewed.first.cause() == StopCause::local_stop && viewed.log == Log{"revoked", "shown", "local-stop", "stopped"} &&
           viewed.gate.claim_frame({}), "a Stop inside the check before an idle clears the claim, and no idle is posted");

    SyntheticRepair unlinked;
    unlinked.viewing = [&] { unlinked.access.linked = false; };
    unlinked.arrive(demand, [&] { repair(unlinked); });
    expect(unlinked.first.cause() == StopCause::link_ended &&
           std::find(unlinked.log.begin(), unlinked.log.end(), "idle") == unlinked.log.end(),
           "a link that ends inside the check before an idle stops with its own cause, and no idle is posted");

    SyntheticRepair fallback;
    expect(fallback.order.post_ticket([] { return true; }), "the ticket is delivered before any frame");
    fallback.deliver(demand);
    fallback.keys.down = {true};
    fallback.preparing = [&] { repair(fallback); };
    fallback.viewing = [&] { fallback.stop(StopCause::local_stop); };
    fallback.capture();
    expect(fallback.first.cause() == StopCause::local_stop &&
           fallback.log == Log{"capture", "released", "revoked", "up 0", "shown", "cleared", "local-stop", "stopped"},
           "a Stop inside the check before the idle for refused pixels posts neither, releases held input at once, "
           "and the receipt follows the buffer release and the wipe");
}

// A pixel demand's claim ends only on the post itself, directly before the buffer is posted. Neither permission
// check ends it, before or after the copy, so a repeat through preparation and copy is ignored, and refused
// pixels keep it through the wipe and the release until their idle or a stop.
void frame_claim_boundary() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    const Packet demand{PacketType::frame};
    const auto repair = [](SyntheticRepair& host) {
        expect(host.panel.repair([] { return true; }), "a fleeting failure is repaired");
    };
    const auto before = [](const Log& log, const char* earlier, const char* later) {
        const auto found = std::find(log.begin(), log.end(), earlier);
        return found != log.end() && std::find(found, log.end(), later) != log.end();
    };

    SyntheticRepair copied;
    copied.deliver(demand);
    copied.preparing = [&] { copied.deliver(demand); };
    copied.copying = [&] {
        expect(!copied.gate.claim_frame({}), "the check before the copy leaves the demand claimed");
        copied.deliver(demand);
    };
    copied.capture();
    expect(copied.log == Log{"capture", "copied", "pixels", "released", "cleared"} && !copied.capturing,
           "a repeat while the buffer is prepared or copied gets no answer and requests no capture");
    copied.deliver(demand);
    expect(copied.log == Log{"capture", "copied", "pixels", "released", "cleared", "capture"},
           "the post ended the claim, so the page's next demand is served");

    SyntheticRepair wiped;
    wiped.deliver(demand);
    wiped.copying = [&] {
        repair(wiped);
        wiped.deliver(demand);
    };
    wiped.releasing = [&] { wiped.deliver(demand); };
    wiped.capture();
    expect(wiped.log == Log{"capture", "copied", "wiped", "released", "idle", "cleared"} && !wiped.stopping &&
           !wiped.capturing, "pixels refused after the copy are wiped and keep the claim through the release, so "
           "repeats get no answer, and one idle answers the demand");
    wiped.deliver(demand);
    expect(wiped.log.back() == "capture", "the idle ended the claim, so the page's next demand is served");

    SyntheticRepair rejected;
    expect(rejected.order.post_ticket([] { return true; }), "the ticket is delivered before any frame");
    rejected.deliver(demand);
    rejected.rejecting = true;
    rejected.capture();
    rejected.deliver(demand);
    expect(rejected.first.cause() == StopCause::media && rejected.log.size() >= 5 &&
           Log(rejected.log.begin(), rejected.log.begin() + 5) == Log{"capture", "copied", "pixels", "wiped", "revoked"} &&
           before(rejected.log, "revoked", "released") && std::count(rejected.log.begin(), rejected.log.end(), "capture") == 1 &&
           std::find(rejected.log.begin(), rejected.log.end(), "idle") == rejected.log.end(),
           "a post that fails after the claim ended wipes the copy and stops with the media cause before the buffer "
           "is released, and nothing answers afterward");
}

// A managed idle is held, after the view's own check, to the production decision for the access it began with.
// Each loss below leaves the link and the desktop live, so the ticket alone would still allow the idle: a session
// lease that ran out, a shorter worker lease that ran out, and a worker that ended. Each suppresses the idle with
// its own first cause, for a demand's own idle and for both capture fallbacks, and a Stop inside the check wins.
// A session before its first lease has no worker, and it still answers on its ticket.
void idle_after_trust() {
    using namespace frontera::managed;
    using Log = std::vector<std::string>;
    const Packet demand{PacketType::frame};
    const auto repair = [](SyntheticRepair& host) {
        expect(host.panel.repair([] { return true; }), "a fleeting failure is repaired");
    };
    const auto idled = [](const Log& log) { return std::find(log.begin(), log.end(), "idle") != log.end(); };
    const auto before = [](const Log& log, const char* earlier, const char* later) {
        const auto found = std::find(log.begin(), log.end(), earlier);
        return found != log.end() && std::find(found, log.end(), later) != log.end();
    };

    SyntheticAccess early;
    early.worker.reset();
    early.session = Session{};
    expect(early.session.request(early.now) && early.session.approve(early.now) && early.idle(nullptr),
           "a granted session before its first lease has no worker, and its idle needs only the ticket");
    early.linked = false;
    expect(!early.idle(nullptr) && early.last == Access::link_ended, "that ticket must still be live");

    SyntheticAccess vanished;
    const auto* destroyed = vanished.worker.get();
    vanished.worker.reset();
    expect(vanished.ticket() && !vanished.idle(destroyed) && vanished.last == Access::gone,
           "an idle that began with a worker that is gone is refused, never answered on the ticket, and the worker is not used");
    SyntheticAccess replaced;
    const auto* original = replaced.worker.get();
    const auto kept = std::exchange(replaced.worker, std::make_unique<SyntheticWorker>(60'000));
    expect(kept.get() == original && !replaced.idle(original) && replaced.last == Access::gone,
           "another worker cannot answer for the one the idle began with");
    SyntheticAccess appeared;
    expect(!appeared.idle(nullptr) && appeared.last == Access::gone, "nor can a worker that was not there as the idle began");

    using Loss = std::function<void(SyntheticAccess&)>;
    const struct { Loss end; StopCause cause; } losses[] = {
        {[](SyntheticAccess& target) { target.now = 8'000; }, StopCause::session_expired},
        {[](SyntheticAccess& target) {
            expect(target.worker->state.renew(5'000, target.now), "the worker lease can be shorter than the session lease");
            target.now = 5'000;
        }, StopCause::worker_expired},
        {[](SyntheticAccess& target) { target.worker->state.end(CaptureEnd::duplication_read); }, StopCause::duplication_read},
    };
    for (const auto& loss : losses) {
        const auto lose_inside = [&](SyntheticRepair& target) {
            loss.end(target.access);
            expect(target.access.ticket(), "the link and the desktop stay live, so the ticket alone would allow idle");
        };

        SyntheticRepair answered;
        expect(answered.order.post_ticket([] { return true; }), "the ticket is delivered before any frame");
        answered.viewing = [&] { lose_inside(answered); };
        answered.arrive(demand, [&] { repair(answered); });
        expect(answered.first.cause() == loss.cause && !idled(answered.log) && answered.gate.claim_frame({}),
               "a demand's own idle is refused after the view's check with the loss's own cause, and the stop ends the claim");

        SyntheticRepair unanswered;
        expect(unanswered.order.post_ticket([] { return true; }), "the ticket is delivered before any frame");
        unanswered.deliver(demand);
        repair(unanswered);
        unanswered.viewing = [&] { lose_inside(unanswered); };
        unanswered.capture();
        expect(unanswered.first.cause() == loss.cause && !idled(unanswered.log) && before(unanswered.log, "revoked", "cleared"),
               "the idle for a capture refused before its buffer is refused with the loss's own cause");

        SyntheticRepair fallback;
        expect(fallback.order.post_ticket([] { return true; }), "the ticket is delivered before any frame");
        fallback.deliver(demand);
        fallback.preparing = [&] { repair(fallback); };
        fallback.releasing = [&] { fallback.deliver(demand); };
        fallback.viewing = [&] { lose_inside(fallback); };
        fallback.capture();
        expect(fallback.first.cause() == loss.cause && !idled(fallback.log) && before(fallback.log, "released", "revoked") &&
               std::count(fallback.log.begin(), fallback.log.end(), "capture") == 1,
               "the idle after refused pixels' buffer release is refused with the loss's own cause, and a repeat during "
               "the release got nothing");

        SyntheticRepair stopped;
        stopped.viewing = [&] {
            stopped.stop(StopCause::local_stop);
            lose_inside(stopped);
        };
        stopped.arrive(demand, [&] { repair(stopped); });
        expect(stopped.first.cause() == StopCause::local_stop && !idled(stopped.log),
               "a Stop inside the view's check stays the first cause over a later loss, and no idle is posted");
    }

    SyntheticRepair both;
    both.viewing = [&] {
        both.access.now = 8'000;
        both.access.worker->state.end(CaptureEnd::duplication_read);
    };
    both.arrive(demand, [&] { repair(both); });
    expect(both.first.cause() == StopCause::duplication_read && !idled(both.log),
           "a worker that ended keeps its own cause over a session lease that ran out with it");

    SyntheticRepair granted;
    granted.access.worker.reset();
    granted.access.session = Session{};
    expect(granted.access.session.request(granted.access.now) && granted.access.session.approve(granted.access.now),
           "the session is granted, before its first lease");
    granted.viewing = [&] { expect(granted.access.ticket(), "the ticket stays live through the view's check"); };
    granted.deliver(demand);
    expect(granted.log == Log{"idle"} && !granted.stopping && granted.gate.claim_frame({}),
           "a demand before the first lease is still answered with idle on the ticket alone, which ends its claim");
}

} // namespace

int main() {
    protocol();
    lifecycle();
    coordinates();
    indicator_geometry();
    managed_host_boundary();
    managed_window_lifetime();
    request_presentation();
    compact_panel();
    capture_terminal_causes();
    managed_stop_contract();
    inline_placement();
    held_input_release();
    reentrant_access();
    stop_ordering();
    link_loss_before_post();
    frame_loss_before_release();
    view_loss();
    nested_release();
    deferred_link();
    inline_lease();
    owed_release_order();
    nested_settlement();
    stop_publication();
    panel_inspection();
    panel_walk();
    panel_region();
    panel_recovery();
    repair_transaction();
    repaired_input();
    repaired_frame();
    stale_ingress();
    deferred_frame();
    frame_demand();
    frame_claim_boundary();
    idle_after_trust();
    std::cout << "Frontera protocol, leases, coordinates, and managed panel boundaries passed.\n";
    std::cout << "Managed stop causes and inline placement obligations passed.\n";
    std::cout << "Held input release, reentrant access, stop order, link loss before a post, frame loss before a release, "
                 "deferred link and lease, and publication retries passed.\n";
    std::cout << "View loss causes, closed views, and releases nested in a frame, packet, settlement or cleanup passed.\n";
    std::cout << "Panel inspection results, the walk to a confirmed top, scan limits, the one recheck on unchanged ground, "
                 "and input and frames around a repair or a stale message passed.\n";
}
