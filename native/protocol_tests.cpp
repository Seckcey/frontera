#include "capture_state.hpp"
#include "protocol.hpp"
#include "indicator.hpp"
#include "managed_host.hpp"
#include "managed_panel.hpp"
#include "managed_stop.hpp"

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
    std::cout << "Frontera protocol, leases, coordinates, and managed panel boundaries passed.\n";
    std::cout << "Managed stop causes and inline placement obligations passed.\n";
    std::cout << "Held input release, reentrant access, stop order, link loss before a post, frame loss before a release, "
                 "deferred link and lease, and publication retries passed.\n";
    std::cout << "View loss causes, closed views, and releases nested in a frame, packet, settlement or cleanup passed.\n";
}
