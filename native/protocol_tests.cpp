#include "protocol.hpp"
#include "indicator.hpp"
#include "managed_host.hpp"

#include <cstdlib>
#include <iostream>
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
    enum class Step { raise, lower, show, verify };
    std::vector<Step> steps;
    const auto position = [&](RequestStacking change) {
        steps.push_back(change == RequestStacking::show_topmost ? Step::raise : Step::lower);
        return true;
    };
    const auto show = [&] { steps.push_back(Step::show); return true; };
    const auto verify = [&] { steps.push_back(Step::verify); return true; };

    RequestPresentation normal(Opening::manual);
    expect(normal.may_start() && !normal.present(position) && normal.show_verified_banner(position, show, verify),
           "manual managed and attended openings never change main-window stacking");
    normal.stop(position);
    expect(steps == std::vector{Step::show, Step::verify}, "normal openings only show and verify the existing banner");

    steps.clear();
    RequestPresentation request(Opening::request);
    expect(!request.may_start() && !request.show_verified_banner(position, show, verify) && steps.empty(),
           "on-demand startup and handoff wait for a successfully presented request");
    expect(request.present(position) && request.may_start() && !request.present(position),
           "request promotion is one-shot");
    expect(request.show_verified_banner(position, show, verify) && !request.may_start() && !request.present(position),
           "active sharing leaves the main window at ordinary stacking");
    request.stop(position);
    expect(steps == std::vector{Step::raise, Step::lower, Step::show, Step::verify},
           "the owned banner is raised and verified only after the main window returns to normal");

    steps.clear();
    RequestPresentation stopped_early(Opening::request);
    stopped_early.stop(position);
    expect(!stopped_early.present(position) && !stopped_early.may_start() &&
           !stopped_early.show_verified_banner(position, show, verify) && steps.empty(),
           "Stop during initial layout prevents promotion, startup and handoff");

    RequestPresentation stopped_while_waiting(Opening::request);
    expect(stopped_while_waiting.present(position), "the waiting request starts with ordinary windows below it");
    stopped_while_waiting.stop(position);
    stopped_while_waiting.stop(position);
    expect(!stopped_while_waiting.may_start() && !stopped_while_waiting.show_verified_banner(position, show, verify) &&
           steps == std::vector{Step::raise, Step::lower}, "Stop while waiting immediately restores ordinary stacking once");

    steps.clear();
    RequestPresentation stopped_during_raise(Opening::request);
    const auto abort_raise = [&](RequestStacking change) {
        position(change);
        if (change == RequestStacking::show_topmost) {
            expect(stopped_during_raise.changing(), "promotion remains in flight during synchronous window messages");
            stopped_during_raise.stop(position);
            expect(!stopped_during_raise.may_start() && steps.size() == 1, "Stop defers demotion until promotion returns");
        }
        return true;
    };
    expect(!stopped_during_raise.present(abort_raise) && !stopped_during_raise.may_start() &&
           steps == std::vector{Step::raise, Step::lower}, "reentrant Stop restores once after promotion");

    steps.clear();
    RequestPresentation stopped_during_restore(Opening::request);
    expect(stopped_during_restore.present(position), "present the request before testing reentrant loss");
    const auto abort_restore = [&](RequestStacking change) {
        position(change);
        expect(stopped_during_restore.changing(), "demotion remains in flight during synchronous window messages");
        stopped_during_restore.stop(position);
        return true;
    };
    expect(!stopped_during_restore.show_verified_banner(abort_restore, show, verify) &&
           steps == std::vector{Step::raise, Step::lower}, "Stop during demotion cannot show the sharing banner");

    steps.clear();
    RequestPresentation failed_raise(Opening::request);
    const auto fail_raise = [&](RequestStacking change) {
        position(change);
        return change != RequestStacking::show_topmost;
    };
    expect(!failed_raise.present(fail_raise) && !failed_raise.may_start() && !failed_raise.restore_failed() &&
           steps == std::vector{Step::raise, Step::lower}, "failed promotion also unwinds any partial stacking change");

    steps.clear();
    RequestPresentation failed_restore(Opening::request);
    expect(failed_restore.present(position), "present the request before testing demotion failure");
    const auto fail_restore = [&](RequestStacking change) { position(change); return false; };
    expect(!failed_restore.show_verified_banner(fail_restore, show, verify) && failed_restore.restore_failed(),
           "failed demotion requests a terminal close and denies capture");
    failed_restore.stop(position);
    expect(!failed_restore.present(position) && steps == std::vector{Step::raise, Step::lower},
           "terminal stacking failure never retries promotion");

    steps.clear();
    RequestPresentation unusable_banner(Opening::request);
    const auto hidden_stop = [&] { verify(); return false; };
    expect(unusable_banner.present(position) && !unusable_banner.show_verified_banner(position, show, hidden_stop) &&
           steps == std::vector{Step::raise, Step::lower, Step::show, Step::verify},
           "successful stacking and banner display cannot grant capture with a covered or unusable Stop");

    steps.clear();
    RequestPresentation stopped_at_banner(Opening::request);
    const auto abort_banner = [&] {
        show();
        expect(stopped_at_banner.changing(), "banner positioning defers terminal UI cleanup");
        stopped_at_banner.stop(position);
        return true;
    };
    expect(stopped_at_banner.present(position) && !stopped_at_banner.show_verified_banner(position, abort_banner, verify) &&
           !stopped_at_banner.changing() && steps == std::vector{Step::raise, Step::lower, Step::show},
           "Stop during banner presentation cannot start capture");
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
    std::cout << "Frontera protocol, lease, coordinate, indicator, and managed host boundary tests passed.\n";
}
