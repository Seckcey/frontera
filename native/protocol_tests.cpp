#include "protocol.hpp"

#include <cstdlib>
#include <iostream>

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

} // namespace

int main() {
    protocol();
    lifecycle();
    coordinates();
    std::cout << "Frontera protocol, lease, and coordinate tests passed.\n";
}
