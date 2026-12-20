// Test-only address translation. The two synthetic overlay names never reach
// the network. The library binds loopback and sees only the pinned line port.
#if !defined(FRONTERA_TEST_CERTIFICATE) || !defined(FRONTERA_LINE_RTC)
#error For the isolated line fixture only
#endif
#include "../../../native/staff_rtc_peer.hpp"
#include <windows.h>
#include <iostream>
#include <sstream>
#include <cstdlib>
using namespace frontera::staff_peer;
namespace {
unsigned gateway{}, mapped{};
constexpr auto loop = "127.0.0.1", host = "100.64.0.1", viewer = "100.64.0.2";

unsigned translate(std::string& s, const char* from, const char* to, unsigned expected) {
    std::istringstream in(s);
    std::string foundation, component, udp, priority, addr;
    unsigned port{};
    if (!(in >> foundation >> component >> udp >> priority >> addr >> port) ||
        addr != from || port < 49152 || port > 65535 || (expected && port != expected)) return 0;
    const auto i = s.find(" " + addr + " ");
    if (i == s.npos) return 0;
    s.replace(i + 1, addr.size(), to);
    return port;
}

class ThroughLine final : public RtcPort {
    std::unique_ptr<RtcPort> port = private_rtc().create();
    unsigned bound{};
    bool mapped_local(std::string& s) {
        if (translate(s, loop, host, bound)) {
            const auto i = s.find(" " + std::to_string(bound) + " typ host");
            if (i == s.npos) return false;
            s.replace(i+1, 5, std::to_string(mapped));
            return true;
        }
        if (!translate(s, loop, host, mapped)) return false;
        const auto i = s.find(" typ prflx");
        if (i == s.npos) return false;
        s.replace(i, s.size()-i, " typ host");
        return true;
    }
public:
    bool start(const RtcProfile& profile) override { return port->start(profile); }
    bool answer(View sdp) override { return port->answer(sdp); }
    bool candidate(std::string_view candidate, std::string_view mid) override {
        std::string s(candidate);
        return translate(s, viewer, loop, gateway) && port->candidate(s, mid);
    }
    std::optional<RtcEvent> next() override {
        auto e = port->next();
        if (!e) return e;
        if (e->kind == RtcEvent::candidate) {
            std::string s(e->data.begin(), e->data.end());
            if (bound || !(bound = translate(s, loop, loop, 0)) || !mapped_local(s)) return RtcEvent{};
            std::cout << "line-bind " << bound << std::endl;
            e->data.assign(s.begin(), s.end());
        } else if (e->kind == RtcEvent::connected) {
            if (!bound || !mapped_local(e->local) ||
                !translate(e->remote, loop, viewer, gateway)) {
                std::cout << "line-mismatch" << std::endl;
                return RtcEvent{};
            }
            std::cout << "line-pair" << std::endl;
        } else if (e->kind == RtcEvent::failed) {
            std::cout << "line-failed" << std::endl;
        } else if (e->kind == RtcEvent::probe) {
            std::cout << "line-probe" << std::endl;
        }
        return e;
    }
    std::size_t buffered() override { return port->buffered(); }
    bool send(View wire, bool probe) override { return port->send(wire, probe); }
    void close() override { port->close(); }
    bool settled() override { return port->settled(); }
};
std::unique_ptr<RtcPort> create_line() { return std::make_unique<ThroughLine>(); }
}
namespace frontera::staff_peer {
RtcProfile private_profile() {
    return {host, 32, "1c7ea2ff8729b243fe5b8499b962b8e6d039a7c687fb0764e39fb03c5dee2647", 1};
}
bool pilot_route(const RtcProfile&, std::string_view candidate) {
    std::string s(candidate);
    return gateway && translate(s, loop, loop, gateway);
}
}
RtcOptions line_rtc() {
    char text[8]{};
    if (GetEnvironmentVariableA("FRONTERA_LINE_GATE", text, sizeof(text)) != 5) return {};
    gateway = static_cast<unsigned>(std::atoi(text));
    if (GetEnvironmentVariableA("FRONTERA_LINE_LISTEN", text, sizeof(text)) != 5) return {};
    mapped = static_cast<unsigned>(std::atoi(text));
    if (gateway < 49152 || gateway > 65535 || mapped < 49152 || mapped > 65535) return {};
    return {private_profile(), create_line};
}
