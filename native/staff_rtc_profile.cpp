// Only the approved overlay adapter. A physical LAN, another VPN and IPv6
// can coexist. No DNS, discovery packets, firewall changes or wildcard bind.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "staff_rtc_peer.hpp"

#define FC_STRING_INNER(x) #x
#define FC_STRING(x) FC_STRING_INNER(x)
#ifndef FRONTERA_RTC_PAIR_SHA256
#define FRONTERA_RTC_PAIR_SHA256 disabled
#endif

namespace frontera::staff_peer {
RtcProfile private_profile() {
    constexpr auto pin = FC_STRING(FRONTERA_RTC_PAIR_SHA256);
    if (std::string_view(pin).size() != 64) return {};
    constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG size = 16384;
    std::vector<std::uint64_t> storage;
    IP_ADAPTER_ADDRESSES* first{};
    for (int n = 0; n != 2; ++n) {
        if (!size || size > 1024 * 1024) return {};
        storage.resize((size + 7u) / 8u);
        first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        const auto result = GetAdaptersAddresses(AF_INET, flags, nullptr, first, &size);
        if (result == ERROR_SUCCESS) break;
        if (result != ERROR_BUFFER_OVERFLOW || n) return {};
    }
    RtcProfile p;

    for (auto* a = first; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if ((!a->FriendlyName || _wcsicmp(a->FriendlyName, L"Tailscale")) &&
            (!a->Description || _wcsicmp(a->Description, L"Tailscale Tunnel"))) continue;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr) return {};
            if (u->Address.lpSockaddr->sa_family == AF_INET6) continue; // Socket binds exactly one IPv4.
            if (!p.local.empty() || u->Address.lpSockaddr->sa_family != AF_INET || u->DadState != IpDadStatePreferred) return {};
            const auto address = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
            char value[INET_ADDRSTRLEN]{};
            if (!InetNtopA(AF_INET, &address->sin_addr, value, sizeof(value))) return {};
            p = {value, u->OnLinkPrefixLength, pin, a->IfIndex};
        }
    }
    return p.qualified() ? p : RtcProfile{};
}
bool pilot_route(const RtcProfile& profile, std::string_view candidate) {
    for (int i = 0; i != 4; ++i) {
        const auto at = candidate.find(' ');
        if (at == candidate.npos) return false;
        candidate.remove_prefix(at + 1);
    }
    const std::string remote(candidate.substr(0, candidate.find(' ')));
    if (!profile.allows(remote)) return false;
    SOCKADDR_INET dest{}, source{}, best{};
    dest.si_family = source.si_family = AF_INET;
    MIB_IPFORWARD_ROW2 row{};
    return InetPtonA(AF_INET, remote.c_str(), &dest.Ipv4.sin_addr) == 1 &&
        InetPtonA(AF_INET, profile.local.c_str(), &source.Ipv4.sin_addr) == 1 &&
        GetBestRoute2(nullptr, profile.interface_index, &source, &dest, 0, &row, &best) == NO_ERROR &&
        row.InterfaceIndex == profile.interface_index && best.Ipv4.sin_addr.s_addr == source.Ipv4.sin_addr.s_addr;
}
} // namespace frontera::staff_peer
