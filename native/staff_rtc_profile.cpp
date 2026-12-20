// LocalService only. No DNS queries, sockets, profile files or route discovery.
// The only eligible profile is a single up physical LAN with one private IPv4
// unicast address. An ambiguous profile cannot be made safe by filtering SDP.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "staff_rtc_peer.hpp"

namespace frontera::staff_peer {
RtcProfile private_profile() {
    constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
    ULONG size = 16384;
    std::vector<std::uint64_t> storage;
    IP_ADAPTER_ADDRESSES* first{};
    for (int n = 0; n != 2; ++n) {
        if (!size || size > 1024 * 1024) return {};
        storage.resize((size + 7u) / 8u);
        first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        const auto result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, first, &size);
        if (result == ERROR_SUCCESS) break;
        if (result != ERROR_BUFFER_OVERFLOW || n) return {};
    }
    RtcProfile p;
    bool seen = false;
    for (auto* a = first; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (seen || (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211)) return {};
        seen = true;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr) return {};
            if (u->Address.lpSockaddr->sa_family == AF_INET6) continue; // Socket binds exactly one IPv4.
            if (!p.local.empty() || u->Address.lpSockaddr->sa_family != AF_INET || u->DadState != IpDadStatePreferred) return {};
            const auto address = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
            char value[INET_ADDRSTRLEN]{};
            if (!InetNtopA(AF_INET, &address->sin_addr, value, sizeof(value))) return {};
            p = {value, u->OnLinkPrefixLength};
        }
    }
    return p.qualified() ? p : RtcProfile{};
}
} // namespace frontera::staff_peer
