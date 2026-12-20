#include "staff_rtc_peer.hpp"
#include "staff_direct_contract.hpp"
#include <charconv>
#include <set>

namespace frontera::staff_peer {
namespace {
using Text = std::string_view;
std::vector<Text> words(Text value, char separator = ' ') {
    std::vector<Text> out;
    for (;;) {
        const auto at = value.find(separator);
        if (!at || value.empty()) return {};
        out.push_back(value.substr(0, at));
        if (at == value.npos) return out;
        value.remove_prefix(at + 1);
    }
}
bool number(Text s, unsigned lo, unsigned hi, unsigned* value = nullptr) {
    unsigned n{};
    if (s.empty() || (s.size() > 1 && s.front() == '0')) return false;
    const auto result = std::from_chars(s.data(), s.data() + s.size(), n);
    if (result.ec != std::errc{} || result.ptr != s.data() + s.size() || n < lo || n > hi) return false;
    if (value) *value = n;
    return true;
}
bool token(Text s, std::size_t lo, std::size_t hi) {
    return s.size() >= lo && s.size() <= hi && s.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/") == Text::npos;
}
std::optional<unsigned> ipv4(Text s) {
    const auto parts = words(s, '.');
    if (parts.size() != 4) return {};
    unsigned address{};
    for (const auto part : parts) {
        unsigned octet{};
        if (!number(part, 0, 255, &octet)) return {};
        address = (address << 8) | octet;
    }

    return address;
}
bool fingerprint(Text value, Bytes& out) {
    if (!value.starts_with("sha-256 ")) return false;
    const auto parts = words(value.substr(8), ':');
    if (parts.size() != 32) return false;
    for (const auto part : parts) {
        unsigned n{};
        if (part.size() != 2) return false;
        const auto parsed = std::from_chars(part.data(), part.data() + 2, n, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != part.data() + 2) return false;
        out.push_back(static_cast<std::uint8_t>(n));
    }
    return direct::detail::nz(out);
}
}

bool RtcProfile::qualified() const {
    const auto ip = ipv4(local);
    return ip && (*ip >> 22) == 0x191 && prefix <= 32 && interface_index && pair_pin.size() == 64 &&
        pair_pin.find_first_not_of("0123456789abcdef") == std::string::npos;
}

bool RtcProfile::allows(Text remote) const {
    const auto ip = ipv4(remote);
    if (!qualified() || !ip || (*ip >> 22) != 0x191 || remote == local) return false;
    const std::string value = "FC03|" + local + "|" + std::string(remote);
    const auto hash = crypto::sha256(View(reinterpret_cast<const std::uint8_t*>(value.data()), value.size()));
    constexpr char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < hash.size(); ++i)
        if (pair_pin[2*i] != hex[hash[i] >> 4] || pair_pin[2*i+1] != hex[hash[i] & 15]) return false;
    return true;
}

bool candidate_ok(const RtcProfile& profile, Text value, bool local, Text username, bool selected) {
    if (!profile.qualified() || value.size() > 1024 || !value.starts_with("candidate:")) return false;
    const auto p = words(value.substr(10));
    if (p.size() < 8 || p.size() % 2 || !token(p[0], 1, 32) || p[1] != "1" || (p[2] != "udp" && p[2] != "UDP") ||
        !number(p[3], 1, 0x7fffffff) || !number(p[5], 49152, 65535) || p[6] != "typ" ||
        (p[7] != "host" && !(selected && !local && p[7] == "prflx"))) return false;
    if (local ? p[4] != profile.local : !profile.allows(p[4])) return false;
    std::set<Text> seen;
    for (std::size_t i = 8; i < p.size(); i += 2) {
        if (!seen.insert(p[i]).second) return false;
        if (p[i] == "ufrag") { if (p[i+1] != username) return false; }
        else if (p[i] == "generation") { if (p[i+1] != "0") return false; }
        else if (p[i] == "network-id" || p[i] == "network-cost") { if (!number(p[i+1], 0, 65535)) return false; }
        else return false; // Includes related addresses and ports, TCP options and DNS.
    }
    return true;
}

bool same_candidate(Text first, Text second) {
    const auto left = words(first), right = words(second);
    return left.size() >= 8 && right.size() >= 8 && left[4] == right[4] && left[5] == right[5];
}

std::optional<RtcDescription> description(View sdp, bool offer) {
    if (!direct::detail::signal(sdp, true)) return {};
    Text lines(reinterpret_cast<const char*>(sdp.data()), sdp.size());
    RtcDescription result;
    bool media = false;
    Text group;
    std::set<Text> seen;
    while (!lines.empty()) {
        const auto end = lines.find("\r\n");
        if (end == Text::npos) return {};
        const auto line = lines.substr(0, end);
        lines.remove_prefix(end + 2);
        if (line.size() < 2) return {};
        const auto colon = line.starts_with("a=") ? line.find(':') : 2;
        const auto field = line.substr(0, colon);
        const auto value = line.starts_with("a=") ? (colon == Text::npos ? Text{} : line.substr(colon+1)) : line.substr(2);
        if (!seen.insert(field).second) return {};
        if (line == "v=0" || line == "s=-" || line == "t=0 0") { if (media) return {}; }
        else if (field == "o=") {
            const auto p = words(value);
            if (media || p.size() != 6 || (p[0] != "-" && p[0] != "rtc") ||
                p[1].size() > 20 || p[2].size() > 20 || p[1].find_first_not_of("0123456789") != Text::npos ||
                p[2].find_first_not_of("0123456789") != Text::npos || p[3] != "IN" || p[4] != "IP4" ||
                (p[5] != "0.0.0.0" && p[5] != "127.0.0.1")) return {};
        } else if (line == "m=application 9 UDP/DTLS/SCTP webrtc-datachannel") media = true;
        else if (line == "c=IN IP4 0.0.0.0") { if (!media) return {}; }
        else if (field == "a=mid") { if (!media || !token(value, 1, 32)) return {}; result.mid = value; }
        else if (field == "a=group" && value.starts_with("BUNDLE ")) { if (media) return {}; group = value.substr(7); }
        else if (field == "a=fingerprint") { if (!fingerprint(value, result.fingerprint)) return {}; }
        else if (field == "a=setup") { if (offer ? value != "actpass" : value != "active" && value != "passive") return {}; }
        else if (field == "a=ice-ufrag") { if (!token(value, 4, 256)) return {}; result.username = value; }
        else if (field == "a=ice-pwd") { if (!token(value, 22, 256)) return {}; result.password = value; }
        else if (line == "a=ice-options:trickle" || (offer && line == "a=ice-options:ice2 trickle") || line == "a=msid-semantic:WMS *" || line == "a=msid-semantic: WMS" || line == "a=msid-semantic: WMS *" ||
                 line == "a=extmap-allow-mixed" || line == "a=sendrecv") continue;
        else if (field == "a=sctp-port") { if (!media || !number(value, 1, 65535)) return {}; }
        else if (field == "a=max-message-size") { if (!media || !number(value, 16384, 0xffffffff)) return {}; }
        else return {};
    }
    if (!media || result.mid.empty() || (!group.empty() && group != result.mid) || result.fingerprint.empty() ||
        result.username.empty() || result.password.empty() || !seen.contains("a=setup") || !seen.contains("a=ice-options") ||
        !seen.contains("a=sctp-port") || !seen.contains("o=") || !seen.contains("s=") || !seen.contains("t=") || !seen.contains("c=")) return {};
    return result;
}
} // namespace frontera::staff_peer
