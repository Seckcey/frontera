#pragma once
#include "staff_peer_records.hpp"
#include <memory>
#include <optional>

namespace frontera::staff_peer {

// One adapter per proposal. Only this port can touch ICE. Events are copied, bounded,
// and drained by the same owner as mandatory WSS. No callbacks into the attempt.
struct RtcProfile {
    std::string local;
    unsigned prefix{};
    // The signed grant commitment to the ordered pair. Never accept a range
    // of possible destinations on a routed network.
    std::string pair_pin{};
    unsigned interface_index{};
    bool qualified() const;
    bool allows(std::string_view remote) const;
};
struct RtcDescription {
    std::string mid, username, password;
    Bytes fingerprint;
};
std::optional<RtcDescription> description(View sdp, bool offer);
bool candidate_ok(const RtcProfile& profile, std::string_view candidate, bool local, std::string_view username, bool selected = false);
// Canonicalized ICE callbacks can omit optional extensions. Compare only
// after independently validating both component-1 UDP host candidates.
bool same_candidate(std::string_view first, std::string_view second);
struct RtcEvent {
    enum Kind { offer, candidate, gathered, connected, probe, copy, failed } kind = failed;
    Bytes data{};
    std::string local{}, remote{};
};
class RtcPort {
public:
    virtual ~RtcPort() = default;
    virtual bool start(const RtcProfile& profile) = 0;
    virtual bool answer(View sdp) = 0;
    virtual bool candidate(std::string_view value, std::string_view mid) = 0;
    virtual std::optional<RtcEvent> next() = 0;
    virtual std::size_t buffered() = 0;
    virtual bool send(View wire, bool probe) = 0;
    virtual void close() = 0;
    virtual bool settled() = 0;
};
using RtcFactory = std::unique_ptr<RtcPort>(*)();
struct RtcOptions {
    RtcProfile profile{};
    RtcFactory create{};
    RtcProfile (*resolve)(const std::string&) = nullptr;
    explicit operator bool() const { return create && profile.qualified(); }
};
RtcProfile private_profile(const std::string& pin);
bool pilot_route(const RtcProfile&, std::string_view);
RtcOptions private_rtc();

} // namespace frontera::staff_peer
