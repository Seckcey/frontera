#pragma once

// FPC1: what the Agent and its media peer say to each other on the private link between FPL1 Ready and FPL1 Close. Every record
// names the launch and the attempt, and each direction counts its own records without gaps. No pictures, no typed characters and
// no private keys ever go through here. The Agent has the same code in FronteraTunnel/FronteraPeerControl.cs, and both run the
// same cases.
//
// Times are points on QueryPerformanceCounter in whole microseconds. That clock is one for the whole machine, so a record that
// waited somewhere has lost that time, and nothing starts counting again when it arrives.

#include "staff_console_state.hpp"
#include "staff_peer_link.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace frontera::staff_peer::control {

inline constexpr std::size_t header_bytes = 44, max_bytes = 4'608, max_envelope = 2'048, max_trigger = 32, max_summary = 1'024;

using Id = std::array<std::uint8_t, 16>;
using Open32 = std::array<std::uint8_t, 32>;

enum class Op : std::uint8_t {
    // From the Agent.
    open = 1,    // This attempt. The peer makes its keys.
    begin,       // What the relay handed out. Once.
    permit,      // What Windows shows and what is allowed on it. Each one replaces the one before.
    revoke,      // Nothing up to this version is allowed any more.
    helper,      // A verified helper and the memory it shares with the peer.
    helper_gone, // That helper has ended for certain.
    stop,
    release, // The helpers gave everything back, or not. Only now may the peer sign that the Stop was clean.
    finish,  // The last one.
    // From the peer.
    keys = 65, // The open halves.
    begun,     // The bootstrap was taken.
    evidence,  // Exactly what the relay's authority signed.
    granted,   // Leave to send and accept, with both signed leases that it comes from.
    screen,    // The screen that now counts, and the permit it came from. No mapping while switching.
    settled,   // What came back from an earlier screen.
    closing,   // The peer has stopped, whoever wanted that. Nothing is sent or accepted any more.
    account,   // Once, after that: everything that the peer itself held came back, or not.
    ended,
    finished, // The last one.
};

struct Permit {
    std::uint64_t version = 0;
    std::uint64_t seen_at = 0; // When Windows was looked at.
    std::uint64_t until = 0;   // When all of it ends, whatever else is still good.
    bool view = false, control = false;
    staff_console::Observation seen;
    bool operator==(const Permit&) const = default;
};

// One record. Only the fields of its own kind are used.
struct Message {
    Op op{};
    std::uint64_t enrollment = 0;                     // open
    Id connection{};                                  // open
    Id run{}, begin{};                                // begin; begun has the second one
    std::string session, binding, authority, viewer_origin, socket_target, control_ticket, media_ticket; // begin
    std::uint64_t hard_expiry = 0, relay_ms = 0, sampled_us = 0; // begin: relay upper bound and shared QPC
    Permit permit;                                    // permit
    std::uint64_t version = 0;                        // revoke, screen
    std::uint32_t helper = 0, process = 0, size = 0;  // helper; helper_gone has the first one
    std::uint64_t section = 0, channel = 0;           // helper: handles in the peer
    Id link{};                                        // helper: what both ends put into every record between them
    bool planned = false;                             // helper_gone: another helper follows for the same person, and this one gave everything back
    std::uint8_t reason = 0;                          // stop: 1 stop, 2 revoked
    Open32 exchange_key{}, signing_key{};             // keys
    std::uint8_t kind = 0;                            // evidence: 1 manifest, 2 stop, 3 ended
    std::string envelope, other;                      // evidence; granted: the host's lease and the viewer's
    std::uint64_t sequence = 0, wall = 0;             // granted; ended has the time
    std::uint64_t until = 0;                          // granted; closing: when it stopped
    std::uint32_t generation = 0, mapping = 0;        // screen; settled, account and release have the first one
    std::uint8_t kinds = 0;                           // settled: input 1, helper 2, peer 4, viewer 8
    bool complete = false;                            // settled, account, release
    bool expired = false, is_signed = false, confirmed = false; // ended
    std::string why;                                  // ended
    std::string trigger, summary;                     // closing: the first reason in one fixed word, and numbers about the connection as "name=value", or nothing
    bool operator==(const Message&) const = default;
};

// Nothing for a message that the other side would refuse.
std::optional<std::vector<std::uint8_t>> encode(const Message& message, const LaunchId& launch, const Id& attempt, std::uint32_t sequence);
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LaunchId& launch, const Id& attempt, std::uint32_t sequence);
// The whole size of the record that begins with these 8 bytes, or zero.
std::size_t record_size(std::span<const std::uint8_t, 8> start);

// One end of a link that is already verified. Calls return at once.
class Port {
public:
    virtual ~Port() = default;
    virtual std::optional<Message> next() = 0;
    virtual bool send(const Message& message) = 0; // False when it may not be sent now, or when the other end does not listen.
    virtual bool failed() const = 0;
    virtual const std::optional<Id>& attempt() const = 0; // Known once Open was taken.
};

// Which record may come next. Both ends ask for what they send and for what they receive.
class Order {
public:
    bool next(Op op);

private:
    bool opened_ = false, keyed_ = false, begin_ = false, begun_ = false, stopping_ = false, released_ = false, closing_ = false, accounted_ = false, ended_ = false, finishing_ = false, finished_ = false;
};

} // namespace frontera::staff_peer::control
