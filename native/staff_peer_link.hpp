#pragma once

// The private local link between the Agent's service and one media peer process. FPL1 records are 60 bytes
// in network byte order: "FPL1", opcode, a zero byte, length, sequence, launch ID, then a random challenge.
// The link proves which process answered and that it answered now. It never grants viewing or control.

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace frontera::staff_peer {

enum class PeerPhase { created, starting, authenticating, ready, closing, closed, failed };
enum class PeerOp : std::uint8_t { challenge = 1, ready = 2, close = 3, drained = 4 };
enum class PeerFailure { none, arguments, connect, identity, timeout, protocol, disconnected, cancelled };

inline constexpr std::size_t record_bytes = 60;
inline constexpr DWORD startup_ms = 5'000;
inline constexpr DWORD settle_ms = 2'500;
inline constexpr DWORD cancel_ms = 1'000;

using Record = std::array<std::uint8_t, record_bytes>;
using LaunchId = std::array<std::uint8_t, 16>;
using Challenge = std::array<std::uint8_t, 32>;

struct PeerResult {
    PeerPhase phase = PeerPhase::created;
    PeerFailure failure = PeerFailure::none;
    std::uint64_t elapsed_ms = 0;
    bool authenticated = false;
    bool drained = false;
};

// Each message is sent once, so its sequence number is always its opcode.
Record encode(PeerOp op, const LaunchId& launch, const Challenge& challenge);

// Accepts only the expected message of this launch. A first challenge is any that is not all zero. Later ones must match it.
std::optional<Challenge> decode(std::span<const std::uint8_t> bytes, PeerOp expected, const LaunchId& launch,
                                const std::optional<Challenge>& challenge);

// Exactly 32 lowercase hexadecimal digits that are not all zero.
std::optional<LaunchId> parse_launch(std::wstring_view text);

struct PeerOptions {
    std::wstring pipe;
    LaunchId launch{};
    HANDLE stop = nullptr;                     // Signaled when Windows asks the service to stop.
    DWORD ready_limit_ms = INFINITE;           // How long Ready may wait for Close.
    std::function<bool(HANDLE)> verify_owner;  // Checked before anything is read, before Ready and before Drained.
    std::function<bool()> confine;             // Once, after the owner is verified for the first time and before anything is answered. Services use the one below.
    std::function<bool(HANDLE)> during;        // Optional. Everything between Ready and Close. It reads and writes whole records only, see staff_peer_control.hpp.
    std::function<bool()> release;             // Gives back everything the peer holds. Drained is sent only after it succeeds.
    std::function<bool(PeerOp, std::vector<std::uint8_t>&)> outgoing; // Tests only: change or withhold a record.
};

// Gives up every privilege of this process and goes down to low integrity, for good. From then on it cannot write to what belongs to
// anybody else, and it can still use what it has open. Windows gives no TLS to a restricted service identity, so this takes its place.
// False when anything of that is not so afterwards.
bool confine_process();

// Connects once, answers once and closes once. Never reconnects.
PeerResult run_peer(const PeerOptions& options);

// One bounded transfer of the whole buffer on an overlapped pipe. The deadline is on GetTickCount64. Signaling `stop` ends it
// within a moment. One read and one write may run at the same time.
PeerFailure transfer(HANDLE pipe, HANDLE stop, ULONGLONG deadline, std::uint8_t* data, std::size_t size, bool reading);

// True when the other end of this pipe is the fully started service with that name, in session 0, as LocalSystem.
bool owner_is_service(HANDLE pipe, const wchar_t* service);

} // namespace frontera::staff_peer
