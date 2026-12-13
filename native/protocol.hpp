#pragma once

#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <string_view>

namespace frontera {

enum class PacketType { consent, lease, frame, move, button, key, wheel, release, stop };

struct Packet {
    PacketType type;
    std::uint32_t first = 0;
    std::uint32_t second = 0;
    int wheel = 0;
};

constexpr std::size_t max_packet_size = 32;
constexpr std::uint32_t max_lease_ms = 60000;
constexpr std::uint32_t consent_timeout_ms = 60000;
constexpr int wheel_notch = 120;
constexpr int max_wheel = 4 * wheel_notch;
constexpr std::uint64_t max_frame_bytes = 64ull * 1024 * 1024;

inline std::optional<std::uint32_t> decimal(std::wstring_view digits) {
    if (digits.empty() || (digits.size() > 1 && digits.front() == L'0')) {
        return std::nullopt;
    }
    std::uint32_t value = 0;
    for (auto ch : digits) {
        if (ch < L'0' || ch > L'9') {
            return std::nullopt;
        }
        auto digit = static_cast<std::uint32_t>(ch - L'0');
        if (value > (std::numeric_limits<std::uint32_t>::max() - digit) / 10) {
            return std::nullopt;
        }
        value = value * 10 + digit;
    }
    return value;
}

// The browser sends Windows virtual-key numbers for printable and editing keys.
// Exclude Windows/system, lock-state and media keys.
constexpr bool allows_key(std::uint32_t key) {
    if ((key >= 0x30 && key <= 0x39) || (key >= 0x41 && key <= 0x5A) || (key >= 0x60 && key <= 0x6F) ||
        (key >= 0xBA && key <= 0xC0) || (key >= 0xDB && key <= 0xDE)) {
        return true;
    }
    switch (key) {
    case 0x08: case 0x0D: case 0x10: case 0x20: case 0x23: case 0x24:
    case 0x25: case 0x26: case 0x27: case 0x28: case 0x2E:
        return true;
    default:
        return false;
    }
}

inline std::optional<Packet> parse_packet(std::wstring_view text) {
    if (text.empty() || text.size() > max_packet_size) {
        return std::nullopt;
    }
    if (text == L"consent") return Packet{PacketType::consent};
    if (text == L"frame") return Packet{PacketType::frame};
    if (text == L"release") return Packet{PacketType::release};
    if (text == L"stop") return Packet{PacketType::stop};

    const auto separator = text.find(L' ');
    if (separator == std::wstring_view::npos) return std::nullopt;
    const auto verb = text.substr(0, separator);
    auto args = text.substr(separator + 1);
    if (verb == L"wheel") {
        const bool negative = !args.empty() && args.front() == L'-';
        if (negative) args.remove_prefix(1);
        const auto delta = decimal(args);
        if (!delta || *delta == 0 || *delta > max_wheel || *delta % wheel_notch) return std::nullopt;
        return Packet{PacketType::wheel, 0, 0, static_cast<int>(*delta) * (negative ? -1 : 1)};
    }

    const auto second_separator = args.find(L' ');
    if (second_separator == std::wstring_view::npos) return std::nullopt;
    const auto first = decimal(args.substr(0, second_separator));
    const auto second = decimal(args.substr(second_separator + 1));
    if (!first || !second) return std::nullopt;

    if (verb == L"lease" && *first != 0 && *second >= 1 && *second <= max_lease_ms) {
        return Packet{PacketType::lease, *first, *second};
    }
    if (verb == L"move" && *first <= 65535 && *second <= 65535) {
        return Packet{PacketType::move, *first, *second};
    }
    if (verb == L"button" && *first <= 2 && *second <= 1) {
        return Packet{PacketType::button, *first, *second};
    }
    if (verb == L"key" && allows_key(*first) && *second <= 1) {
        return Packet{PacketType::key, *first, *second};
    }
    return std::nullopt;
}

enum class Phase { waiting, asking, granted, active, stopped };

class Session {
public:
    Phase phase() const { return phase_; }
    std::uint64_t deadline() const { return deadline_; }

    bool request(std::uint64_t now) {
        if (phase_ != Phase::waiting) return false;
        phase_ = Phase::asking;
        deadline_ = now + consent_timeout_ms;
        return true;
    }

    bool approve(std::uint64_t now) {
        if (phase_ != Phase::asking || expired(now)) return false;
        phase_ = Phase::granted;
        deadline_ = now + consent_timeout_ms;
        return true;
    }

    bool lease(std::uint32_t sequence, std::uint32_t ttl, std::uint64_t now) {
        if ((phase_ != Phase::granted && phase_ != Phase::active) || expired(now) ||
            sequence <= sequence_ || ttl == 0 || ttl > max_lease_ms) {
            return false;
        }
        phase_ = Phase::active;
        sequence_ = sequence;
        deadline_ = now + ttl;
        return true;
    }

    // A managed lease keeps the absolute deadline it had on receipt, so any delay before this call
    // only shortens it. The newest sequence is authoritative: one that has already run out ends
    // access, and an older or repeated one changes nothing.
    bool lease_until(std::uint32_t sequence, std::uint64_t deadline, std::uint64_t now) {
        if ((phase_ != Phase::granted && phase_ != Phase::active) || expired(now) || sequence <= sequence_) return false;
        if (deadline <= now) {
            stop();
            return false;
        }
        const auto remaining = deadline - now;
        return lease(sequence, remaining < max_lease_ms ? static_cast<std::uint32_t>(remaining) : max_lease_ms, now);
    }

    bool active(std::uint64_t now) { return phase_ == Phase::active && !expired(now); }

    bool expired(std::uint64_t now) {
        if (deadline_ == 0 || now < deadline_) return false;
        stop();
        return true;
    }

    void stop() {
        phase_ = Phase::stopped;
        deadline_ = 0;
    }

private:
    Phase phase_ = Phase::waiting;
    std::uint64_t deadline_ = 0;
    std::uint32_t sequence_ = 0;
};

constexpr std::uint32_t primary_pixel(std::uint32_t normalized, std::uint32_t extent) {
    return static_cast<std::uint32_t>((static_cast<std::uint64_t>(normalized) * (extent - 1) + 32767) / 65535);
}

constexpr std::uint32_t absolute_pixel(std::uint32_t virtual_pixel, std::uint32_t virtual_extent) {
    return static_cast<std::uint32_t>(((2ull * virtual_pixel + 1) * 32768) / virtual_extent);
}

enum class Rotation { normal, clockwise, reversed, counterclockwise };

constexpr std::array<std::uint32_t, 2> source_pixel(Rotation rotation, std::uint32_t x,
                                                   std::uint32_t y, std::uint32_t width,
                                                   std::uint32_t height) {
    switch (rotation) {
    case Rotation::clockwise: return {y, width - 1 - x};
    case Rotation::reversed: return {width - 1 - x, height - 1 - y};
    case Rotation::counterclockwise: return {height - 1 - y, x};
    default: return {x, y};
    }
}

} // namespace frontera
