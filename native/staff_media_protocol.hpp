#pragma once

#include "tunnel_web_media.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace frontera::staff_media {

using Time = tunnel_web::Time;
using Clocks = tunnel_web::Clocks;
using TransportDeadline = tunnel_web::TransportDeadline;

inline constexpr std::string_view protocol_prefix = "FRONTERA-MEDIA-2";
inline constexpr std::size_t maximum_line_bytes = 4096;
inline constexpr Time max_wire_integer = tunnel_web::maximum_wire_integer; // 9'007'199'254'740'991

// Remaining-duration caps in milliseconds relative to service observed monotonic time.
inline constexpr Time max_native_ms = 30'000;
inline constexpr Time max_poll_ms = 45'000;
inline constexpr Time max_offer_ms = 90'000;
inline constexpr Time max_hard_ms = 1'800'000;
inline constexpr Time max_visible_ms = 2'000;
inline constexpr Time max_join_ms = 12'000;
inline constexpr Time max_begin_ms = 2'000;
inline constexpr Time max_transport_ms = 3'000;
inline constexpr Time max_grant_ttl_ms = 3'000;

inline constexpr std::size_t max_evidence_bytes = 2048;
inline constexpr std::size_t max_evidence_base64url_chars = (max_evidence_bytes * 4 + 2) / 3; // 2731

enum class ServiceKind { stage, active, revoke };
enum class HelperKind { grant, evidence, settled };
enum class EvidenceKind { manifest, stop, ended };

struct Scope {
    std::string attempt;
    std::string run;         // PREPARE nonce
    std::string begin_nonce;

    bool operator==(const Scope&) const = default;
};

struct PendingScope {
    std::string attempt;
    std::string run;         // PREPARE nonce

    bool operator==(const PendingScope&) const = default;
};

struct DeadlineDurations {
    Time native_ms = 0;
    Time poll_ms = 0;
    Time offer_ms = 0;
    Time hard_ms = 0;
    Time visible_ms = 0;
    Time join_ms = 0; // 1..max_join_ms for STAGE and pregrant ACTIVE; 0 for granted ACTIVE

    bool operator==(const DeadlineDurations&) const = default;
};

struct WireTransportGrant {
    Time grant_sequence = 0;
    Time transport_ms = 0;
    Time transport_unix = 0;

    bool operator==(const WireTransportGrant&) const = default;
};

inline bool same_clocks(Clocks lhs, Clocks rhs) {
    return lhs.mono == rhs.mono && lhs.unix_ms == rhs.unix_ms;
}

inline bool same_transport(const std::optional<TransportDeadline>& lhs, const std::optional<TransportDeadline>& rhs) {
    if (lhs.has_value() != rhs.has_value()) return false;
    if (!lhs.has_value()) return true;
    return lhs->grant_sequence == rhs->grant_sequence && same_clocks(lhs->until, rhs->until);
}

struct StageMessage {
    Scope scope;
    Time snapshot = 0;
    Clocks observed{};
    DeadlineDurations durations{};
    Time begin_ms = 0;

    bool operator==(const StageMessage& other) const {
        return scope == other.scope && snapshot == other.snapshot && same_clocks(observed, other.observed)
            && durations == other.durations && begin_ms == other.begin_ms;
    }
};

struct ActiveMessage {
    Scope scope;
    Time snapshot = 0;
    Clocks observed{};
    DeadlineDurations durations{};
    std::optional<WireTransportGrant> transport;

    bool operator==(const ActiveMessage& other) const {
        return scope == other.scope && snapshot == other.snapshot && same_clocks(observed, other.observed)
            && durations == other.durations && transport == other.transport;
    }
};

struct RevokeMessage {
    Scope scope;

    bool operator==(const RevokeMessage&) const = default;
};

struct ServiceMessage {
    std::variant<StageMessage, ActiveMessage, RevokeMessage> payload;

    ServiceKind kind() const {
        if (std::holds_alternative<StageMessage>(payload)) return ServiceKind::stage;
        if (std::holds_alternative<ActiveMessage>(payload)) return ServiceKind::active;
        return ServiceKind::revoke;
    }

    const Scope& scope() const {
        return std::visit([](const auto& message) -> const Scope& { return message.scope; }, payload);
    }

    bool is_revoke() const { return std::holds_alternative<RevokeMessage>(payload); }
    const StageMessage* as_stage() const { return std::get_if<StageMessage>(&payload); }
    const ActiveMessage* as_active() const { return std::get_if<ActiveMessage>(&payload); }
    const RevokeMessage* as_revoke() const { return std::get_if<RevokeMessage>(&payload); }

    bool operator==(const ServiceMessage&) const = default;
};

struct GrantMessage {
    Scope scope;
    Time grant_sequence = 0;
    Time elapsed_since_prepare_ms = 0;
    Time until_unix = 0;
    Time ttl_ms = 0;

    bool operator==(const GrantMessage&) const = default;
};

struct EvidenceMessage {
    Scope scope;
    EvidenceKind kind = EvidenceKind::manifest;
    std::vector<std::uint8_t> payload;

    bool operator==(const EvidenceMessage&) const = default;
};

struct SettledMessage {
    Scope scope;
    bool work_settled = false;
    bool held_released = false;
    bool buffers_returned = false;

    bool operator==(const SettledMessage&) const = default;
};

struct HelperMessage {
    std::variant<GrantMessage, EvidenceMessage, SettledMessage> payload;

    HelperKind kind() const {
        if (std::holds_alternative<GrantMessage>(payload)) return HelperKind::grant;
        if (std::holds_alternative<EvidenceMessage>(payload)) return HelperKind::evidence;
        return HelperKind::settled;
    }

    const Scope& scope() const {
        return std::visit([](const auto& message) -> const Scope& { return message.scope; }, payload);
    }

    bool operator==(const HelperMessage&) const = default;
};

struct ProjectedDeadlines {
    Scope scope;
    ServiceKind kind = ServiceKind::stage;
    Time snapshot = 0;
    Clocks observed{};
    Clocks receipt{};
    Clocks effective_receipt{};
    Time transit_ms = 0;
    Time native_until = 0;
    Time poll_until = 0;
    Time offer_until = 0;
    Time hard_until = 0;
    Time visible_until = 0;
    Time join_until = 0;
    Time begin_until = 0;
    std::optional<TransportDeadline> transport;

    Time effective_mono_cutoff() const {
        Time cutoff = std::min({native_until, poll_until, offer_until, hard_until, visible_until});
        if (kind == ServiceKind::stage) {
            cutoff = std::min(cutoff, begin_until);
        }
        if (transport) {
            cutoff = std::min(cutoff, transport->until.mono);
        } else if (join_until > 0) {
            cutoff = std::min(cutoff, join_until);
        }
        return cutoff;
    }

    // Borrows attempt and run string views from this owning object.
    // Returns std::nullopt when no positive join deadline is available (pure standalone granted ACTIVE).
    std::optional<tunnel_web::ServiceUpdate> to_service_update() const {
        if (join_until <= 0) return std::nullopt;
        return tunnel_web::ServiceUpdate{
            scope.attempt,
            scope.run,
            snapshot,
            observed,
            native_until,
            poll_until,
            offer_until,
            hard_until,
            visible_until,
            join_until,
            kind == ServiceKind::stage ? begin_until : 0,
            transport,
        };
    }

    bool operator==(const ProjectedDeadlines& other) const {
        return scope == other.scope && kind == other.kind && snapshot == other.snapshot
            && same_clocks(observed, other.observed) && same_clocks(receipt, other.receipt)
            && same_clocks(effective_receipt, other.effective_receipt) && transit_ms == other.transit_ms
            && native_until == other.native_until && poll_until == other.poll_until
            && offer_until == other.offer_until && hard_until == other.hard_until
            && visible_until == other.visible_until && join_until == other.join_until
            && begin_until == other.begin_until && same_transport(transport, other.transport);
    }
};

inline bool valid_id(std::string_view value) {
    return tunnel_foreground::nonce_valid(value);
}

inline bool valid_scope(const Scope& scope) {
    return valid_id(scope.attempt) && valid_id(scope.run) && valid_id(scope.begin_nonce)
        && scope.attempt != scope.run && scope.attempt != scope.begin_nonce && scope.run != scope.begin_nonce;
}

inline bool valid_pending_scope(const PendingScope& scope) {
    return valid_id(scope.attempt) && valid_id(scope.run) && scope.attempt != scope.run;
}

inline std::optional<Time> parse_wire_integer(std::string_view token, bool allow_zero = false) {
    if (token.empty() || token.size() > 16) return std::nullopt;
    if (token == "0") return allow_zero ? std::optional<Time>{0} : std::nullopt;
    if (token.front() < '1' || token.front() > '9') return std::nullopt;
    for (const char c : token) {
        if (c < '0' || c > '9') return std::nullopt;
    }
    Time value = 0;
    const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), value);
    if (ec != std::errc{} || ptr != token.data() + token.size() || value <= 0 || value > max_wire_integer) {
        return std::nullopt;
    }
    return value;
}

// Convert absolute QPC ticks and frequency to checked floor(ticks / frequency * 1000)
// via integer quotient and remainder without wall-clock or OS side effects.
inline std::optional<Time> counter_milliseconds(Time ticks, Time frequency) {
    if (ticks < 0 || frequency <= 0) return std::nullopt;
    constexpr Time max_whole_seconds = std::numeric_limits<Time>::max() / 1'000;
    const Time seconds = ticks / frequency;
    if (seconds > max_whole_seconds) return std::nullopt;
    const std::uint64_t rem = static_cast<std::uint64_t>(ticks % frequency);
    const std::uint64_t den = static_cast<std::uint64_t>(frequency);
    std::uint64_t frac_ms = 0;
    if (rem <= std::numeric_limits<std::uint64_t>::max() / 1'000u) {
        frac_ms = (rem * 1'000u) / den;
    } else {
        // Exact binary long multiplication/division of (rem * 1000) / den without 128-bit integers.
        // Because den <= INT64_MAX, 2 * den <= UINT64_MAX - 1, preventing uint64_t overflow.
        std::uint64_t acc = 0;
        for (int bit = 9; bit >= 0; --bit) {
            frac_ms <<= 1;
            acc <<= 1;
            if (acc >= den) {
                acc -= den;
                ++frac_ms;
            }
            if (((1'000u >> static_cast<unsigned>(bit)) & 1u) != 0u) {
                acc += rem;
                if (acc >= den) {
                    acc -= den;
                    ++frac_ms;
                }
            }
        }
    }
    return tunnel_web::checked_add(seconds * 1'000, static_cast<Time>(frac_ms));
}

inline std::optional<Clocks> make_receipt_clocks(Time qpc_ticks, Time qpc_frequency, Time utc_unix_ms) {
    const auto qpc_ms = counter_milliseconds(qpc_ticks, qpc_frequency);
    if (!qpc_ms || *qpc_ms <= 0 || utc_unix_ms <= 0 || utc_unix_ms > max_wire_integer) {
        return std::nullopt;
    }
    return Clocks{*qpc_ms, utc_unix_ms};
}

namespace detail {

inline constexpr std::string_view base64url_alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

inline int base64url_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

inline bool valid_positive_wire_int(Time value) {
    return value >= 1 && value <= max_wire_integer;
}

inline bool valid_nonnegative_wire_int(Time value) {
    return value >= 0 && value <= max_wire_integer;
}

inline bool valid_capped_duration(Time value, Time cap) {
    return value >= 1 && value <= cap;
}

inline bool valid_common_durations(const DeadlineDurations& durations) {
    return valid_capped_duration(durations.native_ms, max_native_ms)
        && valid_capped_duration(durations.poll_ms, max_poll_ms)
        && valid_capped_duration(durations.offer_ms, max_offer_ms)
        && valid_capped_duration(durations.hard_ms, max_hard_ms)
        && valid_capped_duration(durations.visible_ms, max_visible_ms);
}

inline bool valid_stage_message(const StageMessage& message) {
    return valid_scope(message.scope)
        && valid_positive_wire_int(message.snapshot)
        && valid_positive_wire_int(message.observed.mono)
        && valid_positive_wire_int(message.observed.unix_ms)
        && valid_common_durations(message.durations)
        && valid_capped_duration(message.durations.join_ms, max_join_ms)
        && valid_capped_duration(message.begin_ms, max_begin_ms);
}

inline bool valid_active_message(const ActiveMessage& message) {
    if (!valid_scope(message.scope)
        || !valid_positive_wire_int(message.snapshot)
        || !valid_positive_wire_int(message.observed.mono)
        || !valid_positive_wire_int(message.observed.unix_ms)
        || !valid_common_durations(message.durations)) {
        return false;
    }
    if (!message.transport) {
        return valid_capped_duration(message.durations.join_ms, max_join_ms);
    }
    return message.durations.join_ms == 0
        && valid_positive_wire_int(message.transport->grant_sequence)
        && valid_capped_duration(message.transport->transport_ms, max_transport_ms)
        && valid_positive_wire_int(message.transport->transport_unix)
        && message.transport->transport_unix > message.observed.unix_ms;
}

inline bool valid_grant_message(const GrantMessage& message) {
    return valid_scope(message.scope)
        && valid_positive_wire_int(message.grant_sequence)
        && valid_nonnegative_wire_int(message.elapsed_since_prepare_ms)
        && valid_positive_wire_int(message.until_unix)
        && valid_capped_duration(message.ttl_ms, max_grant_ttl_ms);
}

inline bool valid_canonical_line_bytes(std::string_view wire) {
    if (wire.empty() || wire.size() > maximum_line_bytes || wire.back() != '\n') return false;
    const auto body = wire.substr(0, wire.size() - 1);
    if (body.empty() || body.front() == ' ' || body.back() == ' ') return false;
    bool previous_space = false;
    for (const char c : body) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte < 0x20u || byte > 0x7Eu) return false;
        if (c == ' ') {
            if (previous_space) return false;
            previous_space = true;
        } else {
            previous_space = false;
        }
    }
    return true;
}

inline bool append_wire_integer(std::string& out, Time value) {
    std::array<char, 24> buffer{};
    const auto [ptr, ec] = std::to_chars(buffer.data(), buffer.data() + buffer.size(), value);
    if (ec != std::errc{}) return false;
    out.append(buffer.data(), static_cast<std::size_t>(ptr - buffer.data()));
    return true;
}

inline std::optional<std::string_view> evidence_kind_token(EvidenceKind kind) {
    switch (kind) {
        case EvidenceKind::manifest: return "MANIFEST";
        case EvidenceKind::stop: return "STOP";
        case EvidenceKind::ended: return "ENDED";
        default: return std::nullopt;
    }
}

inline std::string begin_helper_line(std::string_view verb, const Scope& scope) {
    std::string line;
    line.reserve(160);
    line.append(protocol_prefix);
    line.push_back(' ');
    line.append(verb);
    line.push_back(' ');
    line.append(scope.attempt);
    line.push_back(' ');
    line.append(scope.run);
    line.push_back(' ');
    line.append(scope.begin_nonce);
    return line;
}

inline bool ordered_clocks(Clocks older, Clocks newer) {
    return older.mono <= newer.mono && older.unix_ms <= newer.unix_ms;
}

inline Clocks earlier_clocks(Clocks lhs, Clocks rhs) {
    return Clocks{std::min(lhs.mono, rhs.mono), std::min(lhs.unix_ms, rhs.unix_ms)};
}

inline bool clocks_live(Clocks now, Clocks until) {
    return now.mono < until.mono && now.unix_ms < until.unix_ms;
}

inline std::optional<Time> remaining_ms(Clocks now, Clocks until) {
    if (!clocks_live(now, until)) return std::nullopt;
    return std::min(until.mono - now.mono, until.unix_ms - now.unix_ms);
}

inline std::optional<Clocks> tighten_deadline(Clocks now, Clocks deadline) {
    const auto rem = remaining_ms(now, deadline);
    if (!rem) return std::nullopt;
    const auto final_mono = tunnel_web::checked_add(now.mono, *rem);
    const auto final_unix = tunnel_web::checked_add(now.unix_ms, *rem);
    if (!final_mono || !final_unix) return std::nullopt;
    return Clocks{*final_mono, *final_unix};
}

inline std::optional<Clocks> clip_deadline(Clocks now, Clocks prior, Clocks candidate) {
    return tighten_deadline(now, earlier_clocks(prior, candidate));
}

inline std::optional<std::size_t> tokenize_canonical_line(
    std::string_view wire,
    std::array<std::string_view, 17>& tokens) {
    if (!valid_canonical_line_bytes(wire)) return std::nullopt;
    std::string_view body = wire.substr(0, wire.size() - 1);
    std::size_t count = 0;
    for (;;) {
        const auto space = body.find(' ');
        if (count == tokens.size() || body.empty() || space == 0) return std::nullopt;
        tokens[count++] = body.substr(0, space);
        if (space == std::string_view::npos) break;
        body.remove_prefix(space + 1);
    }
    return count;
}

inline std::optional<StageMessage> parse_stage_tokens(
    const std::array<std::string_view, 17>& tokens,
    std::size_t count,
    const Scope& scope) {
    if (count != 15 || !valid_scope(scope)) return std::nullopt;
    const auto snapshot = parse_wire_integer(tokens[5], false);
    const auto qpc_ms = parse_wire_integer(tokens[6], false);
    const auto observed_unix = parse_wire_integer(tokens[7], false);
    const auto native_ms = parse_wire_integer(tokens[8], false);
    const auto poll_ms = parse_wire_integer(tokens[9], false);
    const auto offer_ms = parse_wire_integer(tokens[10], false);
    const auto hard_ms = parse_wire_integer(tokens[11], false);
    const auto visible_ms = parse_wire_integer(tokens[12], false);
    const auto join_ms = parse_wire_integer(tokens[13], false);
    const auto begin_ms = parse_wire_integer(tokens[14], false);
    if (!snapshot || !qpc_ms || !observed_unix || !native_ms || !poll_ms || !offer_ms
        || !hard_ms || !visible_ms || !join_ms || !begin_ms) {
        return std::nullopt;
    }
    const DeadlineDurations durations{*native_ms, *poll_ms, *offer_ms, *hard_ms, *visible_ms, *join_ms};
    StageMessage message{scope, *snapshot, Clocks{*qpc_ms, *observed_unix}, durations, *begin_ms};
    if (!valid_stage_message(message)) return std::nullopt;
    return message;
}

inline std::optional<Time> parse_matching_foreground_begin_expiry(
    std::string_view foreground_wire,
    const Scope& expected_scope) {
    if (!valid_scope(expected_scope) || !valid_canonical_line_bytes(foreground_wire)) {
        return std::nullopt;
    }
    const auto frame = tunnel_foreground::decode(foreground_wire);
    if (!frame || frame->kind != tunnel_foreground::Kind::begin) {
        return std::nullopt;
    }
    if (frame->nonce != expected_scope.begin_nonce || frame->fields[1] != expected_scope.attempt) {
        return std::nullopt;
    }
    return parse_wire_integer(frame->fields[5], false);
}

inline std::optional<Clocks> project_deadline(Clocks effective_receipt, Time duration_ms, Time transit_ms) {
    if (transit_ms < 0 || duration_ms <= transit_ms) return std::nullopt;
    const Time remaining = duration_ms - transit_ms;
    const auto until_mono = tunnel_web::checked_add(effective_receipt.mono, remaining);
    const auto until_unix = tunnel_web::checked_add(effective_receipt.unix_ms, remaining);
    if (!until_mono || !until_unix) return std::nullopt;
    return Clocks{*until_mono, *until_unix};
}

inline std::optional<TransportDeadline> project_transport(
    const WireTransportGrant& grant,
    Clocks observed,
    Time receipt_mono,
    Time effective_unix,
    Time transit_ms) {
    if (grant.transport_unix <= observed.unix_ms
        || transit_ms < 0
        || grant.transport_ms <= transit_ms
        || grant.transport_unix <= effective_unix) {
        return std::nullopt;
    }
    const Time mono_remaining = grant.transport_ms - transit_ms;
    const Time utc_remaining = grant.transport_unix - effective_unix;
    const Time effective_remaining = std::min(mono_remaining, utc_remaining);
    const auto until_mono = tunnel_web::checked_add(receipt_mono, effective_remaining);
    const auto until_unix = tunnel_web::checked_add(effective_unix, effective_remaining);
    if (!until_mono || !until_unix || *until_unix > max_wire_integer) return std::nullopt;
    return TransportDeadline{grant.grant_sequence, Clocks{*until_mono, *until_unix}};
}

struct ProjectedBundle {
    ProjectedDeadlines deadlines;
    Clocks service_until{};
    Clocks hard_until{};
    Clocks join_until{};
    Clocks begin_until{};
};

inline std::optional<ProjectedBundle> project_with_effective_clock(
    const Scope& scope,
    ServiceKind kind,
    Time snapshot,
    Clocks observed,
    const DeadlineDurations& durations,
    Time begin_ms,
    const std::optional<WireTransportGrant>& wire_transport,
    Clocks receipt,
    Time effective_unix) {
    if (receipt.mono < observed.mono || effective_unix < observed.unix_ms || effective_unix > max_wire_integer) {
        return std::nullopt;
    }
    const Clocks effective_receipt{receipt.mono, effective_unix};
    const Time transit = effective_unix - observed.unix_ms;
    const auto native_until = project_deadline(effective_receipt, durations.native_ms, transit);
    const auto poll_until = project_deadline(effective_receipt, durations.poll_ms, transit);
    const auto offer_until = project_deadline(effective_receipt, durations.offer_ms, transit);
    const auto hard_until = project_deadline(effective_receipt, durations.hard_ms, transit);
    const auto visible_until = project_deadline(effective_receipt, durations.visible_ms, transit);
    if (!native_until || !poll_until || !offer_until || !hard_until || !visible_until) {
        return std::nullopt;
    }

    Clocks service_until = earlier_clocks(*native_until, *poll_until);
    service_until = earlier_clocks(service_until, *offer_until);
    service_until = earlier_clocks(service_until, *hard_until);
    service_until = earlier_clocks(service_until, *visible_until);

    Clocks join_until{};
    if (durations.join_ms > 0) {
        const auto projected_join = project_deadline(effective_receipt, durations.join_ms, transit);
        if (!projected_join) return std::nullopt;
        join_until = *projected_join;
    }

    Clocks begin_until{};
    if (kind == ServiceKind::stage) {
        const auto projected_begin = project_deadline(effective_receipt, begin_ms, transit);
        if (!projected_begin) return std::nullopt;
        begin_until = *projected_begin;
    }

    std::optional<TransportDeadline> projected_transport;
    if (wire_transport) {
        projected_transport = project_transport(*wire_transport, observed, receipt.mono, effective_unix, transit);
        if (!projected_transport) return std::nullopt;
    }

    return ProjectedBundle{
        ProjectedDeadlines{
            scope,
            kind,
            snapshot,
            observed,
            receipt,
            effective_receipt,
            transit,
            native_until->mono,
            poll_until->mono,
            offer_until->mono,
            hard_until->mono,
            visible_until->mono,
            join_until.mono,
            begin_until.mono,
            projected_transport,
        },
        service_until,
        *hard_until,
        join_until,
        begin_until,
    };
}

} // namespace detail

inline std::optional<std::string> encode_base64url(std::span<const std::uint8_t> bytes) {
    if (bytes.empty() || bytes.size() > max_evidence_bytes) return std::nullopt;
    const std::size_t full_groups = bytes.size() / 3;
    const std::size_t rem = bytes.size() % 3;
    std::string out;
    out.reserve(full_groups * 4 + (rem == 0 ? 0 : rem + 1));
    for (std::size_t i = 0; i < full_groups * 3; i += 3) {
        const std::uint32_t triple = (static_cast<std::uint32_t>(bytes[i]) << 16)
            | (static_cast<std::uint32_t>(bytes[i + 1]) << 8)
            | static_cast<std::uint32_t>(bytes[i + 2]);
        out.push_back(detail::base64url_alphabet[(triple >> 18) & 0x3Fu]);
        out.push_back(detail::base64url_alphabet[(triple >> 12) & 0x3Fu]);
        out.push_back(detail::base64url_alphabet[(triple >> 6) & 0x3Fu]);
        out.push_back(detail::base64url_alphabet[triple & 0x3Fu]);
    }
    const std::size_t tail = full_groups * 3;
    if (rem == 1) {
        const std::uint32_t b0 = bytes[tail];
        out.push_back(detail::base64url_alphabet[(b0 >> 2) & 0x3Fu]);
        out.push_back(detail::base64url_alphabet[(b0 & 0x03u) << 4]);
    } else if (rem == 2) {
        const std::uint32_t b0 = bytes[tail];
        const std::uint32_t b1 = bytes[tail + 1];
        out.push_back(detail::base64url_alphabet[(b0 >> 2) & 0x3Fu]);
        out.push_back(detail::base64url_alphabet[((b0 & 0x03u) << 4) | ((b1 >> 4) & 0x0Fu)]);
        out.push_back(detail::base64url_alphabet[(b1 & 0x0Fu) << 2]);
    }
    return out;
}

inline std::optional<std::vector<std::uint8_t>> decode_base64url(std::string_view text) {
    if (text.size() < 2 || text.size() > max_evidence_base64url_chars) return std::nullopt;
    const std::size_t rem = text.size() % 4;
    if (rem == 1) return std::nullopt;
    const std::size_t full_groups = text.size() / 4;
    const std::size_t decoded_size = full_groups * 3 + (rem == 0 ? 0 : rem - 1);
    if (decoded_size == 0 || decoded_size > max_evidence_bytes) return std::nullopt;

    std::vector<std::uint8_t> out;
    out.reserve(decoded_size);
    for (std::size_t i = 0; i < full_groups * 4; i += 4) {
        const int v0 = detail::base64url_value(text[i]);
        const int v1 = detail::base64url_value(text[i + 1]);
        const int v2 = detail::base64url_value(text[i + 2]);
        const int v3 = detail::base64url_value(text[i + 3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return std::nullopt;
        const std::uint32_t triple = (static_cast<std::uint32_t>(v0) << 18)
            | (static_cast<std::uint32_t>(v1) << 12)
            | (static_cast<std::uint32_t>(v2) << 6)
            | static_cast<std::uint32_t>(v3);
        out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFFu));
        out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xFFu));
        out.push_back(static_cast<std::uint8_t>(triple & 0xFFu));
    }
    const std::size_t tail = full_groups * 4;
    if (rem == 2) {
        const int v0 = detail::base64url_value(text[tail]);
        const int v1 = detail::base64url_value(text[tail + 1]);
        if (v0 < 0 || v1 < 0 || (v1 & 0x0F) != 0) return std::nullopt;
        out.push_back(static_cast<std::uint8_t>(
            (static_cast<std::uint32_t>(v0) << 2) | (static_cast<std::uint32_t>(v1) >> 4)));
    } else if (rem == 3) {
        const int v0 = detail::base64url_value(text[tail]);
        const int v1 = detail::base64url_value(text[tail + 1]);
        const int v2 = detail::base64url_value(text[tail + 2]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) != 0) return std::nullopt;
        out.push_back(static_cast<std::uint8_t>(
            (static_cast<std::uint32_t>(v0) << 2) | (static_cast<std::uint32_t>(v1) >> 4)));
        out.push_back(static_cast<std::uint8_t>(
            ((static_cast<std::uint32_t>(v1) & 0x0Fu) << 4) | (static_cast<std::uint32_t>(v2) >> 2)));
    }
    return out;
}

// Pure stateless narrow STAGE decoder for known attempt + run before foreground N2 BEGIN
// establishes the final begin nonce. Accepts only canonical FRONTERA-MEDIA-2 STAGE lines with
// a valid, distinct provisional begin nonce and has no side effects.
inline std::optional<StageMessage> decode_pending_stage(
    std::string_view wire,
    std::string_view expected_attempt,
    std::string_view expected_run) {
    if (!valid_id(expected_attempt) || !valid_id(expected_run) || expected_attempt == expected_run) {
        return std::nullopt;
    }
    std::array<std::string_view, 17> tokens{};
    const auto count = detail::tokenize_canonical_line(wire, tokens);
    if (!count || *count != 15 || tokens[0] != protocol_prefix || tokens[1] != "STAGE") {
        return std::nullopt;
    }
    if (tokens[2] != expected_attempt || tokens[3] != expected_run) {
        return std::nullopt;
    }
    const Scope provisional_scope{
        std::string(expected_attempt),
        std::string(expected_run),
        std::string(tokens[4]),
    };
    return detail::parse_stage_tokens(tokens, *count, provisional_scope);
}

inline std::optional<StageMessage> decode_pending_stage(
    std::string_view wire,
    const PendingScope& expected_scope) {
    return decode_pending_stage(wire, expected_scope.attempt, expected_scope.run);
}

// Pure stateless check that a canonical foreground N2 BEGIN frame matches a provisional scope
// (attempt + begin_nonce) with canonical wire integers and no side effects.
inline bool match_foreground_begin(std::string_view foreground_wire, const Scope& expected_scope) {
    return detail::parse_matching_foreground_begin_expiry(foreground_wire, expected_scope).has_value();
}

// Pure stateless service->helper decoder. Validates framing, prefix, direction,
// exact expected scope, canonical integers, duration caps, and wire grant coupling.
// Separate from stateful deadline validation so the owner can consume REVOKE immediately.
inline std::optional<ServiceMessage> decode_service_message(std::string_view wire, const Scope& expected_scope) {
    if (!valid_scope(expected_scope)) return std::nullopt;
    std::array<std::string_view, 17> tokens{};
    const auto count = detail::tokenize_canonical_line(wire, tokens);
    if (!count || *count < 5 || tokens[0] != protocol_prefix) return std::nullopt;
    if (tokens[2] != expected_scope.attempt
        || tokens[3] != expected_scope.run
        || tokens[4] != expected_scope.begin_nonce) {
        return std::nullopt;
    }

    const std::string_view verb = tokens[1];
    if (verb == "REVOKE") {
        if (*count != 5) return std::nullopt;
        return ServiceMessage{RevokeMessage{expected_scope}};
    }

    if (verb == "STAGE") {
        auto stage = detail::parse_stage_tokens(tokens, *count, expected_scope);
        if (!stage) return std::nullopt;
        return ServiceMessage{std::move(*stage)};
    }

    if (verb != "ACTIVE" || *count != 17) return std::nullopt;

    const auto snapshot = parse_wire_integer(tokens[5], false);
    const auto qpc_ms = parse_wire_integer(tokens[6], false);
    const auto observed_unix = parse_wire_integer(tokens[7], false);
    const auto native_ms = parse_wire_integer(tokens[8], false);
    const auto poll_ms = parse_wire_integer(tokens[9], false);
    const auto offer_ms = parse_wire_integer(tokens[10], false);
    const auto hard_ms = parse_wire_integer(tokens[11], false);
    const auto visible_ms = parse_wire_integer(tokens[12], false);
    const auto join_ms = parse_wire_integer(tokens[13], true);
    const auto grant_seq = parse_wire_integer(tokens[14], true);
    const auto transport_ms = parse_wire_integer(tokens[15], true);
    const auto transport_unix = parse_wire_integer(tokens[16], true);
    if (!snapshot || !qpc_ms || !observed_unix || !native_ms || !poll_ms || !offer_ms
        || !hard_ms || !visible_ms || !join_ms || !grant_seq || !transport_ms || !transport_unix) {
        return std::nullopt;
    }

    const DeadlineDurations durations{*native_ms, *poll_ms, *offer_ms, *hard_ms, *visible_ms, *join_ms};

    std::optional<WireTransportGrant> transport;
    if (*grant_seq == 0 && *transport_ms == 0 && *transport_unix == 0) {
        if (*join_ms <= 0) return std::nullopt;
    } else if (*grant_seq > 0 && *transport_ms > 0 && *transport_unix > 0) {
        if (*join_ms != 0) return std::nullopt;
        transport = WireTransportGrant{*grant_seq, *transport_ms, *transport_unix};
    } else {
        return std::nullopt;
    }

    ActiveMessage message{expected_scope, *snapshot, Clocks{*qpc_ms, *observed_unix}, durations, transport};
    if (!detail::valid_active_message(message)) return std::nullopt;
    return ServiceMessage{std::move(message)};
}

// Direction-specific helper->service encoders.
inline std::optional<std::string> encode_grant(const GrantMessage& message) {
    if (!detail::valid_grant_message(message)) return std::nullopt;
    std::string line = detail::begin_helper_line("GRANT", message.scope);
    line.push_back(' ');
    if (!detail::append_wire_integer(line, message.grant_sequence)) return std::nullopt;
    line.push_back(' ');
    if (!detail::append_wire_integer(line, message.elapsed_since_prepare_ms)) return std::nullopt;
    line.push_back(' ');
    if (!detail::append_wire_integer(line, message.until_unix)) return std::nullopt;
    line.push_back(' ');
    if (!detail::append_wire_integer(line, message.ttl_ms)) return std::nullopt;
    line.push_back('\n');
    return detail::valid_canonical_line_bytes(line) ? std::optional<std::string>{std::move(line)} : std::nullopt;
}

inline std::optional<std::string> encode_grant(const Scope& scope, const tunnel_web::GrantNotice& notice) {
    if (notice.run != scope.run) return std::nullopt;
    return encode_grant(GrantMessage{scope, notice.sequence, notice.elapsed, notice.until_unix, notice.ttl});
}

inline std::optional<std::string> encode_evidence_base64url(
    const Scope& scope,
    EvidenceKind kind,
    std::string_view canonical_base64url) {
    if (!valid_scope(scope)) return std::nullopt;
    const auto kind_token = detail::evidence_kind_token(kind);
    if (!kind_token || !decode_base64url(canonical_base64url)) return std::nullopt;
    std::string line = detail::begin_helper_line("EVIDENCE", scope);
    line.push_back(' ');
    line.append(*kind_token);
    line.push_back(' ');
    line.append(canonical_base64url);
    line.push_back('\n');
    return detail::valid_canonical_line_bytes(line) ? std::optional<std::string>{std::move(line)} : std::nullopt;
}

inline std::optional<std::string> encode_evidence(
    const Scope& scope,
    EvidenceKind kind,
    std::span<const std::uint8_t> payload) {
    if (!valid_scope(scope)) return std::nullopt;
    const auto kind_token = detail::evidence_kind_token(kind);
    if (!kind_token) return std::nullopt;
    const auto encoded = encode_base64url(payload);
    if (!encoded) return std::nullopt;
    std::string line = detail::begin_helper_line("EVIDENCE", scope);
    line.push_back(' ');
    line.append(*kind_token);
    line.push_back(' ');
    line.append(*encoded);
    line.push_back('\n');
    return detail::valid_canonical_line_bytes(line) ? std::optional<std::string>{std::move(line)} : std::nullopt;
}

inline std::optional<std::string> encode_evidence(const EvidenceMessage& message) {
    return encode_evidence(message.scope, message.kind, std::span<const std::uint8_t>{message.payload});
}

inline std::optional<std::string> encode_settled(const SettledMessage& message) {
    if (!valid_scope(message.scope)) return std::nullopt;
    std::string line = detail::begin_helper_line("SETTLED", message.scope);
    line.push_back(' ');
    line.push_back(message.work_settled ? '1' : '0');
    line.push_back(' ');
    line.push_back(message.held_released ? '1' : '0');
    line.push_back(' ');
    line.push_back(message.buffers_returned ? '1' : '0');
    line.push_back('\n');
    return detail::valid_canonical_line_bytes(line) ? std::optional<std::string>{std::move(line)} : std::nullopt;
}

inline std::optional<std::string> encode_helper_message(const HelperMessage& message) {
    return std::visit([](const auto& value) -> std::optional<std::string> {
        using Value = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<Value, GrantMessage>) {
            return encode_grant(value);
        } else if constexpr (std::is_same_v<Value, EvidenceMessage>) {
            return encode_evidence(value);
        } else {
            return encode_settled(value);
        }
    }, message.payload);
}

// Pure stateless projection of incoming service deadlines onto absolute QPC/UTC clocks.
// Subtracts transit = max(monotonic age, UTC age), projects the earlier mono/UTC grant deadline,
// and avoids overflow without reading any wall clock or OS state.
inline std::optional<ProjectedDeadlines> project_service_deadlines(const StageMessage& message, Clocks receipt) {
    if (!detail::valid_stage_message(message)
        || receipt.mono < message.observed.mono
        || receipt.unix_ms <= 0
        || receipt.unix_ms > max_wire_integer) {
        return std::nullopt;
    }
    const Time mono_age = receipt.mono - message.observed.mono;
    const auto from_service = tunnel_web::checked_add(message.observed.unix_ms, mono_age);
    if (!from_service || *from_service > max_wire_integer) return std::nullopt;
    const Time effective_unix = std::max(receipt.unix_ms, *from_service);
    auto bundle = detail::project_with_effective_clock(
        message.scope, ServiceKind::stage, message.snapshot, message.observed,
        message.durations, message.begin_ms, std::nullopt, receipt, effective_unix);
    return bundle ? std::optional<ProjectedDeadlines>{std::move(bundle->deadlines)} : std::nullopt;
}

inline std::optional<ProjectedDeadlines> project_service_deadlines(const ActiveMessage& message, Clocks receipt) {
    if (!detail::valid_active_message(message)
        || receipt.mono < message.observed.mono
        || receipt.unix_ms <= 0
        || receipt.unix_ms > max_wire_integer) {
        return std::nullopt;
    }
    const Time mono_age = receipt.mono - message.observed.mono;
    const auto from_service = tunnel_web::checked_add(message.observed.unix_ms, mono_age);
    if (!from_service || *from_service > max_wire_integer) return std::nullopt;
    const Time effective_unix = std::max(receipt.unix_ms, *from_service);
    auto bundle = detail::project_with_effective_clock(
        message.scope, ServiceKind::active, message.snapshot, message.observed,
        message.durations, 0, message.transport, receipt, effective_unix);
    return bundle ? std::optional<ProjectedDeadlines>{std::move(bundle->deadlines)} : std::nullopt;
}

inline std::optional<ProjectedDeadlines> project_service_deadlines(const ServiceMessage& message, Clocks receipt) {
    if (const auto* stage = message.as_stage()) return project_service_deadlines(*stage, receipt);
    if (const auto* active = message.as_active()) return project_service_deadlines(*active, receipt);
    return std::nullopt;
}

// Stateful validator and deadline clipper for an authenticated scope.
// Enforces snapshot/clock monotonicity across both QPC and effective UTC, rejects
// rollback/stale/expired updates, prevents revival after revocation or expiry, requires
// exact foreground BEGIN confirmation when started from a pending attempt+run scope,
// requires ungranted ACTIVE before first grant 1 (then same-grant clip or +1),
// and clips service, hard, join, begin, and same-grant deadlines on both clocks.
class ServiceDeadlineValidator {
public:
    explicit ServiceDeadlineValidator(Scope expected_scope)
        : scope_(std::move(expected_scope)),
          revoked_(!valid_scope(scope_)),
          provisional_bound_(!revoked_),
          begin_confirmed_(!revoked_) {}

    ServiceDeadlineValidator(std::string attempt, std::string run)
        : scope_{std::move(attempt), std::move(run), {}},
          revoked_(!valid_id(scope_.attempt) || !valid_id(scope_.run) || scope_.attempt == scope_.run),
          provisional_bound_(false),
          begin_confirmed_(false) {}

    explicit ServiceDeadlineValidator(PendingScope pending_scope)
        : ServiceDeadlineValidator(std::move(pending_scope.attempt), std::move(pending_scope.run)) {}

    ServiceDeadlineValidator(const ServiceDeadlineValidator&) = delete;
    ServiceDeadlineValidator& operator=(const ServiceDeadlineValidator&) = delete;

    const Scope& scope() const { return scope_; }
    bool revoked() const { return revoked_; }
    bool has_provisional_begin_nonce() const { return !revoked_ && provisional_bound_; }
    bool begin_confirmed() const { return !revoked_ && begin_confirmed_; }
    bool active() const { return !revoked_ && active_; }
    bool has_grant() const { return !revoked_ && grant_.has_value(); }
    Time last_snapshot() const { return last_snapshot_; }
    const std::optional<ProjectedDeadlines>& latest() const { return latest_; }

    void revoke() {
        revoked_ = true;
        active_ = false;
        grant_.reset();
        latest_.reset();
    }

    bool accept_revoke(const RevokeMessage& message) {
        if (!provisional_bound_ || !valid_scope(scope_) || message.scope != scope_) return false;
        revoke();
        return true;
    }

    // Matches the exact next foreground N2 BEGIN frame against the provisional begin nonce
    // bound by STAGE. Any mismatch, non-BEGIN, fragmented/non-canonical frame, expiry,
    // clock rollback, or duplicate call latches revocation.
    bool confirm_foreground_begin(std::string_view foreground_wire, Clocks now) {
        if (revoked_ || !provisional_bound_ || begin_confirmed_ || active_ || last_snapshot_ == 0) {
            revoke();
            return false;
        }
        if (!poll(now)) {
            return false;
        }
        const auto expiry = detail::parse_matching_foreground_begin_expiry(foreground_wire, scope_);
        if (!expiry) {
            revoke();
            return false;
        }
        const Clocks eff = *effective_wall_;
        if (*expiry <= eff.unix_ms || *expiry - eff.unix_ms > max_hard_ms) {
            revoke();
            return false;
        }
        const auto begin_hard_mono = tunnel_web::checked_add(eff.mono, *expiry - eff.unix_ms);
        if (!begin_hard_mono) {
            revoke();
            return false;
        }
        const auto clipped_hard = detail::clip_deadline(eff, hard_until_, Clocks{*begin_hard_mono, *expiry});
        if (!clipped_hard) {
            revoke();
            return false;
        }
        const auto clipped_service = detail::clip_deadline(eff, service_until_, *clipped_hard);
        if (!clipped_service) {
            revoke();
            return false;
        }
        hard_until_ = *clipped_hard;
        service_until_ = *clipped_service;
        begin_confirmed_ = true;
        return true;
    }

    std::optional<ProjectedDeadlines> accept(const StageMessage& message, Clocks receipt) {
        if (revoked_ || !detail::valid_stage_message(message) || active_) {
            return fail();
        }
        if (!provisional_bound_) {
            if (!valid_id(scope_.attempt) || !valid_id(scope_.run) || scope_.attempt == scope_.run
                || message.scope.attempt != scope_.attempt
                || message.scope.run != scope_.run) {
                return fail();
            }
            Scope previous_scope = scope_;
            scope_.begin_nonce = message.scope.begin_nonce;
            auto projected = accept_update(
                ServiceKind::stage, message.snapshot, message.observed,
                message.durations, message.begin_ms, std::nullopt, receipt);
            if (!projected) {
                scope_ = std::move(previous_scope);
                return std::nullopt;
            }
            provisional_bound_ = true;
            return projected;
        }
        if (!valid_scope(scope_) || message.scope != scope_) {
            return fail();
        }
        return accept_update(
            ServiceKind::stage, message.snapshot, message.observed,
            message.durations, message.begin_ms, std::nullopt, receipt);
    }

    std::optional<ProjectedDeadlines> accept(const ActiveMessage& message, Clocks receipt) {
        if (revoked_ || !provisional_bound_ || !begin_confirmed_ || !valid_scope(scope_)
            || message.scope != scope_
            || !detail::valid_active_message(message)
            || last_snapshot_ == 0
            || (message.transport && !active_)
            || (!message.transport && grant_.has_value())) {
            return fail();
        }
        return accept_update(
            ServiceKind::active, message.snapshot, message.observed,
            message.durations, 0, message.transport, receipt);
    }

    std::optional<ProjectedDeadlines> accept(const ServiceMessage& message, Clocks receipt) {
        if (const auto* stage = message.as_stage()) return accept(*stage, receipt);
        if (const auto* active = message.as_active()) return accept(*active, receipt);
        if (const auto* revoke_msg = message.as_revoke()) {
            accept_revoke(*revoke_msg);
        }
        return std::nullopt;
    }

    bool poll(Clocks now) {
        if (revoked_ || now.mono < 0 || now.unix_ms <= 0 || now.unix_ms > max_wire_integer) {
            revoke();
            return false;
        }
        if (last_receipt_ && !detail::ordered_clocks(*last_receipt_, now)) {
            revoke();
            return false;
        }
        Time effective_unix = now.unix_ms;
        if (effective_wall_) {
            const auto from_prev = tunnel_web::checked_add(
                effective_wall_->unix_ms, now.mono - effective_wall_->mono);
            if (!from_prev || *from_prev > max_wire_integer) {
                revoke();
                return false;
            }
            effective_unix = std::max(effective_unix, *from_prev);
        }
        const Clocks eff{now.mono, effective_unix};
        last_receipt_ = now;
        effective_wall_ = eff;
        if (last_snapshot_ == 0) {
            return false;
        }
        const auto next_service = detail::tighten_deadline(eff, service_until_);
        const auto next_hard = detail::tighten_deadline(eff, hard_until_);
        if (!next_service || !next_hard) {
            revoke();
            return false;
        }
        std::optional<Clocks> next_begin;
        if (!active_) {
            next_begin = detail::tighten_deadline(eff, begin_until_);
            if (!next_begin) {
                revoke();
                return false;
            }
        }
        std::optional<Clocks> next_join;
        if (!grant_) {
            next_join = detail::tighten_deadline(eff, join_until_);
            if (!next_join) {
                revoke();
                return false;
            }
        }
        std::optional<TransportDeadline> next_grant = grant_;
        if (grant_) {
            const auto tightened = detail::tighten_deadline(eff, grant_->until);
            if (!tightened || tightened->unix_ms > max_wire_integer) {
                revoke();
                return false;
            }
            next_grant->until = *tightened;
        }
        service_until_ = detail::earlier_clocks(*next_service, *next_hard);
        hard_until_ = *next_hard;
        if (next_begin) begin_until_ = *next_begin;
        if (next_join) join_until_ = *next_join;
        grant_ = next_grant;
        return true;
    }

    // Checked cutoff access: latches clock faults, rollbacks, UTC jumps, and expiries via poll().
    std::optional<Time> effective_mono_cutoff(Clocks now) {
        if (!poll(now)) return std::nullopt;
        const Clocks eff = *effective_wall_;
        auto remaining = detail::remaining_ms(eff, service_until_);
        const auto hard_rem = detail::remaining_ms(eff, hard_until_);
        if (!remaining || !hard_rem) {
            revoke();
            return std::nullopt;
        }
        *remaining = std::min(*remaining, *hard_rem);
        if (!active_) {
            const auto begin_rem = detail::remaining_ms(eff, begin_until_);
            if (!begin_rem) {
                revoke();
                return std::nullopt;
            }
            *remaining = std::min(*remaining, *begin_rem);
        }
        if (!grant_) {
            const auto join_rem = detail::remaining_ms(eff, join_until_);
            if (!join_rem) {
                revoke();
                return std::nullopt;
            }
            *remaining = std::min(*remaining, *join_rem);
        } else {
            const auto grant_rem = detail::remaining_ms(eff, grant_->until);
            if (!grant_rem) {
                revoke();
                return std::nullopt;
            }
            *remaining = std::min(*remaining, *grant_rem);
        }
        const auto cutoff = tunnel_web::checked_add(now.mono, *remaining);
        if (!cutoff || *cutoff <= now.mono) {
            revoke();
            return std::nullopt;
        }
        return *cutoff;
    }

private:
    std::optional<ProjectedDeadlines> fail() {
        revoke();
        return std::nullopt;
    }

    bool prior_deadlines_live(Clocks eff) const {
        if (!detail::clocks_live(eff, service_until_) || !detail::clocks_live(eff, hard_until_)) return false;
        if (!active_ && !detail::clocks_live(eff, begin_until_)) return false;
        if (!grant_ && !detail::clocks_live(eff, join_until_)) return false;
        if (grant_ && !detail::clocks_live(eff, grant_->until)) return false;
        return true;
    }

    std::optional<ProjectedDeadlines> accept_update(
        ServiceKind kind,
        Time snapshot,
        Clocks observed,
        const DeadlineDurations& durations,
        Time begin_ms,
        const std::optional<WireTransportGrant>& wire_transport,
        Clocks receipt) {
        if (receipt.mono < observed.mono || receipt.unix_ms <= 0 || receipt.unix_ms > max_wire_integer) {
            return fail();
        }
        if (last_receipt_ && !detail::ordered_clocks(*last_receipt_, receipt)) {
            return fail();
        }
        if (last_snapshot_ > 0) {
            if (snapshot <= last_snapshot_
                || !detail::ordered_clocks(*last_observed_, observed)) {
                return fail();
            }
        }

        const Time mono_age = receipt.mono - observed.mono;
        const auto from_service = tunnel_web::checked_add(observed.unix_ms, mono_age);
        if (!from_service || *from_service > max_wire_integer) return fail();
        Time effective_unix = std::max(receipt.unix_ms, *from_service);
        if (effective_wall_) {
            const auto from_prev = tunnel_web::checked_add(
                effective_wall_->unix_ms, receipt.mono - effective_wall_->mono);
            if (!from_prev || *from_prev > max_wire_integer) return fail();
            effective_unix = std::max(effective_unix, *from_prev);
        }
        const Clocks eff{receipt.mono, effective_unix};

        if (last_snapshot_ > 0 && !prior_deadlines_live(eff)) {
            return fail();
        }

        auto projected = detail::project_with_effective_clock(
            scope_, kind, snapshot, observed, durations, begin_ms, wire_transport, receipt, effective_unix);
        if (!projected) return fail();

        const auto next_hard = last_snapshot_ > 0
            ? detail::clip_deadline(eff, hard_until_, projected->hard_until)
            : detail::tighten_deadline(eff, projected->hard_until);
        if (!next_hard) return fail();

        Clocks next_join = join_until_;
        if (durations.join_ms > 0) {
            const auto clipped_join = last_snapshot_ > 0
                ? detail::clip_deadline(eff, join_until_, projected->join_until)
                : detail::tighten_deadline(eff, projected->join_until);
            if (!clipped_join) return fail();
            next_join = *clipped_join;
        } else if (!grant_) {
            const auto tightened_join = detail::tighten_deadline(eff, join_until_);
            if (!tightened_join) return fail();
            next_join = *tightened_join;
        }

        Clocks next_begin{};
        if (kind == ServiceKind::stage) {
            const auto clipped_begin = last_snapshot_ > 0
                ? detail::clip_deadline(eff, begin_until_, projected->begin_until)
                : detail::tighten_deadline(eff, projected->begin_until);
            if (!clipped_begin) return fail();
            next_begin = *clipped_begin;
        }

        std::optional<TransportDeadline> next_grant = grant_;
        if (projected->deadlines.transport) {
            const auto& candidate = *projected->deadlines.transport;
            if (grant_) {
                if (candidate.grant_sequence == grant_->grant_sequence) {
                    const auto clipped = detail::clip_deadline(eff, grant_->until, candidate.until);
                    if (!clipped || clipped->unix_ms > max_wire_integer) return fail();
                    next_grant = TransportDeadline{grant_->grant_sequence, *clipped};
                } else if (grant_->grant_sequence < max_wire_integer
                    && candidate.grant_sequence == grant_->grant_sequence + 1) {
                    const auto tightened = detail::tighten_deadline(eff, candidate.until);
                    if (!tightened || tightened->unix_ms > max_wire_integer) return fail();
                    next_grant = TransportDeadline{candidate.grant_sequence, *tightened};
                } else {
                    return fail();
                }
            } else {
                if (candidate.grant_sequence != 1) return fail();
                const auto tightened = detail::tighten_deadline(eff, candidate.until);
                if (!tightened || tightened->unix_ms > max_wire_integer) return fail();
                next_grant = TransportDeadline{1, *tightened};
            }
        }

        const auto next_service = detail::clip_deadline(eff, projected->service_until, *next_hard);
        if (!next_service) return fail();

        projected->deadlines.hard_until = next_hard->mono;
        projected->deadlines.join_until = next_join.mono;
        projected->deadlines.begin_until = next_begin.mono;
        projected->deadlines.transport = next_grant;

        if (!detail::clocks_live(eff, *next_service)
            || !detail::clocks_live(eff, *next_hard)
            || (kind == ServiceKind::stage && !detail::clocks_live(eff, next_begin))
            || (!next_grant && !detail::clocks_live(eff, next_join))
            || (next_grant && !detail::clocks_live(eff, next_grant->until))) {
            return fail();
        }

        last_snapshot_ = snapshot;
        last_observed_ = observed;
        last_receipt_ = receipt;
        effective_wall_ = eff;
        service_until_ = *next_service;
        hard_until_ = *next_hard;
        join_until_ = next_join;
        active_ = (kind == ServiceKind::active);
        begin_until_ = next_begin;
        grant_ = next_grant;
        latest_ = projected->deadlines;
        return projected->deadlines;
    }

    Scope scope_;
    bool revoked_ = false;
    bool provisional_bound_ = false;
    bool begin_confirmed_ = false;
    bool active_ = false;
    Time last_snapshot_ = 0;
    std::optional<Clocks> last_observed_;
    std::optional<Clocks> last_receipt_;
    std::optional<Clocks> effective_wall_;
    Clocks service_until_{};
    Clocks hard_until_{};
    Clocks join_until_{};
    Clocks begin_until_{};
    std::optional<TransportDeadline> grant_;
    std::optional<ProjectedDeadlines> latest_;
};

} // namespace frontera::staff_media
