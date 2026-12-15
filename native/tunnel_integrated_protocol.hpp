#pragma once

#include "tunnel_web_media.hpp"

#include <array>

namespace frontera::tunnel_integrated {

namespace h2 = tunnel_web;
namespace n2 = tunnel_foreground;
using n2::Time;

inline constexpr std::string_view private_prefix = "FronteraPipe-";
inline constexpr std::string_view channel = "FTP3";

// Pipe records share the existing N2 maximum and canonical ASCII LF framing.
class LineReader {
public:
    template<typename Deliver>
    bool append(std::string_view bytes, Deliver&& deliver) {
        for (const char byte : bytes) {
            if ((byte != '\n' && (byte < ' ' || byte > '~')) || size_ == pending_.size()) return false;
            pending_[size_++] = byte;
            if (byte == '\n') {
                if (size_ == 1 || !deliver(std::string_view(pending_.data(), size_))) return false;
                size_ = 0;
            } else if (size_ == pending_.size()) return false;
        }
        return true;
    }

    bool at_boundary() const { return size_ == 0; }

private:
    std::array<char, n2::maximum_frame> pending_{};
    std::size_t size_ = 0;
};

template<std::size_t Count>
std::optional<std::array<std::string_view, Count>> tokens_of(std::string_view wire) {
    if (!std::ranges::all_of(wire, [](char c) { return c >= ' ' && c <= '~'; })) return {};
    std::array<std::string_view, Count> tokens{};
    for (std::size_t i = 0; i < Count; ++i) {
        const auto split = wire.find(' ');
        if (wire.empty() || split == 0 || (split == wire.npos) != (i + 1 == Count)) return {};
        tokens[i] = wire.substr(0, split);
        if (split != wire.npos) wire.remove_prefix(split + 1);
    }
    return tokens;
}

template<std::size_t Count>
std::optional<std::array<std::string_view, Count>> fields(std::string_view wire) {
    if (wire.empty() || wire.size() > n2::maximum_frame || wire.back() != '\n') return {};
    wire.remove_suffix(1);
    return tokens_of<Count>(wire);
}

using Spki = std::array<std::uint8_t, 32>;

inline std::optional<Spki> parse_spki(std::string_view hex) {
    constexpr std::string_view digits = "0123456789abcdef";
    Spki result{};
    if (hex.size() != result.size() * 2 || hex.find_first_not_of('0') == hex.npos) return {};
    for (std::size_t i = 0; i < result.size(); ++i) {
        const auto high = digits.find(hex[2 * i]), low = digits.find(hex[2 * i + 1]);
        if (high == digits.npos || low == digits.npos) return {};
        result[i] = static_cast<std::uint8_t>(high * 16 + low);
    }
    return result;
}

struct Startup {
    std::string attempt, connection, viewer, socket;
    std::wstring desktop;
    std::uint32_t pid, session;
    Time dispatched, present_by, launch_until;
    Spki spki;
};

inline std::optional<Startup> parse_startup(std::string_view wire) {
    const auto tokens = fields<13>(wire);
    if (!tokens) return {};
    const auto& [tag, kind, attempt, pid, session, connection, desktop, dispatch, present, expiry, viewer, host, raw_pin] = *tokens;
    const auto process = h2::wire_number(pid), session_id = h2::wire_number(session), started = h2::wire_number(dispatch);
    const auto present_by = h2::wire_number(present), until = h2::wire_number(expiry);
    const auto pin = parse_spki(raw_pin);
    const auto viewer_origin = std::string("https://127.0.0.1:").append(viewer);
    const auto host_origin = std::string("wss://127.0.0.1:").append(host);
    if (tag != channel || kind != "LAUNCH" || !n2::nonce_valid(attempt) || !n2::nonce_valid(connection) ||
        !desktop.starts_with(private_prefix) || !n2::nonce_valid(desktop.substr(private_prefix.size())) || !pin ||
        !process || *process > std::numeric_limits<std::uint32_t>::max() || !session_id ||
        *session_id >= std::numeric_limits<std::uint32_t>::max() || !started || !present_by || !until ||
        *present_by <= *started || *present_by > *until || *present_by - *started > n2::startup_ms ||
        viewer == host || !h2::loopback(viewer_origin, "https://") || !h2::loopback(host_origin, "wss://")) return {};
    return Startup{std::string(attempt), std::string(connection), viewer_origin, host_origin,
        std::wstring(desktop.begin(), desktop.end()), static_cast<std::uint32_t>(*process), static_cast<std::uint32_t>(*session_id),
        *started, *present_by, *until, *pin};
}

struct Snapshot {
    std::string attempt, run, begin;
    Time sequence;
    h2::Clocks observed;
    Time native, poll, offer, hard, visible, join, staging;
    std::optional<h2::TransportDeadline> transport;

    h2::ServiceUpdate update() const { return {attempt, run, sequence, observed, native, poll, offer, hard, visible, join, staging, transport}; }
    Time stage_limit() const { return std::min({native, poll, offer, hard, visible, join, staging}); }
};

template<bool Active>
std::optional<Snapshot> parse_snapshot(std::string_view wire) {
    const auto tokens = fields<Active ? 17 : 15>(wire);
    if (!tokens || (*tokens)[0] != channel || (*tokens)[1] != (Active ? "ACTIVE" : "STAGE") ||
        !n2::nonce_valid((*tokens)[2]) || !n2::nonce_valid((*tokens)[3]) || !n2::nonce_valid((*tokens)[4])) return {};
    std::array<Time, Active ? 12 : 10> numbers{};
    for (std::size_t i = 0; i < numbers.size(); ++i) {
        const auto value = h2::wire_number((*tokens)[i + 5], Active && i >= 9);
        if (!value) return {};
        numbers[i] = *value;
    }
    Snapshot value{std::string((*tokens)[2]), std::string((*tokens)[3]), std::string((*tokens)[4]), numbers[0],
        {numbers[1], numbers[2]}, numbers[3], numbers[4], numbers[5], numbers[6], numbers[7], numbers[8], 0, {}};
    if constexpr (Active) {
        if (numbers[9] || numbers[10] || numbers[11]) {
            if (!numbers[9] || !numbers[10] || !numbers[11]) return {};
            value.transport = h2::TransportDeadline{numbers[9], {numbers[10], numbers[11]}};
        }
    } else {
        value.staging = numbers[9];
    }
    return value;
}

enum class FaultMode { panel, expiry, encode, release };
inline constexpr std::array<std::string_view, 4> fault_names{"panel", "expiry", "encode", "release"};
inline constexpr std::string_view fault_name(FaultMode mode) { return fault_names[static_cast<std::size_t>(mode)]; }
inline constexpr bool browser_fault(FaultMode mode) { return mode == FaultMode::encode || mode == FaultMode::release; }

inline std::optional<FaultMode> fault_mode(std::string_view name) {
    const auto found = std::ranges::find(fault_names, name);
    if (found == fault_names.end()) return {};
    return static_cast<FaultMode>(found - fault_names.begin());
}

struct FaultInstruction { std::string_view nonce; FaultMode mode; };

enum class Instruction { paint, host_stop, revoke, fault };

struct OwnerInstruction {
    Instruction kind;
    std::string_view button_nonce{};
    std::optional<FaultInstruction> fault{};
};

inline constexpr bool urgent_instruction(Instruction kind) { return kind == Instruction::host_stop || kind == Instruction::revoke; }

inline std::optional<OwnerInstruction> instruction(std::string_view wire, std::string_view attempt, std::string_view run) {
    if (const auto tokens = fields<6>(wire); tokens && (*tokens)[0] == channel && (*tokens)[1] == "FAULT") {
        const auto& [tag, verb, a, r, nonce, name] = *tokens;
        const auto mode = fault_mode(name);
        if (a == attempt && r == run && n2::nonce_valid(a) && n2::nonce_valid(r) && n2::nonce_valid(nonce) &&
            nonce != a && nonce != r && mode) return OwnerInstruction{Instruction::fault, {}, FaultInstruction{nonce, *mode}};
        return {};
    }
    if (const auto tokens = fields<5>(wire); tokens && (*tokens)[0] == channel && (*tokens)[1] == "HOST_STOP") {
        const auto& nonce = (*tokens)[4];
        if ((*tokens)[2] == attempt && (*tokens)[3] == run && n2::nonce_valid(run) && n2::nonce_valid(nonce) && nonce != attempt &&
            nonce != run) return OwnerInstruction{Instruction::host_stop, nonce};
        return {};
    }
    const auto tokens = fields<4>(wire);
    if (!tokens || (*tokens)[0] != channel || (*tokens)[2] != attempt || (*tokens)[3] != run || !n2::nonce_valid(run)) return {};
    if ((*tokens)[1] == "PAINT") return OwnerInstruction{Instruction::paint};
    if ((*tokens)[1] == "REVOKE") return OwnerInstruction{Instruction::revoke};
    return {};
}

struct BrowserFaultMessage {
    bool settled;
    std::string_view run, nonce;
    FaultMode mode;
    Time frame;
};

inline std::optional<BrowserFaultMessage> fault_message(std::string_view wire) {
    const auto tokens = tokens_of<6>(wire);
    if (!tokens) return {};
    const auto& [tag, verb, run, nonce, name, id] = *tokens;
    const auto mode = fault_mode(name);
    const auto frame = h2::wire_number(id);
    if (tag != "F3" || (verb != "HELD" && verb != "SETTLED") || !n2::nonce_valid(run) || !n2::nonce_valid(nonce) ||
        run == nonce || !mode || !browser_fault(*mode) || !frame) return {};
    return BrowserFaultMessage{verb == "SETTLED", run, nonce, *mode, *frame};
}

// The pipe serializes these transitions under its lock. Admission can revoke
// media before the STA dispatches the button but cannot reserve a generic STOP
// in that interval or expose the button nonce outside its handler.
class HostStopOrder {
public:
    bool request(std::string_view nonce) {
        if (order_ != Order::idle || vetoed_ || !n2::nonce_valid(nonce)) return false;
        nonce_ = nonce;
        order_ = Order::requested;
        return true;
    }

    void veto_new_button() { vetoed_ = true; }

    bool dispatch() {
        if (order_ != Order::requested) return false;
        order_ = Order::dispatched;
        return true;
    }

    std::optional<std::string> button_handler() {
        if (order_ != Order::dispatched) return {};
        order_ = Order::button;
        return std::move(nonce_);
    }

    bool claim_generic() {
        if (order_ != Order::idle) return false;
        order_ = Order::generic;
        return true;
    }

private:
    enum class Order { idle, requested, dispatched, button, generic };
    Order order_ = Order::idle;
    bool vetoed_ = false;
    std::string nonce_;
};

enum class ClickState { pending, complete, invalid };

inline ClickState click_state(unsigned moves, unsigned downs, unsigned ups, bool held, bool reported) {
    if (downs > 1 || ups > downs) return ClickState::invalid;
    if (moves && downs == 1 && ups == 1 && !held) return ClickState::complete;
    return reported ? ClickState::invalid : ClickState::pending;
}

struct PendingInitialCheck {
    std::string wire;
    Time arrived = 0;
    Time deadline = 0;
};

// Holds at most the first valid initial N2 CHECK when it arrives before the
// offline page has both emitted H2 READY and completed navigation for this
// WebView generation, preserving the request's original arrival and deadlines.
class InitialCheckGate {
public:
    static std::optional<Time> reply_deadline(Time arrived, Time connected_at, Time link_limit, Time visible_until = 0) {
        if (arrived < 0 || link_limit <= 0 || visible_until < 0) return std::nullopt;
        const auto reply_limit = h2::checked_add(arrived, n2::visibility_ms);
        if (!reply_limit) return std::nullopt;
        if (visible_until > 0) return std::min({*reply_limit, visible_until, link_limit});
        const auto startup_limit = h2::checked_add(connected_at, n2::startup_ms);
        if (!startup_limit) return std::nullopt;
        return std::min({*reply_limit, *startup_limit, link_limit});
    }

    static bool page_ready(bool ready_observed, std::uint64_t expected_generation,
        std::optional<std::uint64_t> page_generation, bool page_completed, bool surface_failed = false) {
        return !surface_failed && ready_observed && expected_generation != 0 &&
            page_generation && *page_generation == expected_generation && page_completed;
    }

    bool pending() const { return pending_.has_value(); }
    const std::optional<PendingInitialCheck>& current() const { return pending_; }

    bool should_defer(n2::Phase link_phase, Time visible_until, const n2::Frame& request,
        std::string_view hello_nonce, bool ready) const {
        return !pending_ && !ready && link_phase == n2::Phase::need_visible && visible_until == 0 &&
            request.kind == n2::Kind::check && request.nonce != hello_nonce;
    }

    bool hold(std::string wire, Time arrived, Time now, Time connected_at, Time launch_until,
        std::string_view hello_nonce = {}) {
        if (pending_ || now < 0 || arrived < 0 || arrived > now) return false;
        const auto decoded = n2::decode(wire);
        const auto limit = reply_deadline(arrived, connected_at, launch_until);
        if (!decoded || decoded->kind != n2::Kind::check || decoded->nonce == hello_nonce ||
            !limit || now >= *limit) return false;
        pending_ = PendingInitialCheck{std::move(wire), arrived, *limit};
        return true;
    }

    bool live(Time now) const {
        return pending_ && now >= pending_->arrived && now < pending_->deadline;
    }

    std::optional<PendingInitialCheck> take_ready(Time now, bool ready) {
        if (!ready || !live(now)) return std::nullopt;
        return std::exchange(pending_, std::nullopt);
    }

    void clear() { pending_.reset(); }

private:
    std::optional<PendingInitialCheck> pending_;
};

} // namespace frontera::tunnel_integrated
