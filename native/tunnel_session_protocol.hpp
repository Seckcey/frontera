#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>

namespace frontera::tunnel_foreground {

using Time = std::int64_t;
inline constexpr std::size_t maximum_frame = 4096;
inline constexpr std::size_t maximum_nonces = 4096;
inline constexpr Time startup_ms = 5'000;
inline constexpr Time pulse_ms = 1'000;
inline constexpr Time visibility_ms = 2'000;
inline constexpr Time maximum_run_ms = 30 * 60'000;
inline constexpr std::string_view channel = "FRONTERA-TUNNEL-2";
inline constexpr std::string_view source_origin = "https://frontera-host.invalid";

enum class Kind {
    hello, hello_ack, check, visible, prepare, prepare_ack, pending, prepared, begin, begun, stop, stop_ack,
};
enum class Phase { new_link, need_visible, ready, preparing, prepared, active, stopped };
inline constexpr std::array<std::string_view, 12> names{
    "HELLO", "HELLO_ACK", "CHECK", "VISIBLE", "PREPARE", "PREPARE_ACK", "PENDING", "PREPARED", "BEGIN", "BEGUN",
    "STOP", "STOP_ACK",
};

inline bool nonce_valid(std::string_view value) {
    return value.size() == 32
        && std::all_of(value.begin(), value.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })
        && value.find_first_not_of('0') != std::string_view::npos;
}

inline bool token_valid(std::string_view value, std::size_t bytes) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (value.size() != (bytes * 8 + 5) / 6 || value.find_first_not_of('A') == std::string_view::npos) return false;
    std::size_t digit = 0;
    for (const char c : value) {
        digit = alphabet.find(c);
        if (digit == std::string_view::npos) return false;
    }
    const auto unused = value.size() * 6 - bytes * 8;
    return (digit & ((std::size_t{1} << unused) - 1)) == 0;
}

inline bool distinct_keys(std::string_view first, std::string_view second) {
    return first != second && token_valid(first, 32) && token_valid(second, 32);
}

inline std::optional<Time> positive_number(std::string_view value) {
    if (value.empty() || value.front() == '0') return std::nullopt;
    Time number = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), number);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() || number <= 0) return std::nullopt;
    return number;
}

struct Endpoint {
    std::string_view host;
    Time port;
};

inline std::optional<Endpoint> parse_endpoint(std::string_view value, std::string_view prefix) {
    if (!value.starts_with(prefix) || value.size() > prefix.size() + 259) return std::nullopt;
    value.remove_prefix(prefix.size());
    const auto colon = value.find(':');
    const auto host = value.substr(0, colon);
    Time port = 443;
    if (colon != value.npos) {
        const auto digits = value.substr(colon + 1);
        const auto supplied = positive_number(digits);
        if (digits.size() > 5 || !supplied || *supplied == 443 || *supplied > 65535) return std::nullopt;
        port = *supplied;
    }
    if (host == "127.0.0.1")
        return colon != value.npos && port >= 1024 ? std::optional<Endpoint>{{host, port}} : std::nullopt;

    const auto lower = [](char c) { return c >= 'a' && c <= 'z'; };
    const auto digit = [](char c) { return c >= '0' && c <= '9'; };
    const auto alnum = [&](char c) { return lower(c) || digit(c); };
    const auto last_dot = host.rfind('.');
    if (host.size() > 253 || last_dot == host.npos) return std::nullopt;
    const auto tld = host.substr(last_dot + 1);
    if (tld.size() < 2 || tld.size() > 63 || tld == "invalid" || tld == "localhost"
        || !std::all_of(tld.begin(), tld.end(), lower)) return std::nullopt;
    for (auto labels = host;;) {
        const auto dot = labels.find('.');
        const auto label = labels.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.starts_with("xn--") || !alnum(label.front()) || !alnum(label.back())
            || !std::all_of(label.begin(), label.end(), [&](char c) { return alnum(c) || c == '-'; })) return std::nullopt;
        if (dot == labels.npos) break;
        labels.remove_prefix(dot + 1);
    }
    return Endpoint{host, port};
}

struct Frame {
    Kind kind;
    std::string_view nonce;
    std::array<std::string_view, 10> fields{};
};

inline bool valid_begin(const std::array<std::string_view, 10>& f) {
    if (f[0] != "HOST" || !nonce_valid(f[1]) || !token_valid(f[2], 16)
        || !token_valid(f[3], 32) || !token_valid(f[4], 32) || !positive_number(f[5])
        || !distinct_keys(f[8], f[9])) return false;
    const auto viewer = parse_endpoint(f[6], "https://");
    const auto socket = parse_endpoint(f[7], "wss://");
    if (!viewer || !socket) return false;
    return viewer->host == "127.0.0.1" || socket->host == "127.0.0.1"
        ? viewer->port != socket->port : viewer->host != socket->host;
}

inline std::optional<Frame> decode(std::string_view wire) {
    if (wire.empty() || wire.size() > maximum_frame || wire.back() != '\n') return std::nullopt;
    wire.remove_suffix(1);
    if (!std::all_of(wire.begin(), wire.end(), [](char c) { return c >= ' ' && c <= '~'; })) return std::nullopt;
    std::array<std::string_view, 13> tokens{};
    std::size_t count = 0;
    for (;;) {
        const auto space = wire.find(' ');
        if (count == tokens.size() || wire.empty() || space == 0) return std::nullopt;
        tokens[count++] = wire.substr(0, space);
        if (space == wire.npos) break;
        wire.remove_prefix(space + 1);
    }
    if (count < 3 || tokens[0] != channel || !nonce_valid(tokens[2])) return std::nullopt;
    const auto name = std::find(names.begin(), names.end(), tokens[1]);
    if (name == names.end()) return std::nullopt;
    const auto kind = static_cast<Kind>(name - names.begin());
    const std::size_t fields = kind == Kind::begin ? 10 : kind == Kind::prepared ? 2 :
        kind == Kind::prepare && count != 3 ? 6 : 0;
    if (count != fields + 3) return std::nullopt;
    Frame frame{kind, tokens[2]};
    std::copy_n(tokens.begin() + 3, fields, frame.fields.begin());
    if (kind == Kind::prepare && fields) {
        const auto& f = frame.fields;
        if (f[0] != "SUPPORT_V1" || !nonce_valid(f[1]) || !positive_number(f[2])
            || (f[3] != "admin" && f[3] != "tech") || f[4] != "screen_and_control"
            || !positive_number(f[5]) || *positive_number(f[5]) > 253402300799000LL) return std::nullopt;
    }
    if (kind == Kind::prepared && !distinct_keys(frame.fields[0], frame.fields[1])) return std::nullopt;
    if (kind == Kind::begin && !valid_begin(frame.fields)) return std::nullopt;
    return frame;
}

inline std::string encode(Kind kind, std::string_view nonce, std::string_view payload = {}) {
    const auto index = static_cast<std::size_t>(kind);
    if (index >= names.size() || !nonce_valid(nonce) || payload.size() > maximum_frame) return {};
    std::string result(channel);
    result.append(" ").append(names[index]).append(" ").append(nonce);
    if (!payload.empty()) result.append(" ").append(payload);
    result.push_back('\n');
    return decode(result) ? result : std::string{};
}

// These values are synthetic seam inputs. The future link must populate them from
// authenticated observations of the specific dispatched helper and current console.
struct Peer {
    std::string connection;
    std::uint32_t process, session, console_session;
    Time connected_at, authenticated_at;
    bool trusted, on_demand, visible, stop_visible;
};

class Launch {
public:
    Launch(std::string attempt, std::uint32_t process, std::uint32_t session, Time dispatched_at, Time expires_at)
        : attempt_(std::move(attempt)), process_(process), session_(session), dispatched_at_(dispatched_at), expires_at_(expires_at) {}
    Launch(const Launch&) = delete;
    Launch& operator=(const Launch&) = delete;

private:
    friend class Host;
    const std::string attempt_;
    const std::uint32_t process_, session_;
    const Time dispatched_at_, expires_at_;
    bool claimed_ = false;
};

class Host {
public:
    Host(const Host&) = delete;
    Host& operator=(const Host&) = delete;

    static std::unique_ptr<Host> bind(Launch& launch, const Peer& peer, Time now, std::size_t nonce_limit = maximum_nonces) {
        if (launch.claimed_ || nonce_limit == 0 || nonce_limit > maximum_nonces || !nonce_valid(launch.attempt_)
            || launch.dispatched_at_ < 0
            || now >= launch.expires_at_ || !peer.visible || !peer.stop_visible
            || !matches(launch.process_, launch.session_, launch.dispatched_at_, peer, now)
            || now - peer.connected_at >= startup_ms) return nullptr;
        auto host = std::unique_ptr<Host>(new Host(launch, peer, now, nonce_limit));
        launch.claimed_ = true;
        return host;
    }

    Phase phase() const { return phase_; }
    std::string_view preparation_nonce() const { return preparation_nonce_; }

    bool observe(const Peer& peer, Time now) {
        if (phase_ == Phase::stopped) return false;
        if (!current_peer(peer, now) || !peer.visible || !peer.stop_visible || !within_phase(now)
            || (pending_ && now >= pending_->reply_by)) {
            close();
            return false;
        }
        last_ = now;
        return true;
    }

    std::string receive(std::string_view wire, const Peer& peer, Time now, Time unix_now) {
        if (!observe(peer, now)) return {};
        const auto request = decode(wire);
        if (!request || pending_ || used_.size() >= nonce_limit_ || used_.contains(request->nonce)) return reject();
        const auto response = response_for(*request);
        if (!response) return reject();
        if (request->kind == Kind::prepare && !request->fields[0].empty()
            && (request->fields[1] != attempt_ || unix_now <= 0 || unix_now >= *positive_number(request->fields[5])))
            return reject();
        Time hard_until = 0;
        if (request->kind == Kind::begin) {
            const auto expires = *positive_number(request->fields[5]);
            if (request->fields[1] != attempt_ || unix_now <= 0 || expires <= unix_now
                || expires - unix_now > maximum_run_ms || now > std::numeric_limits<Time>::max() - (expires - unix_now))
                return reject();
            hard_until = now + (expires - unix_now);
        }
        const auto keys = *response == Kind::prepared ? kx_ + " " + sign_ : std::string{};
        auto result = encode(*response, request->nonce, keys);
        if (result.empty()) return reject();
        used_.emplace(request->nonce);
        pending_ = Pending{request->kind, *response, std::string(request->nonce), now, horizon(now), hard_until};
        return result;
    }

    // Called only when the response has been written. A new request while a reply is still
    // outstanding closes the channel. Stop can invalidate a queued reply before this call.
    // CHECK requires the monotonic time of a verified UI visibility and Stop observation.
    bool commit_reply(std::string_view nonce, const Peer& peer, Time now, std::optional<Time> visible_at = std::nullopt) {
        if (!observe(peer, now)) return false;
        if (!pending_ || pending_->nonce != nonce || (pending_->hard_until && now >= pending_->hard_until)) {
            close();
            return false;
        }
        switch (pending_->kind) {
            case Kind::hello: phase_ = Phase::need_visible; break;
            case Kind::check:
                if (!visible_at || *visible_at < pending_->received_at || *visible_at > now) {
                    close();
                    return false;
                }
                // observe() already checked the prior lease and the reply deadline measured from receipt.
                visible_until_ = horizon(*visible_at);
                if (phase_ == Phase::need_visible) phase_ = Phase::ready;
                if (pending_->response == Kind::prepared) prepared_reported_ = true;
                break;
            case Kind::prepare: preparation_nonce_ = pending_->nonce; phase_ = Phase::preparing; break;
            case Kind::begin: hard_until_ = pending_->hard_until; phase_ = Phase::active; break;
            default: close(); return false;
        }
        pending_.reset();
        return true;
    }

    bool complete_preparation(std::string_view nonce, std::string_view kx, std::string_view sign, const Peer& peer, Time now) {
        if (!observe(peer, now) || phase_ != Phase::preparing || nonce != preparation_nonce_ || !distinct_keys(kx, sign))
            return false;
        kx_ = kx;
        sign_ = sign;
        preparation_nonce_.clear();
        phase_ = Phase::prepared;
        return true;
    }

    std::string local_stop(std::string_view nonce, const Peer& peer, Time now) {
        const bool can_send = phase_ != Phase::stopped && current_peer(peer, now) && !used_.contains(nonce);
        close();
        if (!can_send) return {};
        auto result = encode(Kind::stop, nonce);
        if (!result.empty()) {
            stop_nonce_ = nonce;
            stop_reply_by_ = horizon(now);
            last_ = now;
        }
        return result;
    }

    bool accept_stop_ack(std::string_view wire, const Peer& peer, Time now) {
        const auto response = decode(wire);
        const bool valid = !stop_nonce_.empty() && now < stop_reply_by_ && current_peer(peer, now)
            && response && response->kind == Kind::stop_ack && response->nonce == stop_nonce_;
        stop_nonce_.clear();
        return valid;
    }

    void close() {
        phase_ = Phase::stopped;
        pending_.reset();
        preparation_nonce_.clear();
        kx_.clear();
        sign_.clear();
    }

private:
    struct Pending {
        Kind kind, response;
        std::string nonce;
        Time received_at, reply_by, hard_until;
    };

    Host(const Launch& launch, const Peer& peer, Time now, std::size_t nonce_limit)
        : attempt_(launch.attempt_), original_peer_(peer), dispatched_at_(launch.dispatched_at_), expires_at_(launch.expires_at_),
          nonce_limit_(nonce_limit), last_(now) {}

    static bool matches(std::uint32_t process, std::uint32_t session, Time dispatched, const Peer& peer, Time now) {
        return peer.trusted && peer.on_demand && nonce_valid(peer.connection) && peer.process != 0 && peer.process == process
            && peer.session != 0 && peer.session != std::numeric_limits<std::uint32_t>::max()
            && peer.session == session && peer.session == peer.console_session
            && peer.connected_at >= dispatched && peer.authenticated_at >= peer.connected_at
            && peer.authenticated_at > dispatched && peer.authenticated_at <= now;
    }

    bool current_peer(const Peer& peer, Time now) const {
        return now >= last_ && peer.connection == original_peer_.connection && peer.connected_at == original_peer_.connected_at
            && peer.authenticated_at == original_peer_.authenticated_at
            && matches(original_peer_.process, original_peer_.session, dispatched_at_, peer, now);
    }

    bool within_phase(Time now) const {
        if (phase_ == Phase::active) return now < hard_until_ && now < visible_until_;
        if (now >= expires_at_) return false;
        return visible_until_ == 0 ? now - original_peer_.connected_at < startup_ms : now < visible_until_;
    }

    static Time horizon(Time now) {
        constexpr auto limit = std::numeric_limits<Time>::max();
        return now > limit - visibility_ms ? limit : now + visibility_ms;
    }

    std::optional<Kind> response_for(const Frame& frame) const {
        switch (frame.kind) {
            case Kind::hello: if (phase_ == Phase::new_link) return Kind::hello_ack; break;
            case Kind::prepare: if (phase_ == Phase::ready) return Kind::prepare_ack; break;
            case Kind::begin: if (phase_ == Phase::prepared && prepared_reported_) return Kind::begun; break;
            case Kind::check:
                switch (phase_) {
                    case Phase::need_visible: case Phase::ready: case Phase::active: return Kind::visible;
                    case Phase::preparing: return Kind::pending;
                    case Phase::prepared: return Kind::prepared;
                    default: break;
                }
                break;
            default: break;
        }
        return std::nullopt;
    }

    std::string reject() { close(); return {}; }

    const std::string attempt_;
    const Peer original_peer_;
    const Time dispatched_at_, expires_at_;
    const std::size_t nonce_limit_;
    Phase phase_ = Phase::new_link;
    bool prepared_reported_ = false;
    Time last_, visible_until_ = 0, hard_until_ = 0, stop_reply_by_ = 0;
    std::set<std::string, std::less<>> used_;
    std::optional<Pending> pending_;
    std::string preparation_nonce_, kx_, sign_, stop_nonce_;
};

} // namespace frontera::tunnel_foreground
