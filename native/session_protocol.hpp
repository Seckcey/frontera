#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace frontera::managed {

enum class Role { staff, assigned };
enum class Kind { check, begin, renew };
enum class Opening { manual, request };

struct Command {
    Kind kind = Kind::check;
    std::optional<Role> role;
    std::string session;
    std::string host_key;
};

inline constexpr std::string_view hello = "FRONTERA-SESSION-1\n";
inline constexpr std::string_view opening_frame(Opening opening) {
    return opening == Opening::request ? "FRONTERA-REQUEST-1\n" : hello;
}
inline constexpr std::string_view stop_frame = "STOP\n";
inline constexpr std::size_t max_frame = 128;
inline constexpr std::size_t max_nonces = 4096;
inline constexpr std::uint64_t startup_ms = 5'000;
inline constexpr std::uint64_t visibility_ms = 2'000;
inline constexpr std::uint64_t grant_ms = 30'000;
inline constexpr std::uint64_t maximum_ms = 30 * 60'000;

inline void erase_bytes(char* data, std::size_t size) noexcept {
    volatile char* cursor = data;
    while (size-- != 0) *cursor++ = '\0';
}

inline void erase_ticket(Command& command) noexcept {
    erase_bytes(command.session.data(), command.session.size());
    erase_bytes(command.host_key.data(), command.host_key.size());
    command.session.clear();
    command.host_key.clear();
}

inline bool canonical_token(std::string_view value, std::size_t bytes) {
    if ((bytes != 16 && bytes != 32) || value.size() != (bytes * 8 + 5) / 6) return false;
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    bool nonzero = false;
    std::size_t digit = 0;
    for (const char character : value) {
        digit = alphabet.find(character);
        if (digit == std::string_view::npos) return false;
        nonzero = nonzero || digit != 0;
    }
    const auto unused = value.size() * 6 - bytes * 8;
    return nonzero && (digit & ((std::size_t{1} << unused) - 1)) == 0;
}

using Nonce = std::array<char, 32>;

struct Request {
    Kind kind;
    std::optional<Role> role;
    Nonce nonce;
    std::string_view session;
    std::string_view host_key;
};

inline std::optional<Role> parse_role(std::string_view text) {
    if (text == "STAFF") return Role::staff;
    if (text == "ASSIGNED") return Role::assigned;
    return std::nullopt;
}

inline std::optional<Request> parse_request(std::string_view line) {
    if (line.empty() || line.size() > max_frame || line.back() != '\n') return std::nullopt;
    line.remove_suffix(1);
    std::array<std::string_view, 5> fields{};
    std::size_t count = 0;
    for (;;) {
        const auto space = line.find(' ');
        if (count == fields.size() || space == 0 || line.empty()) return std::nullopt;
        fields[count++] = line.substr(0, space);
        if (space == std::string_view::npos) break;
        line.remove_prefix(space + 1);
    }
    if (count < 3 || fields[1].size() != Nonce{}.size()
        || !std::all_of(fields[1].begin(), fields[1].end(), [](char value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        })) return std::nullopt;
    const auto role = parse_role(fields[2]);
    Request request{Kind::check, role, {}, {}, {}};
    std::copy(fields[1].begin(), fields[1].end(), request.nonce.begin());
    if (count == 3 && fields[0] == "CHECK" && (role || fields[2] == "READY")) return request;
    if (!role) return std::nullopt;
    if (count == 3 && fields[0] == "RENEW") {
        request.kind = Kind::renew;
        return request;
    }
    if (count != 5 || fields[0] != "BEGIN"
        || !canonical_token(fields[3], 16) || !canonical_token(fields[4], 32)) return std::nullopt;
    request.kind = Kind::begin;
    request.session = fields[3];
    request.host_key = fields[4];
    return request;
}

struct Reply {
    std::array<char, 41> bytes{};
    std::size_t length = 0;
    std::string_view line() const { return {bytes.data(), length}; }
};

inline Reply reply_to(const Request& request) {
    constexpr std::array<std::string_view, 3> prefixes{"VISIBLE ", "BEGUN ", "RENEWED "};
    const auto prefix = prefixes[static_cast<std::size_t>(request.kind)];
    Reply reply;
    auto tail = std::copy(prefix.begin(), prefix.end(), reply.bytes.begin());
    tail = std::copy(request.nonce.begin(), request.nonce.end(), tail);
    *tail++ = '\n';
    reply.length = static_cast<std::size_t>(tail - reply.bytes.begin());
    return reply;
}

class Frame {
public:
    enum class State { partial, complete, invalid };
    Frame() = default;
    ~Frame() { erase_bytes(bytes_.data(), bytes_.size()); }
    Frame(const Frame&) = delete;
    Frame& operator=(const Frame&) = delete;

    State append(std::string_view data) {
        if (state_ != State::partial || data.size() > bytes_.size() - length_) return state_ = State::invalid;
        for (const char character : data) {
            if (state_ != State::partial || (character != '\n' && (character < ' ' || character > '~')))
                return state_ = State::invalid;
            bytes_[length_++] = character;
            if (character == '\n') state_ = State::complete;
        }
        if (state_ == State::partial && length_ == bytes_.size()) state_ = State::invalid;
        return state_;
    }

    std::string_view line() const {
        return state_ == State::complete ? std::string_view(bytes_.data(), length_) : std::string_view{};
    }

private:
    std::array<char, max_frame> bytes_{};
    std::size_t length_ = 0;
    State state_ = State::partial;
};

class Lease {
public:
    explicit Lease(std::uint64_t start) : startup_(start + startup_ms) {}

    std::uint64_t deadline() const {
        const auto authority = role_ ? std::min(grant_, absolute_) : (ready_ ? visible_ : startup_);
        return ended_ ? 0 : (greeted_ ? std::min(authority, visible_) : authority);
    }
    bool current(std::uint64_t now) const { return now < deadline(); }
    void end() { ended_ = true; }

    bool greeted(std::uint64_t now, std::uint64_t visible_at) {
        if (greeted_ || !current(now) || !recent(now, visible_at)) return fail();
        greeted_ = true;
        visible_ = visible_at + visibility_ms;
        return true;
    }

    bool offer(const Request& request, std::uint64_t now) {
        const bool legal = request.kind == Kind::begin
            ? ready_ && !role_ && request.role.has_value()
            : (request.kind == Kind::check ? request.role == role_ : role_ && request.role == role_);
        if (!greeted_ || !current(now) || pending_ || !legal || history_.size() == max_nonces
            || std::find(history_.begin(), history_.end(), request.nonce) != history_.end())
            return fail();
        history_.push_back(request.nonce);
        pending_ = Pending{request.kind, request.role, now};
        return true;
    }

    // Commit only after the entire reply was sent. Visibility does not renew the grant.
    bool acknowledge(std::uint64_t now, std::uint64_t visible_at) {
        if (!pending_ || !current(now) || visible_at < pending_->received || !recent(now, visible_at))
            return fail();
        if (pending_->kind == Kind::begin) {
            role_ = pending_->role;
            absolute_ = pending_->received + maximum_ms;
        }
        if (pending_->kind != Kind::check) grant_ = pending_->received + grant_ms;
        else if (!role_) ready_ = true;
        visible_ = visible_at + visibility_ms;
        pending_.reset();
        return true;
    }

private:
    struct Pending {
        Kind kind;
        std::optional<Role> role;
        std::uint64_t received;
    };
    static bool recent(std::uint64_t now, std::uint64_t visible_at) {
        return visible_at <= now && now - visible_at < visibility_ms;
    }
    bool fail() { end(); return false; }

    const std::uint64_t startup_;
    std::uint64_t visible_ = 0, grant_ = 0, absolute_ = 0;
    std::vector<Nonce> history_;
    std::optional<Role> role_;
    std::optional<Pending> pending_;
    bool greeted_ = false, ready_ = false, ended_ = false;
};

} // namespace frontera::managed
