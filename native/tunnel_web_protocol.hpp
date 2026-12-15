#pragma once

#include "protocol.hpp"
#include "tunnel_session_protocol.hpp"

#include <algorithm>
#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace frontera::tunnel_web {

namespace foreground = tunnel_foreground;
using Time = foreground::Time;
inline constexpr auto maximum_message = foreground::maximum_frame;
inline constexpr Time maximum_wire_integer = 9'007'199'254'740'991; // JavaScript safe integer
inline constexpr Time grant_ms = 3'000;
inline constexpr Time drain_ms = 2'500;
inline constexpr Time maximum_width = 1'920;
inline constexpr Time maximum_height = 1'080;
inline constexpr std::string_view page_uri = "https://frontera-host.invalid/staff-tunnel-host.html";

enum class Sender { web, native };
enum class Kind { ready, prepare, prepared, begin, grant, frame, pixels, released, input, stop, drain, drained, ended };
inline constexpr std::array<std::string_view, 13> names{
    "READY", "PREPARE", "PREPARED", "BEGIN", "GRANT", "FRAME", "PIXELS", "RELEASED", "INPUT", "STOP", "DRAIN", "DRAINED",
    "ENDED",
};

inline std::optional<Time> wire_number(std::string_view token, bool allow_zero = false) {
    if (allow_zero && token == "0") return 0;
    const auto value = foreground::positive_number(token);
    return value && *value <= maximum_wire_integer ? value : std::nullopt;
}

inline bool loopback(std::string_view endpoint, std::string_view prefix) {
    const auto parsed = foreground::parse_endpoint(endpoint, prefix);
    return parsed && parsed->host == "127.0.0.1";
}

inline std::optional<Packet> input_packet(std::string_view tail) {
    if (tail.size() > max_packet_size) return std::nullopt;
    std::array<wchar_t, max_packet_size> wide{};
    for (std::size_t i = 0; i < tail.size(); ++i) wide[i] = static_cast<wchar_t>(tail[i]);
    const auto packet = parse_packet(std::wstring_view(wide.data(), tail.size()));
    if (!packet) return std::nullopt;
    switch (packet->type) {
        case PacketType::move: case PacketType::button: case PacketType::key: case PacketType::wheel:
        case PacketType::release: return packet;
        default: return std::nullopt;
    }
}

struct Message {
    Kind kind;
    std::string_view run;
    std::array<std::string_view, 10> fields{};
    std::array<Time, 5> numbers{};
    std::optional<Packet> input;
};

namespace detail {

template<class PrepareTarget, class BeginTargets>
std::optional<Message> decode_bridge(std::string_view wire, Sender sender, PrepareTarget prepare_target, BeginTargets begin_targets) {
    if (wire.size() > maximum_message || !std::all_of(wire.begin(), wire.end(), [](char c) {
        return c >= ' ' && c <= '~';
    })) return std::nullopt;
    const auto original = wire;
    std::array<std::string_view, 13> tokens{};
    std::size_t count = 0;
    for (;;) {
        const auto space = wire.find(' ');
        if (count == tokens.size() || wire.empty() || space == 0) return std::nullopt;
        tokens[count++] = wire.substr(0, space);
        if (space == wire.npos) break;
        wire.remove_prefix(space + 1);
    }
    if (count < 2 || tokens[0] != "H2") return std::nullopt;
    const auto name = std::find(names.begin(), names.end(), tokens[1]);
    if (name == names.end()) return std::nullopt;
    const auto kind = static_cast<Kind>(name - names.begin());
    Message message{kind, tokens[2], {}, {}, std::nullopt};
    const bool from_native = kind == Kind::prepare || kind == Kind::begin || kind == Kind::pixels
        || kind == Kind::stop || kind == Kind::drained;
    if (from_native != (sender == Sender::native)) return std::nullopt;
    if (kind == Kind::ready) return count == 2 ? std::optional<Message>{message} : std::nullopt;
    if (count < 3 || !foreground::nonce_valid(message.run)) return std::nullopt;
    std::copy_n(tokens.begin() + 3, count - 3, message.fields.begin());
    const auto& f = message.fields;
    const auto numbers = [&](std::size_t amount, std::optional<std::size_t> zero_field = std::nullopt) {
        for (std::size_t i = 0; i < amount; ++i) {
            const auto value = wire_number(f[i], i == zero_field);
            if (!value) return false;
            message.numbers[i] = *value;
        }
        return true;
    };
    switch (kind) {
        case Kind::prepare:
            if (count != 4 || !prepare_target(f[0])) return std::nullopt;
            break;
        case Kind::prepared:
            if (count != 5 || !foreground::distinct_keys(f[0], f[1])) return std::nullopt;
            break;
        case Kind::begin:
            if (count != 13 || !foreground::valid_begin(f) || !begin_targets(f[6], f[7]) || !wire_number(f[5])) return std::nullopt;
            message.numbers[0] = *wire_number(f[5]);
            break;
        case Kind::grant:
            if (count != 7 || !numbers(4, 1) || message.numbers[3] > grant_ms) return std::nullopt;
            break;
        case Kind::frame:
            if (count != 5 || !numbers(2)) return std::nullopt;
            break;
        case Kind::pixels:
            if (count != 8 || !numbers(5) || message.numbers[2] > maximum_width || message.numbers[3] > maximum_height)
                return std::nullopt;
            break;
        case Kind::released:
            if (count != 4 || !numbers(1)) return std::nullopt;
            break;
        case Kind::input:
            if (count < 5 || !numbers(1)) return std::nullopt;
            message.input = input_packet(original.substr(static_cast<std::size_t>(f[1].data() - original.data())));
            if (!message.input) return std::nullopt;
            break;
        case Kind::stop:
            if (count != 3) return std::nullopt;
            break;
        case Kind::drain: case Kind::drained:
            if (count != 4 || !foreground::nonce_valid(f[0])) return std::nullopt;
            break;
        case Kind::ended:
            if (count != 4 || (f[0] != "0" && f[0] != "1")) return std::nullopt;
            message.numbers[0] = f[0] == "1" ? 1 : 0;
            break;
        default:
            return std::nullopt;
    }
    return message;
}

} // namespace detail

inline std::optional<Message> decode(std::string_view wire, Sender sender) {
    return detail::decode_bridge(wire, sender, [](auto target) { return loopback(target, "wss://"); },
        [](auto viewer, auto socket) { return loopback(viewer, "https://") && loopback(socket, "wss://"); });
}

inline std::string encode(Kind kind, Sender sender, std::string_view run = {}, std::string_view tail = {}) {
    const auto index = static_cast<std::size_t>(kind);
    if (index >= names.size() || run.size() > 32 || tail.size() > maximum_message) return {};
    std::string wire = "H2 ";
    wire.append(names[index]);
    if (!run.empty()) wire.append(" ").append(run);
    if (!tail.empty()) wire.append(" ").append(tail);
    return decode(wire, sender) ? wire : std::string{};
}

struct Clocks {
    Time mono;
    Time unix_ms;
};

// Supplied by the trusted synthetic fixture, never populated from H2 messages.
// The four cutoffs are separate monotonic deadlines. first_frame_acknowledged
// represents a viewer observation from the fixture, not the shared-buffer release.
struct Authorization {
    std::string_view attempt;
    // visible_until includes the verified foreground visibility lease and any shorter panel cutoff.
    Time grant_until, poll_until, offer_until, visible_until;
    bool first_frame_acknowledged = false;
};

struct Context {
    Clocks now;
    const foreground::Peer& peer;
    Authorization authorization;
    std::uint64_t generation;
    std::string_view top_uri;
    bool navigation_completed;
};

enum class Phase { waiting, preparing, prepared, begin_staged, beginning, running, stopping, ended };
enum class PixelPost { posted, not_posted, unknown };
enum class End { pending, unconfirmed, confirmed };

inline std::optional<Time> checked_add(Time base, Time span) {
    if (base < 0 || span < 0 || span > std::numeric_limits<Time>::max() - base) return std::nullopt;
    return base + span;
}

// UI-thread gate. At each call the adapter supplies fresh native observations,
// including after an operation that can pump callbacks. A post is outstanding
// from begin_* until finish_* reports its actual return, even when Stop reenters.
class Gate {
public:
    Gate(foreground::Host& link, std::string_view attempt, std::uint64_t generation, std::string_view socket_pin)
        : link_(link), attempt_(attempt), generation_(generation), socket_pin_(socket_pin) {}

    Gate(const Gate&) = delete;
    Gate& operator=(const Gate&) = delete;

    Phase phase() const { return phase_; }
    End end() const { return end_; }
    bool held_input() const { return keys_.any() || buttons_.any(); }
    std::uint64_t input_count() const { return input_count_; }
    const std::optional<Packet>& last_input() const { return last_input_; }

    bool poll(const Context& context) {
        const bool usable = observe_browser(context);
        if (phase_ == Phase::stopping && (!usable || !cleanup_live(context.now))) complete_end(false);
        if (!usable || stopped()) return false;
        const auto now = context.now;
        const auto auth = context.authorization;
        const bool grant_required = phase_ == Phase::begin_staged || phase_ == Phase::beginning || phase_ == Phase::running;
        if (!foreground::nonce_valid(attempt_) || auth.attempt != attempt_ || !loopback(socket_pin_, "wss://")
            || !link_.observe(context.peer, now.mono) || now.mono >= earliest(auth, grant_required)
            || (previous_deadline_ && now.mono >= *previous_deadline_)
            || (hard_ && !before(now, *hard_)) || (grant_ && !before(now, grant_->until))) {
            revoke(now);
            return false;
        }
        previous_deadline_ = earliest(auth, grant_required);
        return true;
    }

    bool receive(std::string_view wire, std::string_view web_source, const Context& context) {
        const bool live = poll(context);
        if (!browser_usable_ || web_source != page_uri) return false;
        const auto m = decode(wire, Sender::web);
        if (!m) return false;
        if (m->kind == Kind::ready) {
            if (!live || phase_ != Phase::waiting || ready_) return false;
            ready_ = true;
            return true;
        }
        if (run_.empty() || m->run != run_) return false;
        if (m->kind == Kind::released) return accept_release(m->numbers[0]);
        if (phase_ == Phase::ended) return false;
        switch (m->kind) {
            case Kind::prepared:
                if (!live || phase_ != Phase::preparing
                    || !link_.complete_preparation(run_, m->fields[0], m->fields[1], context.peer, context.now.mono)) return false;
                phase_ = Phase::prepared;
                return true;
            case Kind::grant:
                return live && phase_ == Phase::running && accept_grant(*m, context.now);
            case Kind::frame:
                return live && phase_ == Phase::running && accept_frame(*m);
            case Kind::input:
                if (!live || phase_ != Phase::running || !grant_ || m->numbers[0] != grant_->sequence
                    || !released_buffer_ || !context.authorization.first_frame_acknowledged) return false;
                accept_input(*m->input);
                return true;
            case Kind::drain:
                return accept_drain(m->fields[0], context.now);
            case Kind::ended:
                return accept_end(m->numbers[0] == 1, context.now);
            default:
                return false;
        }
    }

    // PREPARE is allowed once READY and the successful exact navigation are both observed.
    // The caller has already written and committed the foreground PREPARE_ACK.
    std::string begin_prepare_post(const Context& context) {
        if (!poll(context) || phase_ != Phase::waiting || !ready_ || !context.navigation_completed
            || link_.phase() != foreground::Phase::preparing) return {};
        run_ = link_.preparation_nonce();
        auto wire = encode(Kind::prepare, Sender::native, run_, socket_pin_);
        if (wire.empty()) return {};
        anchor_ = context.now.mono;
        phase_ = Phase::preparing;
        control_post_ = Kind::prepare;
        return wire;
    }

    // Stages exactly the authenticated foreground BEGIN and returns its N2 reply.
    // The caller writes the reply and invokes start_begin_post only on successful write.
    std::string stage_begin(std::string_view foreground_wire, const Context& context) {
        if (!poll(context) || phase_ != Phase::prepared || control_post_) return {};
        const auto request = foreground::decode(foreground_wire);
        if (!request || request->kind != foreground::Kind::begin || request->fields[1] != attempt_ ||
            request->fields[7] != socket_pin_ || context.now.mono >= earliest(context.authorization, true)) {
            revoke(context.now);
            return {};
        }
        std::string tail;
        for (const auto field : request->fields) {
            if (!tail.empty()) tail.push_back(' ');
            tail.append(field);
        }
        auto message = encode(Kind::begin, Sender::native, run_, tail);
        const auto expiry = wire_number(request->fields[5]);
        if (message.empty() || !expiry || *expiry <= context.now.unix_ms || *expiry - context.now.unix_ms > foreground::maximum_run_ms) {
            revoke(context.now);
            return {};
        }
        const auto hard_mono = checked_add(context.now.mono, *expiry - context.now.unix_ms);
        if (!hard_mono) {
            revoke(context.now);
            return {};
        }
        auto reply = link_.receive(foreground_wire, context.peer, context.now.mono, context.now.unix_ms);
        if (reply.empty()) {
            revoke(context.now);
            return {};
        }
        hard_ = Clocks{*hard_mono, *expiry};
        staged_ = Staged{std::string(request->nonce), std::move(message)};
        previous_deadline_ = earliest(context.authorization, true);
        phase_ = Phase::begin_staged;
        return reply;
    }

    std::string start_begin_post(const Context& context) {
        if (!poll(context) || phase_ != Phase::begin_staged) return {};
        if (!link_.commit_reply(staged_->nonce, context.peer, context.now.mono)) {
            revoke(context.now);
            return {};
        }
        auto wire = std::move(staged_->wire);
        staged_.reset();
        phase_ = Phase::beginning;
        control_post_ = Kind::begin;
        return wire;
    }

    bool finish_control_post(Kind kind, bool delivered, const Context& context) {
        const bool live = poll(context);
        if ((kind != Kind::prepare && kind != Kind::begin) || control_post_ != kind) return false;
        control_post_.reset();
        if (!delivered) {
            cleanup_failed_ = true;
            revoke(context.now);
            return false;
        }
        if (kind == Kind::begin) begin_delivered_ = true;
        if (!live) return false;
        if (kind == Kind::begin) phase_ = Phase::running;
        return true;
    }

    bool begin_frame_work(Time id, const Context& context) {
        if (!poll(context) || !frame_ || frame_->id != id || frame_->stage != FrameStage::requested ||
            !before(context.now, frame_->until)) return false;
        frame_->stage = FrameStage::copying;
        return true;
    }

    // Called at the final copy boundary. The caller cancels the settled work if
    // this or begin_pixels_post refuses it.
    bool can_copy(Time id, const Context& context) {
        return poll(context) && frame_ && frame_->id == id && frame_->stage == FrameStage::copying
            && before(context.now, frame_->until);
    }

    bool cancel_frame_work(Time id, const Context& context) {
        poll(context);
        if (!frame_ || frame_->id != id || frame_->stage != FrameStage::copying) return false;
        frame_.reset();
        revoke(context.now);
        return true;
    }

    std::string begin_pixels_post(Time id, Time width, Time height, std::size_t byte_count, const Context& context) {
        if (!can_copy(id, context) || width <= 0 || width > maximum_width || height <= 0 || height > maximum_height
            || byte_count != static_cast<std::size_t>(width * height * 4)) return {};
        const auto mono_cutoff = std::min({hard_->mono, grant_->until.mono, frame_->until.mono,
            earliest(context.authorization, true)});
        const auto projected = checked_add(context.now.unix_ms, mono_cutoff - context.now.mono);
        if (!projected) return {};
        const auto cutoff = std::min({hard_->unix_ms, grant_->until.unix_ms, frame_->until.unix_ms, *projected});
        auto wire = encode(Kind::pixels, Sender::native, run_, std::to_string(frame_->sequence) + " " +
            std::to_string(id) + " " + std::to_string(width) + " " + std::to_string(height) + " " + std::to_string(cutoff));
        if (wire.empty()) return {};
        frame_->stage = FrameStage::posting;
        return wire;
    }

    bool finish_pixels_post(Time id, PixelPost outcome, const Context& context) {
        const bool live = poll(context);
        if (!frame_ || frame_->id != id || frame_->stage != FrameStage::posting) return false;
        if (outcome != PixelPost::posted) {
            if (outcome == PixelPost::unknown || frame_->release_seen) cleanup_failed_ = true;
            if (outcome == PixelPost::not_posted || frame_->release_seen) frame_.reset();
            else frame_->stage = FrameStage::posted;
            revoke(context.now);
            return false;
        }
        if (frame_->release_seen) {
            released_buffer_ = true;
            frame_.reset();
        } else {
            frame_->stage = FrameStage::posted;
        }
        return live;
    }

    // Revokes access synchronously even when the browser can no longer receive a notice.
    std::string stop(const Context& context) {
        const bool usable = observe_browser(context);
        revoke(context.now);
        if (!usable || run_.empty() || stop_sent_ || !drain_nonce_.empty() || phase_ == Phase::ended) return {};
        stop_sent_ = true;
        stop_posting_ = true;
        return encode(Kind::stop, Sender::native, run_);
    }

    bool finish_stop_post(bool delivered, const Context& context) {
        poll(context);
        if (!stop_posting_) return false;
        stop_posting_ = false;
        if (!delivered) cleanup_failed_ = true;
        return delivered;
    }

    // The adapter reports a native cleanup error, for example if it cannot
    // account for a shared-buffer resource it owns.
    void record_cleanup_failure(const Context& context) {
        poll(context);
        cleanup_failed_ = true;
        revoke(context.now);
    }

    std::string begin_drained_post(const Context& context) {
        poll(context);
        if (!browser_usable_ || phase_ != Phase::stopping || drain_nonce_.empty() || frame_ || control_post_ || stop_posting_
            || held_input() || cleanup_failed_ || !cleanup_live(context.now) || drain_post_ != DrainPost::none) return {};
        drain_post_ = DrainPost::posting;
        return encode(Kind::drained, Sender::native, run_, drain_nonce_);
    }

    bool finish_drained_post(bool delivered, const Context& context) {
        poll(context);
        if (drain_post_ != DrainPost::posting) return false;
        const bool confirmed_post = delivered && browser_usable_ && !cleanup_failed_ && cleanup_live(context.now);
        drain_post_ = confirmed_post ? DrainPost::sent : DrainPost::failed;
        if (!confirmed_post) cleanup_failed_ = true;
        if (end_during_post_) complete_end(confirmed_post);
        return confirmed_post;
    }

private:
    enum class FrameStage { requested, copying, posting, posted };
    enum class DrainPost { none, posting, sent, failed };
    struct Grant { Time sequence, elapsed; Clocks until; };
    struct Frame {
        Time sequence, id;
        Clocks until;
        FrameStage stage = FrameStage::requested;
        bool release_seen = false;
    };
    struct Staged { std::string nonce, wire; };

    static bool before(Clocks now, Clocks until) {
        return now.mono < until.mono && now.unix_ms < until.unix_ms;
    }

    static Time earliest(const Authorization& auth, bool with_grant) {
        const auto deadline = std::min({auth.poll_until, auth.offer_until, auth.visible_until});
        return with_grant ? std::min(deadline, auth.grant_until) : deadline;
    }

    bool stopped() const { return phase_ == Phase::stopping || phase_ == Phase::ended; }

    bool observe_browser(const Context& context) {
        if (!browser_usable_) return false;
        const auto now = context.now;
        if (generation_ == 0 || context.generation != generation_ || context.top_uri != page_uri
            || (navigated_ && !context.navigation_completed) || now.mono < 0 || now.unix_ms <= 0 ||
            now.unix_ms > maximum_wire_integer || (last_clock_ && (now.mono < last_clock_->mono || now.unix_ms < last_clock_->unix_ms))) {
            browser_usable_ = false;
            cleanup_failed_ = true;
            revoke(now);
            return false;
        }
        last_clock_ = now;
        navigated_ = context.navigation_completed;
        return true;
    }

    bool accept_grant(const Message& message, Clocks now) {
        const auto sequence = message.numbers[0], elapsed = message.numbers[1];
        const auto until_unix = message.numbers[2], ttl = message.numbers[3];
        if (sequence != (grant_ ? grant_->sequence + 1 : 1)) return false;
        if (grant_ && elapsed < grant_->elapsed) {
            revoke(now);
            return false;
        }
        const auto emission = checked_add(anchor_, elapsed);
        const auto by_anchor = emission ? checked_add(*emission, ttl) : std::nullopt;
        const auto by_receipt = until_unix > now.unix_ms ? checked_add(now.mono, until_unix - now.unix_ms) : std::nullopt;
        const auto by_ttl = checked_add(now.mono, ttl);
        if (!emission || *emission > now.mono || !by_anchor || !by_receipt || !by_ttl ||
            std::min({*by_anchor, *by_receipt, *by_ttl}) <= now.mono) {
            revoke(now);
            return false;
        }
        grant_ = Grant{sequence, elapsed, {std::min({*by_anchor, *by_receipt, *by_ttl}), until_unix}};
        return true;
    }

    bool accept_frame(const Message& message) {
        const auto seq = message.numbers[0];
        const auto id = message.numbers[1];
        if (!grant_ || seq != grant_->sequence || id != next_frame_ || frame_) return false;
        ++next_frame_;
        frame_ = Frame{seq, id, grant_->until};
        return true;
    }

    bool accept_release(Time id) {
        if (!frame_ || frame_->id != id || frame_->release_seen) return false;
        switch (frame_->stage) {
            case FrameStage::posting: frame_->release_seen = true; return true;
            case FrameStage::posted: released_buffer_ = true; frame_.reset(); return true;
            default: return false;
        }
    }

    void accept_input(const Packet& packet) {
        switch (packet.type) {
            case PacketType::key: keys_.set(packet.first, packet.second == 1); break;
            case PacketType::button: buttons_.set(packet.first, packet.second == 1); break;
            case PacketType::release: clear_input(); break;
            default: break;
        }
        last_input_ = packet;
        if (input_count_ != std::numeric_limits<std::uint64_t>::max()) ++input_count_;
    }

    void clear_input() {
        keys_.reset();
        buttons_.reset();
    }

    void revoke(Clocks now) {
        if (stopped()) return;
        phase_ = Phase::stopping;
        stopped_at_ = now;
        clear_input();
        grant_.reset();
        staged_.reset();
        if (frame_ && frame_->stage == FrameStage::requested) frame_.reset();
    }

    bool cleanup_live(Clocks now) const {
        return stopped_at_ && now.mono >= stopped_at_->mono && now.unix_ms >= stopped_at_->unix_ms &&
            now.mono - stopped_at_->mono < drain_ms && now.unix_ms - stopped_at_->unix_ms < drain_ms;
    }

    bool accept_drain(std::string_view nonce, Clocks now) {
        revoke(now);
        if (nonce == run_ || nonce == attempt_ || !drain_nonce_.empty() || !cleanup_live(now)) return false;
        drain_nonce_ = nonce;
        return true;
    }

    bool accept_end(bool confirmed, Clocks now) {
        if (end_during_post_) return false;
        revoke(now);
        const bool eligible = confirmed && begin_delivered_ && !cleanup_failed_ && cleanup_live(now);
        if (eligible && drain_post_ == DrainPost::posting) {
            end_during_post_ = true;
        } else {
            complete_end(eligible && drain_post_ == DrainPost::sent);
        }
        return true;
    }

    void complete_end(bool confirmed) {
        phase_ = Phase::ended;
        end_ = confirmed ? End::confirmed : End::unconfirmed;
    }

    foreground::Host& link_;
    const std::string attempt_;
    const std::uint64_t generation_;
    const std::string socket_pin_;
    Phase phase_ = Phase::waiting;
    End end_ = End::pending;
    bool browser_usable_ = true, ready_ = false, navigated_ = false;
    bool begin_delivered_ = false, stop_sent_ = false, stop_posting_ = false;
    bool cleanup_failed_ = false, end_during_post_ = false, released_buffer_ = false;
    Time anchor_ = 0, next_frame_ = 1;
    std::string run_, drain_nonce_;
    std::optional<Kind> control_post_;
    DrainPost drain_post_ = DrainPost::none;
    std::optional<Clocks> last_clock_, hard_, stopped_at_;
    std::optional<Time> previous_deadline_;
    std::optional<Staged> staged_;
    std::optional<Grant> grant_;
    std::optional<Frame> frame_;
    std::bitset<256> keys_;
    std::bitset<3> buttons_;
    std::uint64_t input_count_ = 0;
    std::optional<Packet> last_input_;
};

} // namespace frontera::tunnel_web
