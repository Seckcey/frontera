#pragma once

#include "tunnel_web_protocol.hpp"

#include <deque>
#include <functional>
#include <span>

namespace frontera::tunnel_web {

inline constexpr Time synthetic_width = 48, synthetic_height = 32;
inline constexpr std::size_t synthetic_bytes = synthetic_width * synthetic_height * 4;

// Keep absolute counter milliseconds in the same epoch as the broker's Stopwatch.
inline std::optional<Time> counter_milliseconds(Time ticks, Time frequency) {
    constexpr auto checked_limit = std::numeric_limits<Time>::max() / 1'000;
    if (ticks < 0 || frequency <= 0 || ticks / frequency > checked_limit || ticks % frequency > checked_limit) return {};
    return checked_add(ticks / frequency * 1'000, (ticks % frequency * 1'000) / frequency);
}

struct GrantNotice {
    std::string run;
    Time sequence, elapsed, until_unix, ttl;
};

struct TransportDeadline {
    Time grant_sequence;
    Clocks until;
};

struct ServiceUpdate {
    std::string_view attempt, run;
    Time sequence;
    Clocks observed;
    Time native_until, poll_until, offer_until, hard_until, visible_until, join_until, begin_until;
    std::optional<TransportDeadline> transport;
};

struct SyntheticBuffer {
    virtual ~SyntheticBuffer() = default;
    virtual std::span<std::uint8_t> writable_bytes() = 0;
    virtual bool close() = 0;
};

using AuthorizeMediaPost = std::function<std::string()>;

struct MediaCallbacks {
    std::function<Context()> context;
    // Queue the notice for the broker. Deliver its independently read snapshot through update().
    std::function<bool(GrantNotice)> forward_grant;
    std::function<std::unique_ptr<SyntheticBuffer>()> allocate;
    std::function<PixelPost(SyntheticBuffer&, const AuthorizeMediaPost&)> post_pixels;
    std::function<bool(Kind, const AuthorizeMediaPost&)> post_control;
};

// All calls, including reentrant WebView callbacks, belong to the same STA. The
// foreground owner retains READY/PREPARE/BEGIN. This adapter owns live media and Stop.
class MediaAdapter {
public:
    MediaAdapter(Gate& gate, std::string_view attempt, std::string_view run, Time prepare_anchor, Time hard_unix,
        MediaCallbacks callbacks)
        : gate_(gate), attempt_(attempt), run_(run), anchor_(prepare_anchor), hard_unix_(hard_unix),
          callbacks_(std::move(callbacks)) {}

    MediaAdapter(const MediaAdapter&) = delete;
    MediaAdapter& operator=(const MediaAdapter&) = delete;

    // Use this on the fresh local observation at foreground BEGIN and during media calls.
    Context authorize(Context context) const {
        if (const auto until = cutoff(context)) context.authorization.grant_until = until->mono;
        else context.authorization.grant_until = context.now.mono;
        context.authorization.first_frame_acknowledged = painted_;
        return context;
    }

    bool update(const ServiceUpdate& value) {
        auto context = observe();
        const auto receipt = projected_clock(context.now, value.observed);
        const auto bounds = std::min({value.native_until, value.poll_until, value.offer_until, value.hard_until,
            value.visible_until});
        if (revoked_ || !foreground::nonce_valid(attempt_) || !foreground::nonce_valid(run_) ||
            value.attempt != attempt_ || value.run != run_ || value.sequence <= snapshot_sequence_ || !receipt) return fault();
        context.now.unix_ms = std::max(receipt->unix_ms, effective_wall_->unix_ms);
        const auto now = context.now;
        if ((snapshot_sequence_ && (!ordered(snapshot_at_, value.observed) || !cutoff(context) ||
                value.hard_until > hard_until_)) || bounds <= now.mono || value.join_until <= 0 || value.begin_until < 0 ||
            (value.begin_until == 0 && !snapshot_sequence_) || (value.begin_until > 0 &&
                (active_ || value.transport || value.begin_until <= now.mono)) ||
            (!approved_ && (value.join_until <= now.mono || hard_unix_ <= now.unix_ms))) return fault();

        if (value.transport && !approve(*value.transport, now)) return fault();
        if (!value.transport && approved_) return fault();
        snapshot_sequence_ = value.sequence;
        snapshot_at_ = value.observed;
        effective_wall_ = now;
        service_until_ = bounds;
        hard_until_ = hard_until_ ? std::min(hard_until_, value.hard_until) : value.hard_until;
        join_until_ = join_until_ ? std::min(join_until_, value.join_until) : value.join_until;
        active_ = value.begin_until == 0;
        if (!active_) {
            const auto until = std::min(bounds, value.begin_until);
            stage_until_ = stage_until_ ? std::min(stage_until_, until) : until;
        }
        if (!cutoff(context)) return fault();
        pump();
        return !revoked_;
    }

    bool receive(std::string_view wire, std::string_view source) {
        const auto message = decode(wire, Sender::web);
        if (!message || source != page_uri || message->run != run_) return false;
        switch (message->kind) {
            case Kind::released: case Kind::drain: case Kind::ended:
                return accept_cleanup(wire, *message);
            case Kind::input:
                if (!painted_) return false;
                [[fallthrough]];
            case Kind::grant: case Kind::frame:
                if (revoked_ || work_.size() == queue_limit) return fault();
                return enqueue(wire, message->kind);
            default: return false;
        }
    }

    bool acknowledge_paint(std::string_view run) {
        const auto now = observe();
        if (run != run_ || painted_ || !released_frame_ || !approved_ || !cutoff(now) || !gate_.poll(authorize(now))) return false;
        painted_ = true;
        return true;
    }

    void poll() { pump(); }
    void stop() { revoke(); stage_stop(); pump(); }
    bool revoked() const { return revoked_; }
    bool drain_confirmed() const { return drain_posted_ && !slot_ && !cleanup_failed_ && gate_.end() == End::confirmed; }
    Time last_released_frame() const { return released_frame_; }
    unsigned moves() const { return moves_; }
    unsigned button_downs() const { return downs_; }
    unsigned button_ups() const { return ups_; }

    // The owner may dispose an unresolved mapping only after browser exit. The
    // lost release remains a cleanup failure and can never make Stop confirmed.
    void after_browser_exit() {
        if (!busy_ && slot_) {
            const Mark closing(busy_);
            mark_cleanup_failure();
            close_slot(false);
        }
    }

private:
    static constexpr std::size_t queue_limit = 16;

    struct Mark {
        bool& flag;
        explicit Mark(bool& value) : flag(value) { flag = true; }
        ~Mark() { flag = false; }
        Mark(const Mark&) = delete;
        Mark& operator=(const Mark&) = delete;
    };

    struct Slot {
        Time id;
        std::unique_ptr<SyntheticBuffer> buffer{};
        bool staged = false, returned = false, released = false;
        PixelPost result = PixelPost::not_posted;
    };

    struct Work {
        std::string wire;
        std::optional<Clocks> frame_service;
    };

    static bool ordered(Clocks older, Clocks newer) { return older.mono <= newer.mono && older.unix_ms <= newer.unix_ms; }

    static bool valid_clocks(Clocks time) {
        return time.mono >= 0 && time.unix_ms > 0 && time.unix_ms <= maximum_wire_integer;
    }

    static bool live(Clocks now, Clocks until) { return now.mono < until.mono && now.unix_ms < until.unix_ms; }

    static std::optional<Clocks> projected_clock(Clocks raw, Clocks service) {
        if (!valid_clocks(raw) || !valid_clocks(service) || raw.mono < service.mono) return {};
        // Both processes share absolute counter milliseconds. Moving the broker's
        // wall sample to receipt time deducts transit without extending its lease.
        const auto wall = checked_add(service.unix_ms, raw.mono - service.mono);
        if (!wall || *wall > maximum_wire_integer) return {};
        return Clocks{raw.mono, std::max(raw.unix_ms, *wall)};
    }

    static Clocks earlier(Clocks first, Clocks second) {
        return {std::min(first.mono, second.mono), std::min(first.unix_ms, second.unix_ms)};
    }

    Context observe() {
        const auto context = callbacks_.context();
        const auto effective = projected_clock(context.now, effective_wall_.value_or(context.now));
        if (!effective || (last_clock_ && !ordered(*last_clock_, context.now))) revoke();
        else {
            last_clock_ = context.now;
            effective_wall_ = effective;
        }
        return context;
    }

    std::optional<Clocks> service_cutoff(const Context& context) const {
        if (revoked_ || !snapshot_sequence_ || context.authorization.attempt != attempt_) return {};
        const Clocks until{std::min({service_until_, hard_until_, context.authorization.grant_until,
            context.authorization.poll_until, context.authorization.offer_until, context.authorization.visible_until}), hard_unix_};
        return project_cutoff(context.now, until);
    }

    std::optional<Clocks> cutoff(const Context& context) const {
        const auto service = service_cutoff(context);
        if (!service) return {};
        auto until = *service;
        if (!active_) until.mono = std::min(until.mono, stage_until_);
        if (!approved_) until.mono = std::min(until.mono, join_until_);
        if (approved_) until = earlier(until, approved_->until);
        if (pending_) until = earlier(until, pending_->until);
        return project_cutoff(context.now, until);
    }

    std::optional<Clocks> project_cutoff(Clocks raw, Clocks until) const {
        const auto now = effective_wall_ ? projected_clock(raw, *effective_wall_) : std::nullopt;
        if (!now || !live(*now, until)) return {};
        const auto projected = checked_add(now->mono, until.unix_ms - now->unix_ms);
        if (!projected) return {};
        until.mono = std::min(until.mono, *projected);
        return until;
    }

    bool approve(TransportDeadline candidate, Clocks now) {
        if (!active_ || !valid_clocks(candidate.until) || !live(now, candidate.until)) return false;
        if (pending_ && candidate.grant_sequence == pending_->grant_sequence) {
            candidate.until = earlier(candidate.until, pending_->until);
            approved_ = candidate;
            pending_.reset();
            return true;
        }
        if (!approved_ || candidate.grant_sequence != approved_->grant_sequence) return false;
        approved_->until = earlier(approved_->until, candidate.until);
        return true;
    }

    void revoke() {
        revoked_ = true;
        work_.clear();
        pending_.reset();
    }

    bool fault() {
        stop();
        return false;
    }

    bool enqueue(std::string_view wire, Kind kind) {
        auto service = kind == Kind::frame ? service_cutoff(observe()) : std::nullopt;
        if (revoked_ || work_.size() == queue_limit || (kind == Kind::frame && !service)) return fault();
        work_.push_back({std::string(wire), service});
        pump();
        return !revoked_;
    }

    void mark_cleanup_failure() {
        revoke();
        cleanup_failed_ = true;
        gate_.record_cleanup_failure(authorize(observe()));
    }

    bool accept_cleanup(std::string_view wire, const Message& message) {
        if (message.kind == Kind::drain && (message.fields[0] == run_ || message.fields[0] == attempt_)) return false;
        if (message.kind == Kind::drain || message.kind == Kind::ended) revoke();
        if (cleanup_.size() == queue_limit) { revoke(); cleanup_failed_ = true; return false; }
        cleanup_.emplace_back(wire);
        if (receiving_cleanup_) return true;
        bool accepted = true;
        {
            const Mark receiving(receiving_cleanup_);
            while (!cleanup_.empty()) {
                auto entry = std::move(cleanup_.front());
                cleanup_.pop_front();
                const auto decoded = decode(entry, Sender::web);
                const auto release = decoded->kind == Kind::released;
                const auto context = authorize(observe());
                const bool tracked = !release || (slot_ && slot_->staged && !slot_->released && slot_->id == decoded->numbers[0]);
                if (!tracked || !gate_.receive(entry, page_uri, context)) {
                    accepted = false;
                } else if (release) {
                    slot_->released = true;
                } else if (decoded->kind == Kind::drain) {
                    drain_requested_ = true;
                }
            }
        }
        pump();
        return accepted;
    }

    void pump() {
        if (busy_ || receiving_cleanup_) return;
        const Mark processing(busy_);
        while (!revoked_ && gate_.phase() == Phase::running) {
            finish_release();
            const auto context = observe();
            if (!cutoff(context) || !gate_.poll(authorize(context))) { revoke(); break; }
            if (!active_ || pending_ || work_.empty()) break;
            auto work = std::move(work_.front());
            work_.pop_front();
            if (!deliver(work, context)) revoke();
        }
        finish_release();
        if (gate_.phase() == Phase::stopping || gate_.phase() == Phase::ended) revoke();
        if (revoked_) service_cleanup();
    }

    bool deliver(const Work& work, const Context& context) {
        const auto message = decode(work.wire, Sender::web);
        if (!message || (message->kind != Kind::grant &&
            (!active_ || !approved_ || approved_->grant_sequence != message->numbers[0]))) return false;
        if (!gate_.receive(work.wire, page_uri, authorize(context))) return false;
        if (message->kind == Kind::grant) return forward(*message, context.now);
        if (message->kind == Kind::frame) return work.frame_service && frame(*message, *work.frame_service, context);
        const auto& packet = *message->input;
        if (packet.type == PacketType::move) ++moves_;
        if (packet.type == PacketType::button) (packet.second ? downs_ : ups_)++;
        return true;
    }

    bool forward(const Message& message, Clocks now) {
        if (!active_) return false;
        const auto sequence = message.numbers[0], elapsed = message.numbers[1];
        const auto until = message.numbers[2], ttl = message.numbers[3];
        const auto sent = checked_add(anchor_, elapsed);
        const auto by_anchor = sent ? checked_add(*sent, ttl) : std::nullopt;
        const auto by_ttl = checked_add(now.mono, ttl);
        const auto effective = effective_wall_ ? projected_clock(now, *effective_wall_) : std::nullopt;
        if (!by_anchor || !by_ttl || !effective || !live(*effective, {std::min(*by_anchor, *by_ttl), until})) return false;
        pending_ = TransportDeadline{sequence, {std::min(*by_anchor, *by_ttl), until}};
        return callbacks_.forward_grant({run_, sequence, elapsed, until, ttl});
    }

    static void pattern(std::span<std::uint8_t> pixels) {
        constexpr std::array<std::uint8_t, 4> left{0xdc, 0x30, 0x20, 0xff}, right{0x20, 0x5f, 0xdc, 0xff};
        for (std::size_t offset = 0; offset < pixels.size(); offset += 4) {
            const auto& color = (offset / 4) % synthetic_width < synthetic_width / 2 ? left : right;
            std::copy(color.begin(), color.end(), pixels.begin() + offset);
        }
    }

    std::optional<Clocks> frame_cutoff(Clocks original, const Context& context) const {
        const auto current = cutoff(context);
        if (!current) return {};
        const auto until = earlier(original, *current);
        return live(context.now, until) ? std::optional(until) : std::nullopt;
    }

    bool frame(const Message& message, Clocks received_service, const Context& initial) {
        const auto sequence = message.numbers[0], id = message.numbers[1];
        const auto original = frame_cutoff(received_service, initial);
        if (slot_ || !original || !gate_.begin_frame_work(id, authorize(initial))) return false;
        slot_.emplace(Slot{id});
        slot_->buffer = callbacks_.allocate();
        if (!slot_->buffer || revoked_) return cancel_copy();
        const auto pixels = slot_->buffer->writable_bytes();
        const auto copying = observe();
        if (!pixels.data() || pixels.size() != synthetic_bytes || !frame_cutoff(*original, copying) ||
            !gate_.can_copy(id, authorize(copying))) return cancel_copy();
        pattern(pixels);
        const auto result = callbacks_.post_pixels(*slot_->buffer, [&] {
            if (slot_->staged) return std::string{};
            const auto observation = observe();
            const auto final = frame_cutoff(*original, observation);
            if (!final) return std::string{};
            auto context = authorize(observation);
            const auto by_mono = checked_add(context.now.unix_ms, final->mono - context.now.mono);
            if (!by_mono) return std::string{};
            const auto cutoff_unix = std::min(final->unix_ms, *by_mono);
            if (cutoff_unix > maximum_wire_integer) return std::string{};
            const auto by_wall = checked_add(context.now.mono, cutoff_unix - context.now.unix_ms);
            if (!by_wall) return std::string{};
            context.authorization.grant_until = *by_wall;
            auto wire = gate_.begin_pixels_post(id, synthetic_width, synthetic_height, synthetic_bytes, context);
            if (wire.empty()) return wire;
            slot_->staged = true;
            const auto parsed = decode(wire, Sender::native);
            if (!parsed || parsed->kind != Kind::pixels || parsed->run != run_ || parsed->numbers[0] != sequence ||
                parsed->numbers[1] != id || parsed->numbers[2] != synthetic_width || parsed->numbers[3] != synthetic_height ||
                parsed->numbers[4] <= context.now.unix_ms || parsed->numbers[4] > cutoff_unix) return std::string{};
            return wire;
        });
        if (!slot_->staged) {
            if (result == PixelPost::not_posted) return cancel_copy();
            // A dispatch without authorization has no trustworthy release to match.
            gate_.cancel_frame_work(id, authorize(observe()));
            mark_cleanup_failure();
            return false;
        }
        slot_->result = result;
        const bool accepted = gate_.finish_pixels_post(id, result, authorize(observe()));
        slot_->returned = true;
        if (result == PixelPost::unknown || (result == PixelPost::not_posted && slot_->released)) mark_cleanup_failure();
        if (result == PixelPost::not_posted) close_slot(false);
        finish_release();
        return accepted;
    }

    bool cancel_copy() {
        if (!gate_.cancel_frame_work(slot_->id, authorize(observe()))) mark_cleanup_failure();
        close_slot(false);
        return false;
    }

    void finish_release() {
        if (slot_ && slot_->returned && slot_->released) close_slot(slot_->result == PixelPost::posted);
    }

    void close_slot(bool released) {
        const auto slot = std::exchange(slot_, std::nullopt);
        if (slot->buffer && !slot->buffer->close()) mark_cleanup_failure();
        else if (released) released_frame_ = slot->id;
    }

    void stage_stop() {
        if (stop_staged_) return;
        stop_staged_ = true;
        stop_wire_ = gate_.stop(authorize(observe()));
    }

    void service_cleanup() {
        gate_.poll(authorize(observe()));
        stage_stop();
        auto wire = std::exchange(stop_wire_, {});
        if (!wire.empty()) {
            const bool posted = callbacks_.post_control(Kind::stop, [&] { return wire; });
            if (!gate_.finish_stop_post(posted, authorize(observe()))) mark_cleanup_failure();
        }
        if (!drain_requested_ || slot_ || cleanup_failed_ || drain_posted_ || gate_.phase() != Phase::stopping) return;
        bool staged = false;
        const bool posted = callbacks_.post_control(Kind::drained, [&] {
            if (staged) return std::string{};
            auto wire = gate_.begin_drained_post(authorize(observe()));
            staged = !wire.empty();
            return wire;
        });
        if (staged) drain_posted_ = gate_.finish_drained_post(posted, authorize(observe()));
        if (staged && !drain_posted_) mark_cleanup_failure();
    }

    Gate& gate_;
    const std::string attempt_, run_;
    const Time anchor_, hard_unix_;
    MediaCallbacks callbacks_;
    Time snapshot_sequence_ = 0, service_until_ = 0, hard_until_ = 0, stage_until_ = 0, join_until_ = 0;
    Clocks snapshot_at_{};
    std::optional<Clocks> last_clock_, effective_wall_;
    std::optional<TransportDeadline> pending_, approved_;
    std::optional<Slot> slot_;
    std::deque<Work> work_;
    std::deque<std::string> cleanup_;
    std::string stop_wire_;
    Time released_frame_ = 0;
    unsigned moves_ = 0, downs_ = 0, ups_ = 0;
    bool active_ = false, revoked_ = false, painted_ = false, cleanup_failed_ = false;
    bool stop_staged_ = false, drain_requested_ = false, drain_posted_ = false;
    bool busy_ = false, receiving_cleanup_ = false;
};

} // namespace frontera::tunnel_web
