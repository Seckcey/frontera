#pragma once

// Decides when a technician may see and control a Windows screen while the PC moves between its lock
// screen, sign-in page, desktop and UAC prompt. Pure: the caller supplies verified facts and the time.
// Each screen gets its own generation. Leaving a screen ends its pictures and input for good.

#include "staff_console_protocol.hpp"

#include <cstdint>
#include <limits>
#include <optional>
#include <set>

namespace frontera::staff_console {

using Time = std::int64_t;

enum class Lock : std::uint8_t { unknown, locked, unlocked };
enum class Desktop : std::uint8_t { other, standard, winlogon };
enum class Phase : std::uint8_t { switching, await_frame, await_ack, controlling, stopping, ended };
enum class Effect : std::uint8_t { none, down, up, release };
enum class End : std::uint8_t {
    none, stop, revoked, expired, clock, exhausted, unsettled, frame_timeout, picture_stale, first_frame,
    panel_lost, helper_lost, remote_session, session_replaced, identity_changed, signed_out,
};

struct Observation {
    bool console = false;       // The physical console, never RDP.
    std::uint32_t session = 0;
    Lock lock = Lock::unknown;
    std::uint32_t logon = 0;    // The Agent's own number for a verified logon. Never an account name or SID.
    bool prelogon = false;      // Positively verified that nobody is signed in.
    Desktop desktop = Desktop::other;
    bool uac = false;           // A verified UAC prompt, not only the Winlogon desktop.
    std::uint32_t context = 0;  // Changes when the account shown for sign-in changes.
    std::uint32_t helper = 0;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    Coverage coverage = Coverage::none;
    bool operator==(const Observation&) const = default;
};

// The lock screen picture is on the ordinary Default desktop, so the lock state decides, not the desktop name.
constexpr ScreenKind classify(const Observation& seen) {
    if (!seen.console || !seen.session || !seen.helper || !seen.width || !seen.height || seen.width > max_dimension ||
        seen.height > max_dimension || seen.desktop == Desktop::other || seen.prelogon == (seen.logon != 0))
        return ScreenKind::unknown;
    if (seen.prelogon) return ScreenKind::sign_in;
    if (seen.lock == Lock::locked) return seen.desktop == Desktop::standard ? ScreenKind::locked : ScreenKind::sign_in;
    if (seen.lock != Lock::unlocked) return ScreenKind::unknown;
    if (seen.desktop == Desktop::standard) return ScreenKind::ordinary;
    return seen.uac ? ScreenKind::uac : ScreenKind::unknown;
}

class ConsoleState {
public:
    static constexpr Time fresh_ms = 2'000, settle_ms = 2'500, confirm_ms = 3'000, outstanding_ms = 3'500,
                          visible_ms = 4'000, first_frame_ms = 8'000, observe_ms = 8'000;
    static constexpr std::uint32_t last_id = std::numeric_limits<std::uint32_t>::max();

    ConsoleState(Time now, Time hard_expiry, Time grant_until, std::uint32_t generation = 1, std::uint32_t mapping = 0)
        : now_(now), hard_(hard_expiry), grant_(grant_until), generation_(generation), mapping_(mapping) {}

    Phase phase() const { return phase_; }
    End reason() const { return reason_; }
    bool control() const { return phase_ == Phase::controlling && authority_; }
    bool confirmed() const { return confirmed_; }
    std::uint32_t generation() const { return generation_; }
    std::uint32_t mapping() const { return mapping_; }
    ScreenKind kind() const { return seen_ ? classify(*seen_) : ScreenKind::unknown; }

    // A quiet screen still needs a genuine new capture. Nothing else keeps a picture current.
    bool needs_frame() const {
        return phase_ == Phase::await_frame || (phase_ == Phase::controlling && !outstanding_ && now_ - sent_at_ >= fresh_ms);
    }

    bool observe(Time now, const Observation& seen) {
        if (!advance(now)) return false;
        if (seen_ && *seen_ == seen) return true;
        const auto kind = classify(seen);
        if (const auto end = identity(seen); end != End::none) return finish(end);
        if (seen_ && classify(*seen_) == ScreenKind::ordinary && kind == ScreenKind::ordinary && seen_->helper == seen.helper &&
            seen_->coverage == Coverage::local_verified && seen.coverage != Coverage::local_verified) return finish(End::panel_lost);
        if (seen_ && !retire()) return false;
        seen_ = seen;
        helper_ = seen.helper;
        if (seen.session == session_) session_helper_ = seen.helper;
        return true;
    }

    bool screen(Time now) {
        if (!advance(now) || phase_ != Phase::switching || !seen_ || settling_ || !anchored_ || seen_->session != session_ ||
            !coverage_allows(classify(*seen_), seen_->coverage)) return false;
        if (mapping_ == last_id) return finish(End::exhausted);
        ++mapping_;
        phase_ = Phase::await_frame;
        announced_at_ = now_;
        return true;
    }

    bool frame(Time now, std::uint64_t sequence, bool fresh) {
        if (!advance(now) || !fresh || outstanding_ || sequence <= last_frame_ || sequence > max_frame_sequence ||
            (phase_ != Phase::await_frame && phase_ != Phase::controlling)) return false;
        last_frame_ = sequence;
        outstanding_ = sequence;
        sent_at_ = now_;
        if (phase_ == Phase::await_frame) phase_ = Phase::await_ack;
        return true;
    }

    bool ack(Time now, std::uint32_t generation, std::uint32_t mapping, std::uint64_t sequence) {
        if (!advance(now) || !outstanding_ || generation != generation_ || mapping != mapping_ || sequence != *outstanding_)
            return false;
        acknowledged_ = sequence;
        acknowledged_at_ = now_;
        outstanding_.reset();
        phase_ = Phase::controlling;
        return true;
    }

    // A refused event in the current scope also uses up its number, so it cannot be sent again.
    bool input(Time now, std::uint32_t generation, std::uint32_t mapping, std::uint64_t frame, std::uint32_t sequence,
               std::uint32_t elapsed, Effect effect, std::uint32_t code) {
        if (!advance(now) || phase_ != Phase::controlling || generation != generation_ || mapping != mapping_ ||
            frame != acknowledged_ || sequence <= input_sequence_) return false;
        input_sequence_ = sequence;
        if (!authority_ || elapsed < input_elapsed_) return false;
        input_elapsed_ = elapsed;
        if (effect == Effect::down) held_.insert(code);
        if (effect == Effect::up) held_.erase(code);
        if (effect == Effect::release) held_.clear();
        return true;
    }

    bool grant(Time now, Time until) {
        if (!advance(now) || until < grant_ || until > hard_) return false;
        grant_ = until;
        return true;
    }

    bool authority(Time now, bool verified) {
        if (!advance(now)) return false;
        if (authority_ && !verified && phase_ != Phase::switching && !retire()) return false;
        authority_ = verified;
        return true;
    }

    // Evidence that held input was released and buffers were returned on the screen they belonged to.
    bool settle(Time now, std::uint32_t generation, bool complete) {
        const bool live = advance(now);
        if (phase_ == Phase::ended || !settling_ || generation != settle_generation_) return false;
        if (!complete) {
            lost_ = true;
            if (live) finish(End::unsettled);
            return false;
        }
        settling_ = false;
        conclude();
        return true;
    }

    // The exit of this exact helper is verified. Its buffers are gone. Held input it never released is not.
    bool helper_lost(Time now, std::uint32_t helper) {
        const bool live = advance(now);
        if (phase_ == Phase::ended || !helper) return false;
        bool known = false;
        if (settling_ && helper == settle_helper_) {
            known = true;
            if (settle_held_) lost_ = true;
            else settling_ = false;
            if (live && lost_) return finish(End::unsettled);
            conclude();
        }
        if (!live || !seen_ || helper != seen_->helper) return known;
        if (!held_.empty()) {
            lost_ = true;
            return finish(End::unsettled);
        }
        if (classify(*seen_) == ScreenKind::ordinary) {
            outstanding_.reset();
            return finish(End::helper_lost);
        }
        outstanding_.reset();
        if (!retire()) return false;
        seen_.reset();
        return true;
    }

    bool stop(Time now, End reason) {
        if (!advance(now) || (reason != End::stop && reason != End::revoked)) return false;
        finish(reason);
        return true;
    }

    // A verified signed receipt. It confirms only with complete local settlement inside the time limit.
    bool receipt(Time now, bool valid) {
        advance(now);
        if (phase_ != Phase::stopping || !valid || now_ - stopped_at_ >= confirm_ms) return false;
        receipt_ = true;
        conclude();
        return true;
    }

    void tick(Time now) { advance(now); }

private:
    End identity(const Observation& seen) {
        if (!seen.console) return End::remote_session;
        const bool verified = seen.prelogon != (seen.logon != 0);
        if (!anchored_) {
            if (verified) anchor(seen);
            return End::none;
        }
        if (!seen.session) return End::none; // Windows names no console session while it switches.
        if (seen.session != session_) {
            // Windows can give a first sign-in its own session. Follow it once, into a new helper, and only
            // when this attempt began with nobody signed in. Until then the new session stays hidden.
            if (logon_ || seen.helper == session_helper_) return End::session_replaced;
            if (verified && seen.logon && seen.lock == Lock::unlocked) anchor(seen);
            return End::none;
        }
        if (!verified || seen.logon == logon_) return End::none;
        if (!logon_) {
            anchor(seen);
            return End::none;
        }
        return seen.logon ? End::identity_changed : End::signed_out;
    }

    void anchor(const Observation& seen) {
        anchored_ = true;
        session_ = seen.session;
        logon_ = seen.logon;
    }

    // Returns false once the attempt is stopping or ended.
    bool advance(Time now) {
        if (phase_ == Phase::ended) return false;
        if (now < now_) return phase_ == Phase::stopping ? (lost_ = true, false) : finish(End::clock);
        now_ = now;
        if (phase_ == Phase::stopping) {
            if (settling_ && now_ >= settle_by_) lost_ = true;
            if (now_ - stopped_at_ >= observe_ms) phase_ = Phase::ended;
            return false;
        }
        if (now_ >= hard_ || now_ >= grant_) return finish(End::expired);
        if (settling_ && now_ >= settle_by_) {
            lost_ = true;
            return finish(End::unsettled);
        }
        if (outstanding_ && now_ - sent_at_ >= outstanding_ms) return finish(End::frame_timeout);
        if (phase_ == Phase::controlling && now_ - acknowledged_at_ >= visible_ms) return finish(End::picture_stale);
        if (phase_ == Phase::await_frame && now_ - announced_at_ >= first_frame_ms) return finish(End::first_frame);
        return true;
    }

    void await_settlement() {
        if (!settling_ && (outstanding_ || !held_.empty())) {
            settling_ = true;
            settle_held_ = !held_.empty();
            settle_generation_ = generation_;
            settle_helper_ = helper_;
            settle_by_ = now_ + settle_ms;
        }
        outstanding_.reset();
        held_.clear();
        acknowledged_ = 0;
        input_sequence_ = input_elapsed_ = 0;
    }

    bool retire() {
        if (generation_ == last_id) return finish(End::exhausted);
        await_settlement();
        ++generation_;
        phase_ = Phase::switching;
        return true;
    }

    bool finish(End reason) {
        await_settlement();
        reason_ = reason;
        phase_ = Phase::stopping;
        stopped_at_ = now_;
        return false;
    }

    void conclude() {
        if (phase_ != Phase::stopping || !receipt_ || settling_ || lost_ || now_ - stopped_at_ >= confirm_ms) return;
        confirmed_ = true;
        phase_ = Phase::ended;
    }

    Time now_, hard_, grant_;
    std::uint32_t generation_, mapping_;
    Phase phase_ = Phase::switching;
    End reason_ = End::none;
    bool authority_ = false, confirmed_ = false, receipt_ = false, lost_ = false;
    std::optional<Observation> seen_;
    bool anchored_ = false;
    std::uint32_t session_ = 0, logon_ = 0, helper_ = 0, session_helper_ = 0;
    Time announced_at_ = 0, sent_at_ = 0, acknowledged_at_ = 0, stopped_at_ = 0;
    std::optional<std::uint64_t> outstanding_;
    std::uint64_t last_frame_ = 0, acknowledged_ = 0;
    std::uint32_t input_sequence_ = 0, input_elapsed_ = 0;
    std::set<std::uint32_t> held_;
    bool settling_ = false, settle_held_ = false;
    std::uint32_t settle_generation_ = 0, settle_helper_ = 0;
    Time settle_by_ = 0;
};

} // namespace frontera::staff_console
