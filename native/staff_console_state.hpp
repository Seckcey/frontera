#pragma once

// Decides when a technician may see and control a Windows screen while the PC moves between its lock
// screen, sign-in page, desktop and UAC prompt. Pure: the caller supplies verified facts and the time.
// Each screen gets its own generation. Leaving a screen ends its pictures and input for good.

#include "staff_console_protocol.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace frontera::staff_console {

using Time = std::int64_t;

enum class Lock : std::uint8_t { unknown, locked, unlocked };
enum class Desktop : std::uint8_t { other, standard, winlogon };
enum class Phase : std::uint8_t { switching, await_frame, await_ack, controlling, stopping, ended };
enum class Effect : std::uint8_t { none, down, up, release };
enum class Delivery : std::uint8_t { delivered, refused, unknown };
enum class End : std::uint8_t {
    none, stop, revoked, expired, clock, exhausted, unsettled, frame_timeout, picture_stale, first_frame,
    panel_lost, helper_lost, remote_session, session_replaced, identity_changed, signed_out,
};

// What must be given back before a screen is finished with. Each is proved separately.
enum class Owed : std::uint8_t { input = 1, helper = 2, peer = 4, viewer = 8 };

// The one attempt that evidence must belong to.
struct Scope {
    std::string attempt, connection, binding;
    std::uint64_t enrollment = 0;
    Time hard_expiry = 0;
    bool operator==(const Scope&) const = default;
};

struct Stamp {
    std::uint32_t generation = 0, mapping = 0;
    bool operator==(const Stamp&) const = default;
};

struct FrameRef {
    Stamp stamp;
    FrameId id{};
    bool operator==(const FrameRef&) const = default;
};

struct Observation {
    bool console = false;       // The physical console, never RDP.
    std::uint32_t session = 0;
    Lock lock = Lock::unknown;
    std::uint32_t logon = 0;    // The Agent's own number for a verified logon. Never an account name or SID.
    bool prelogon = false;      // Positively verified that nobody is signed in.
    Desktop desktop = Desktop::other;
    bool uac = false;           // A verified UAC prompt, not only the Winlogon desktop.
    std::uint32_t context = 0;  // The verified account or prompt asking for credentials. Zero is not verified.
    std::uint32_t helper = 0;
    std::uint32_t layout = 0;   // The verified monitor, bounds, rotation and scaling. Zero is not verified.
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    Coverage coverage = Coverage::none;
    bool operator==(const Observation&) const = default;
    bool verified() const { return prelogon != (logon != 0); }
};

// The lock screen picture is on the ordinary Default desktop, so the lock state decides, not the desktop name.
// Facts that contradict each other are unknown.
constexpr ScreenKind classify(const Observation& seen) {
    if (!seen.console || !seen.session || !seen.helper || !seen.layout || !valid_screen(seen.width, seen.height) ||
        seen.desktop == Desktop::other || seen.prelogon == (seen.logon != 0)) return ScreenKind::unknown;
    const bool winlogon = seen.desktop == Desktop::winlogon;
    if (seen.uac && (!winlogon || seen.prelogon || seen.lock != Lock::unlocked)) return ScreenKind::unknown;
    if (winlogon && !seen.context) return ScreenKind::unknown;
    if (seen.prelogon) return winlogon ? ScreenKind::sign_in : ScreenKind::unknown;
    if (seen.lock == Lock::locked) return winlogon ? ScreenKind::sign_in : ScreenKind::locked;
    if (seen.lock != Lock::unlocked) return ScreenKind::unknown;
    if (!winlogon) return ScreenKind::ordinary;
    return seen.uac ? ScreenKind::uac : ScreenKind::unknown;
}

class ConsoleState {
public:
    static constexpr Time acquire_ms = 1'000, fresh_ms = 2'000, settle_ms = 2'500, confirm_ms = 3'000, outstanding_ms = 3'500,
                          visible_ms = 4'000, first_frame_ms = 8'000, observe_ms = 8'000;
    static constexpr std::uint32_t last_id = std::numeric_limits<std::uint32_t>::max();
    static constexpr std::size_t max_dispatches = 64;

    ConsoleState(Scope scope, Time now, Time grant_until, Stamp first = {1, 0})
        : scope_(std::move(scope)), now_(now), grant_(grant_until), stamp_(first) {}

    Phase phase() const { return phase_; }
    End reason() const { return reason_; }
    bool control() const { return phase_ == Phase::controlling && control_ && now_ - acquired_at_ < fresh_ms; }
    bool confirmed() const { return confirmed_; }
    Stamp stamp() const { return stamp_; }

    // A quiet screen still needs genuine new captures, also while a picture waits for its acknowledgment.
    bool needs_acquisition() const {
        return phase_ == Phase::await_frame ||
               ((phase_ == Phase::await_ack || phase_ == Phase::controlling) && now_ - acquired_at_ >= acquire_ms);
    }
    bool needs_frame() const {
        return phase_ == Phase::await_frame || (phase_ == Phase::controlling && !outstanding_ && now_ - sent_at_ >= fresh_ms);
    }

    bool observe(Time now, const Scope& scope, const Observation& seen) {
        if (!advance(now) || scope != scope_) return false;
        if (seen_ && *seen_ == seen) return true;
        if (const auto end = identity(seen); end != End::none) return finish(end, now_);
        if (seen_ && classify(*seen_) == ScreenKind::ordinary && classify(seen) == ScreenKind::ordinary && seen_->helper == seen.helper &&
            seen_->coverage == Coverage::local_verified && seen.coverage != Coverage::local_verified) return finish(End::panel_lost, now_);
        if (seen_ && !retire()) return false;
        seen_ = seen;
        if (anchored_ && seen.session == session_ && seen.helper) session_helpers_.insert(seen.helper);
        return true;
    }

    // Viewing comes before any picture. Control comes before any input.
    bool authority(Time now, const Scope& scope, bool view, bool control) {
        if (!advance(now) || scope != scope_ || (control && !view)) return false;
        const bool reduced = (view_ && !view) || (control_ && !control);
        if (reduced && phase_ != Phase::switching && !retire()) return false;
        view_ = view;
        control_ = control;
        return true;
    }

    bool grant(Time now, const Scope& scope, Time until) {
        if (!advance(now) || scope != scope_ || until < grant_ || until > scope_.hard_expiry) return false;
        grant_ = until;
        return true;
    }

    bool screen(Time now) {
        if (!advance(now) || phase_ != Phase::switching || !view_ || owed_ || !seen_ || !anchored_ || seen_->session != session_ ||
            seen_->logon != logon_ || exited_.contains(seen_->helper) || !coverage_allows(classify(*seen_), seen_->coverage)) return false;
        if (stamp_.mapping == last_id) return finish(End::exhausted, now_);
        ++stamp_.mapping;
        phase_ = Phase::await_frame;
        announced_at_ = now_;
        return true;
    }

    // A genuine capture finished on this exact screen.
    bool acquired(Time now, Stamp stamp) {
        if (!advance(now) || stamp != stamp_ || !showing()) return false;
        acquired_at_ = now_;
        captured_ = true;
        return true;
    }

    bool frame(Time now, const FrameRef& frame) {
        if (!advance(now) || frame.stamp != stamp_ || !captured_ || outstanding_ || !detail::valid_frame(frame.id) ||
            frame_sequence(frame.id) <= last_frame_ || (phase_ != Phase::await_frame && phase_ != Phase::controlling)) return false;
        last_frame_ = frame_sequence(frame.id);
        outstanding_ = frame;
        captured_ = false;
        sent_at_ = now_;
        if (phase_ == Phase::await_frame) phase_ = Phase::await_ack;
        return true;
    }

    // The viewer painted this exact picture while it was current.
    bool ack(Time now, const FrameRef& frame) {
        if (!advance(now) || !outstanding_ || frame != *outstanding_) return false;
        acknowledged_ = frame;
        acknowledged_at_ = now_;
        outstanding_.reset();
        phase_ = Phase::controlling;
        return true;
    }

    // Returns a dispatch number, or zero. The slot stands for a key or button the caller holds. It is not a key code.
    // Events on this screen are numbered from one without gaps. A refused one is used up. A gap needs a new screen.
    std::uint32_t begin_input(Time now, const FrameRef& frame, std::uint32_t sequence, std::uint32_t elapsed, Effect effect, std::uint32_t slot) {
        if (!advance(now) || frame.stamp != stamp_ || !showing() || sequence <= input_sequence_) return 0;
        if (sequence != input_sequence_ + 1) {
            retire();
            return 0;
        }
        input_sequence_ = sequence;
        if (!control() || !acknowledged_ || frame != *acknowledged_ || elapsed < input_elapsed_ || dispatches_.size() >= max_dispatches ||
            next_dispatch_ == last_id) return 0;
        input_elapsed_ = elapsed;
        dispatches_.emplace(++next_dispatch_, Dispatch{effect, slot});
        return next_dispatch_;
    }

    // Windows took the event, refused it, or nobody can tell. A key is released only when its release was delivered.
    bool complete_input(Time now, std::uint32_t dispatch, Delivery delivery) {
        if (!advance(now)) return false;
        const auto found = dispatches_.find(dispatch);
        if (found == dispatches_.end()) return false;
        const Dispatch done = found->second;
        if (delivery == Delivery::unknown) {
            lost_ = true;
            return finish(End::unsettled, now_);
        }
        dispatches_.erase(found);
        if (delivery == Delivery::delivered) {
            if (done.effect == Effect::down) held_.insert(done.slot);
            if (done.effect == Effect::up) held_.erase(done.slot);
            if (done.effect == Effect::release) held_.clear();
        }
        return true;
    }

    // Proof that one kind of work on an earlier screen was given back, or that it was not.
    bool settle(Time now, const Scope& scope, std::uint32_t generation, Owed kind, bool complete) {
        const bool live = advance(now);
        if (scope != scope_ || phase_ == Phase::ended || !(owed_ & bit(kind)) || generation != owed_generation_) return false;
        if (!complete) {
            lost_ = true;
            if (live) finish(End::unsettled, now_);
            return false;
        }
        owed_ &= ~bit(kind);
        conclude();
        return true;
    }

    // The exit of this exact helper is verified, and it can never come back. That returns its own buffers only.
    bool helper_exited(Time now, const Scope& scope, std::uint32_t helper) {
        const bool live = advance(now);
        if (scope != scope_ || phase_ == Phase::ended || !helper || !exited_.insert(helper).second) return false;
        if (owed_ && helper == owed_helper_) {
            owed_ &= ~bit(Owed::helper);
            if (owed_ & bit(Owed::input)) {
                lost_ = true;
                if (live) return finish(End::unsettled, now_);
            }
            conclude();
        }
        if (!live || !seen_ || helper != seen_->helper) return true;
        const bool input = !held_.empty() || !dispatches_.empty();
        if (input) lost_ = true;
        if (input || classify(*seen_) == ScreenKind::ordinary) finish(input ? End::unsettled : End::helper_lost, now_);
        else if (retire()) seen_.reset();
        if (owed_helper_ == helper) owed_ &= ~bit(Owed::helper);
        return phase_ == Phase::switching;
    }

    bool stop(Time now, const Scope& scope, End reason) {
        if (!advance(now) || scope != scope_ || (reason != End::stop && reason != End::revoked)) return false;
        finish(reason, now_);
        return true;
    }

    // A verified signed receipt for this attempt. It confirms only with everything given back inside the time limit.
    bool receipt(Time now, const Scope& scope, bool valid) {
        advance(now);
        if (scope != scope_ || phase_ != Phase::stopping || !valid || now_ - stopped_at_ >= confirm_ms) return false;
        receipt_ = true;
        conclude();
        return true;
    }

    void tick(Time now) { advance(now); }

private:
    struct Dispatch { Effect effect; std::uint32_t slot; };

    static constexpr unsigned bit(Owed kind) { return static_cast<unsigned>(kind); }
    static std::uint64_t frame_sequence(const FrameId& id) {
        std::uint64_t value = 0;
        for (std::size_t index = 0; index < 8; ++index) value = value << 8 | id[index];
        return value;
    }
    bool showing() const { return phase_ == Phase::await_frame || phase_ == Phase::await_ack || phase_ == Phase::controlling; }

    End identity(const Observation& seen) {
        if (!seen.console) return End::remote_session;
        if (!anchored_) {
            if (seen.verified() && seen.session && seen.helper) {
                anchored_ = true;
                session_ = seen.session;
                logon_ = seen.logon;
            }
            return End::none;
        }
        if (!seen.session) return End::none; // Windows names no console session while it switches.
        const bool signed_in = seen.verified() && seen.logon && seen.lock == Lock::unlocked && seen.helper;
        if (seen.session != session_) {
            // Windows can give a first sign-in its own session. Follow it once, complete and into a helper that
            // never served the old session. Until then the new session stays hidden and changes nothing.
            if (logon_) return End::session_replaced;
            if (!signed_in) return End::none;
            if (session_helpers_.contains(seen.helper) || exited_.contains(seen.helper)) return End::session_replaced;
            session_ = seen.session;
            logon_ = seen.logon;
            session_helpers_.clear();
            return End::none;
        }
        if (!seen.verified() || seen.logon == logon_) return End::none;
        if (logon_) return seen.logon ? End::identity_changed : End::signed_out;
        if (signed_in) logon_ = seen.logon;
        return End::none;
    }

    // Handles every limit that passed, earliest first, before any new fact counts.
    // Returns false once the attempt is stopping or ended.
    bool advance(Time now) {
        if (phase_ == Phase::ended) return false;
        if (now < now_) {
            lost_ = true;
            return phase_ == Phase::stopping ? false : finish(End::clock, now_);
        }
        now_ = now;
        if (phase_ != Phase::stopping) {
            End reason = End::none;
            Time first = now_ + 1;
            const auto due = [&](bool applies, Time at, End why) {
                if (applies && at < first) { first = at; reason = why; }
            };
            due(owed_ != 0, owed_by_, End::unsettled);
            due(true, std::min(grant_, scope_.hard_expiry), End::expired);
            due(outstanding_.has_value(), sent_at_ + outstanding_ms, End::frame_timeout);
            due(phase_ == Phase::controlling, acknowledged_at_ + visible_ms, End::picture_stale);
            due(phase_ == Phase::await_frame, announced_at_ + first_frame_ms, End::first_frame);
            if (reason == End::none) return true;
            finish(reason, first);
        }
        if (owed_ && now_ >= owed_by_) lost_ = true;
        if (now_ - stopped_at_ >= observe_ms) phase_ = Phase::ended;
        return false;
    }

    // An older debt keeps its own deadline. No screen opens until it is paid, so there is never a second one.
    void leave(Time at) {
        unsigned owed = 0;
        if (!held_.empty() || !dispatches_.empty()) owed |= bit(Owed::input);
        if (captured_ || outstanding_) owed |= bit(Owed::helper);
        if (outstanding_) owed |= bit(Owed::peer) | bit(Owed::viewer);
        if (!owed_ && owed) {
            owed_ = owed;
            owed_generation_ = stamp_.generation;
            owed_helper_ = seen_ ? seen_->helper : 0;
            owed_by_ = at + settle_ms;
        }
        captured_ = false;
        outstanding_.reset();
        acknowledged_.reset();
        held_.clear();
        dispatches_.clear();
        input_sequence_ = input_elapsed_ = 0;
    }

    bool retire() {
        if (stamp_.generation == last_id) return finish(End::exhausted, now_);
        leave(now_);
        ++stamp_.generation;
        phase_ = Phase::switching;
        return true;
    }

    bool finish(End reason, Time at) {
        leave(at);
        reason_ = reason;
        phase_ = Phase::stopping;
        stopped_at_ = at;
        return false;
    }

    void conclude() {
        if (phase_ != Phase::stopping || !receipt_ || owed_ || lost_ || now_ - stopped_at_ >= confirm_ms) return;
        confirmed_ = true;
        phase_ = Phase::ended;
    }

    Scope scope_;
    Time now_, grant_;
    Stamp stamp_;
    Phase phase_ = Phase::switching;
    End reason_ = End::none;
    bool view_ = false, control_ = false, confirmed_ = false, receipt_ = false, lost_ = false;
    std::optional<Observation> seen_;
    bool anchored_ = false;
    std::uint32_t session_ = 0, logon_ = 0;
    std::set<std::uint32_t> session_helpers_, exited_;
    Time announced_at_ = 0, acquired_at_ = 0, sent_at_ = 0, acknowledged_at_ = 0, stopped_at_ = 0;
    bool captured_ = false;
    std::optional<FrameRef> outstanding_, acknowledged_;
    std::uint64_t last_frame_ = 0;
    std::uint32_t input_sequence_ = 0, input_elapsed_ = 0, next_dispatch_ = 0;
    std::map<std::uint32_t, Dispatch> dispatches_;
    std::set<std::uint32_t> held_;
    unsigned owed_ = 0;
    std::uint32_t owed_generation_ = 0, owed_helper_ = 0;
    Time owed_by_ = 0;
};

} // namespace frontera::staff_console
