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
    std::uint32_t context = 0;  // The sign-in page or prompt as one unbroken picture, never whose account is on it. Zero is not verified.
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
    static constexpr Time acquire_ms = 1'000, fresh_ms = 2'000, confirm_ms = 3'000, observe_ms = 8'000, refresh_ms = timing::refresh_ms,
                          settle_ms = timing::local_settle_ms, viewer_settle_ms = timing::viewer_settle_ms, outstanding_ms = timing::outstanding_ms,
                          visible_ms = timing::visible_ms, first_frame_ms = timing::first_picture_ms;
    static constexpr std::uint32_t last_id = std::numeric_limits<std::uint32_t>::max();
    static constexpr std::size_t max_dispatches = 64;

    ConsoleState(Scope scope, Time now, Time grant_until, Stamp first = {1, 0})
        : scope_(std::move(scope)), now_(now), grant_(grant_until), stamp_(first) {}

    Phase phase() const { return phase_; }
    End reason() const { return reason_; }
    bool control() const { return phase_ == Phase::controlling && control_ && !suspended_ && now_ - acquired_at_ < fresh_ms; }
    bool showing() const { return phase_ == Phase::await_frame || phase_ == Phase::await_ack || phase_ == Phase::controlling; }
    bool confirmed() const { return confirmed_; }
    Stamp stamp() const { return stamp_; }
    unsigned owed() const { return owed_; } // Bits of Owed, all from one earlier screen.
    std::uint32_t owed_generation() const { return owed_ ? owed_generation_ : 0; }
    bool lost() const { return lost_; }     // Something will never come back.
    unsigned unpaid() const { return unpaid_; } // Bits of Owed: what ended the attempt because it did not come back.

    // A quiet screen still needs genuine new captures, also while a picture waits for its acknowledgment.
    // Give back an unpublished capture before starting the next one.
    bool needs_capture() const {
        if (capture_ && !capture_->complete) return false;
        if (phase_ == Phase::await_frame) return !capture_ || now_ - capture_->begun >= acquire_ms;
        return (phase_ == Phase::await_ack || phase_ == Phase::controlling) && now_ - acquired_at_ >= acquire_ms;
    }
    bool needs_frame() const {
        return phase_ == Phase::await_frame || (phase_ == Phase::controlling && !outstanding_ && now_ - sent_at_ >= refresh_ms);
    }

    bool observe(Time now, const Scope& scope, const Observation& seen) {
        if (!advance(now) || scope != scope_) return false;
        if (seen_ && *seen_ == seen) return true;
        if (const auto end = identity(seen); end != End::none) return finish(end, now_);
        if (serves_desktop() && classify(seen) == ScreenKind::ordinary && seen_->helper == seen.helper &&
            seen_->coverage == Coverage::local_verified && seen.coverage != Coverage::local_verified) return finish(End::panel_lost, now_);
        if (seen_ && !retire()) return false;
        seen_ = seen;
        if (seen.prelogon && seen.verified() && seen.session == session_ && seen.helper) prelogon_helpers_.insert(seen.helper);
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

    // The same screen begins anew with a whole picture. What is allowed stays.
    bool restart(Time now) { return advance(now) && showing() && retire(); }

    // The technician's line is silent, see LineWatch. Nothing is typed, and the screen, its numbers and its pictures go on.
    void viewer_hidden(Time now, bool hidden) {
        if (!advance(now)) return;
        viewer_hidden_ = hidden;
        suspended_ = true;
        if (!hidden) {
            acknowledged_.reset();
            if (showing()) {
                phase_ = Phase::await_frame;
                announced_at_ = now_;
                suspended_ = true;
            }
        }
    }
    void route_freeze(bool switching) { if (showing()) { suspended_ = true; switching_route_ = switching; } }
    void suspend() { suspended_ = showing(); }
    void resume() { suspended_ = false; }
    // The helper has let go of everything that was held, and the screen stays.
    void let_go() { held_.clear(); }

    bool grant(Time now, const Scope& scope, Time until) {
        if (!advance(now) || scope != scope_ || until < grant_ || until > scope_.hard_expiry) return false;
        grant_ = until;
        return true;
    }

    bool screen(Time now) {
        if (!advance(now) || phase_ != Phase::switching || !view_ || owed_ || !seen_ || !anchored_ || seen_->session != session_ ||
            seen_->logon != logon_ || !eligible(seen_->helper) || !coverage_allows(classify(*seen_), seen_->coverage)) return false;
        if (stamp_.mapping == last_id) return finish(End::exhausted, now_);
        ++stamp_.mapping;
        phase_ = Phase::await_frame;
        announced_at_ = now_;
        return true;
    }

    // Returns a capture number, or zero. From here the helper owes a buffer. One capture at a time.
    std::uint32_t begin_capture(Time now, Stamp stamp) {
        if (!advance(now) || stamp != stamp_ || !showing() || capture_ || switching_route_ || viewer_hidden_) return 0;
        if (next_capture_ == last_id) { if (direct_epoch_) finish(End::exhausted, now_); return 0; }
        capture_ = Capture{++next_capture_, now_, false};
        return next_capture_;
    }

    // A genuine capture finished, and the encoder may now hold a copy. Its age counts from when it began.
    bool end_capture(Time now, const Scope& scope, std::uint32_t capture, bool succeeded) {
        if (!advance(now) || scope != scope_ || !capture_ || capture_->number != capture || capture_->complete) return false;
        if (!succeeded) {
            capture_.reset();
            return true;
        }
        capture_->complete = true;
        acquired_at_ = capture_->begun;
        return true;
    }

    // The helper and the encoder both gave back a capture that was never published.
    bool return_capture(Time now, const Scope& scope, std::uint32_t capture) {
        if (!advance(now) || scope != scope_ || !capture_ || capture_->number != capture || !capture_->complete) return false;
        capture_.reset();
        return true;
    }

    // FC03 uses the transport's bounded issued set instead of outstanding_.
    // An epoch change keeps the same screen's input and dispatch sequence.
    void route_open(Time now) {
        if (!advance(now) || !showing()) return;
        direct_epoch_ = true;
        switching_route_ = false;
        acknowledged_.reset();
        phase_ = Phase::await_frame;
        announced_at_ = now_;
        suspended_ = true;
    }
    bool publish_direct(Time now, const Scope& scope, std::uint32_t capture, const FrameRef& frame) {
        if (!advance(now) || !showing() || scope != scope_ || stamp_ != frame.stamp || !capture_ || !capture_->complete ||
            capture_->number != capture || now_ - capture_->begun >= 500 || !detail::valid_frame(frame.id) ||
            frame_sequence(frame.id) <= last_frame_) return false;
        last_frame_ = frame_sequence(frame.id);
        sent_at_ = now_;
        capture_.reset();
        return true;
    }
    bool painted_direct(Time now, const FrameRef& frame, bool paused) {
        if (!advance(now) || viewer_hidden_ || !showing() || frame.stamp != stamp_ || !detail::valid_frame(frame.id) ||
            frame_sequence(frame.id) > last_frame_ || (acknowledged_ && frame_sequence(acknowledged_->id) >= frame_sequence(frame.id))) return false;
        acknowledged_ = frame;
        acknowledged_at_ = now_;
        phase_ = Phase::controlling;
        suspended_ = paused;
        return true;
    }

    // Publishes one recent capture as one picture.
    bool frame(Time now, const Scope& scope, std::uint32_t capture, const FrameRef& frame) {
        if (!advance(now) || scope != scope_ || frame.stamp != stamp_ || !capture_ || capture_->number != capture || !capture_->complete ||
            now_ - capture_->begun >= fresh_ms || outstanding_ || !detail::valid_frame(frame.id) || frame_sequence(frame.id) <= last_frame_ ||
            (phase_ != Phase::await_frame && phase_ != Phase::controlling)) return false;
        last_frame_ = frame_sequence(frame.id);
        outstanding_ = frame;
        capture_.reset();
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

    // One key is delivered in order, and release-all waits for every key. An event that has to wait is not used up.
    bool input_waits(Effect effect, std::uint32_t slot) const {
        if (effect == Effect::none) return false;
        return std::any_of(dispatches_.begin(), dispatches_.end(), [&](const auto& item) {
            const auto& other = item.second;
            return other.effect != Effect::none && (effect == Effect::release || other.effect == Effect::release || other.slot == slot);
        });
    }

    // Returns a dispatch number, or zero. The slot stands for a key or button the caller holds. It is not a key code.
    // Events on this screen are numbered from one without gaps. A refused one is used up. A gap needs a new screen.
    std::uint32_t begin_input(Time now, const FrameRef& frame, std::uint32_t sequence, std::uint32_t elapsed, Effect effect, std::uint32_t slot) {
        if (!advance(now) || frame.stamp != stamp_ || !showing() || sequence <= input_sequence_) return 0;
        if (sequence != input_sequence_ + 1) {
            retire();
            return 0;
        }
        if (direct_epoch_) {
            if (elapsed < input_elapsed_) { input_sequence_ = sequence; return 0; }
            input_elapsed_ = elapsed; // Includes stale and refused events on this screen.
        }
        if (suspended_) { // Nothing comes of it, so it waits for nobody.
            input_sequence_ = sequence;
            return 0;
        }
        if (input_waits(effect, slot)) return 0;
        input_sequence_ = sequence;
        if (!control() || !acknowledged_ || frame != *acknowledged_ || elapsed < input_elapsed_ || dispatches_.size() >= max_dispatches ||
            next_dispatch_ == last_id) return 0;
        input_elapsed_ = elapsed;
        dispatches_.emplace(++next_dispatch_, Dispatch{effect, slot});
        return next_dispatch_;
    }

    // The same for an event that was just refused here. The helper counts every one of them, so it has to hear of this one as well. It
    // refuses it for itself, and whatever it says about it finds its place.
    std::uint32_t pass_input(Effect effect, std::uint32_t slot) {
        if (!showing() || dispatches_.size() >= max_dispatches || next_dispatch_ == last_id) return 0;
        dispatches_.emplace(++next_dispatch_, Dispatch{effect, slot});
        return next_dispatch_;
    }

    // It never left this process, so its number is free again. The helper takes only the next one, also on the next screen.
    void input_not_sent(std::uint32_t dispatch) { if (dispatches_.erase(dispatch) && dispatch == next_dispatch_) --next_dispatch_; }

    // Windows took the event, refused it, or nobody can tell. A key is released only when its release was delivered. `stays` is false
    // for a key that has gone down and is up again already.
    bool complete_input(Time now, const Scope& scope, std::uint32_t dispatch, Delivery delivery, bool stays = true) {
        if (!advance(now) || scope != scope_) return false;
        const auto found = dispatches_.find(dispatch);
        if (found == dispatches_.end()) return false;
        const Dispatch done = found->second;
        if (delivery == Delivery::unknown) {
            lost_ = true;
            unpaid_ |= bit(Owed::input);
            return finish(End::unsettled, now_);
        }
        dispatches_.erase(found);
        if (delivery == Delivery::delivered) {
            if (done.effect == Effect::down && stays) held_.insert(done.slot);
            if (done.effect == Effect::up) held_.erase(done.slot);
            if (done.effect == Effect::release) held_.clear();
        }
        return true;
    }

    // Proof that one kind of work on an earlier screen was given back, or that it was not.
    bool settle(Time now, const Scope& scope, std::uint32_t generation, Owed kind, bool complete) {
        const bool live = advance(now);
        if (kind != Owed::input && kind != Owed::helper && kind != Owed::peer && kind != Owed::viewer) return false; // One at a time, never a mixture.
        if (scope != scope_ || phase_ == Phase::ended || !(owed_ & bit(kind)) || generation != owed_generation_) return false;
        // A picture that was on its way when the screen changed is paid for by the viewer's own receipt, see cleared. Only the end
        // of the attempt itself, when the lane is gone, can be settled here.
        if (complete && kind == Owed::viewer && generation != stamp_.generation) return false;
        if (!complete) {
            lost_ = true;
            unpaid_ |= bit(kind);
            if (live) finish(End::unsettled, now_);
            return false;
        }
        owed_ &= ~bit(kind);
        conclude();
        return true;
    }

    // The viewer dropped the one picture that was on its way when this screen ended, and cleared its canvas. That pays the
    // viewer's part of the debt and nothing else. A picture that was acknowledged before is not owed, so then this says nothing.
    bool cleared(Time now, const FrameRef& frame) {
        advance(now);
        if (phase_ == Phase::ended || !(owed_ & bit(Owed::viewer)) || !owed_frame_ || frame != *owed_frame_) return false;
        owed_ &= ~bit(Owed::viewer);
        conclude();
        return true;
    }

    // The exit of this exact helper is verified, and it can never come back. That returns its own buffers only.
    bool helper_exited(Time now, const Scope& scope, std::uint32_t helper) {
        const bool live = advance(now);
        const bool desktop = serves_desktop();
        if (scope != scope_ || phase_ == Phase::ended || !helper || !exited_.insert(helper).second) return false;
        if (owed_ && helper == owed_helper_) {
            owed_ &= ~bit(Owed::helper);
            if (owed_ & bit(Owed::input)) {
                lost_ = true;
                unpaid_ |= bit(Owed::input);
                if (live) return finish(End::unsettled, now_);
            }
            conclude();
        }
        if (!live || !seen_ || helper != seen_->helper) return true;
        const bool input = !held_.empty() || !dispatches_.empty();
        if (input) { lost_ = true; unpaid_ |= bit(Owed::input); }
        if (input || desktop) finish(input ? End::unsettled : End::helper_lost, now_);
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
    struct Capture { std::uint32_t number; Time begun; bool complete; };

    static constexpr unsigned bit(Owed kind) { return static_cast<unsigned>(kind); }
    static std::uint64_t frame_sequence(const FrameId& id) {
        std::uint64_t value = 0;
        for (std::size_t index = 0; index < 8; ++index) value = value << 8 | id[index];
        return value;
    }
    // A helper that exited, or that served the sign-in page before the first sign-in, never shows another screen.
    bool eligible(std::uint32_t helper) const { return !exited_.contains(helper) && !(logon_ && prelogon_helpers_.contains(helper)); }
    // The desktop's own helper, not a sign-in helper that is waiting to be replaced.
    bool serves_desktop() const {
        return seen_ && logon_ && seen_->session == session_ && seen_->logon == logon_ && eligible(seen_->helper) &&
               classify(*seen_) == ScreenKind::ordinary;
    }
    // What is late by now. The viewer answers over the line and has longer than everybody on this computer.
    unsigned overdue() const { return (now_ >= owed_by_ ? owed_ & ~bit(Owed::viewer) : 0) | (now_ >= viewer_by_ ? owed_ & bit(Owed::viewer) : 0); }

    End identity(const Observation& seen) {
        if (!seen.console) return End::remote_session;
        if (!seen.session) return End::none; // Windows names no console session while it switches.
        const auto replaced_by = [&seen](std::uint32_t session, std::uint32_t logon) {
            if (seen.session != session) return End::session_replaced;
            if (!seen.verified() || seen.logon == logon) return End::none;
            return seen.logon ? End::identity_changed : End::signed_out;
        };
        if (!anchored_) {
            if (seen.verified()) {
                anchored_ = true;
                session_ = seen.session;
                logon_ = seen.logon;
            }
            return End::none;
        }
        if (logon_) return replaced_by(session_, logon_);

        // Nobody was signed in. The first person verified is the only one this attempt can follow, even before
        // a helper is ready. Windows may give them their own session.
        if (!first_logon_) {
            if (!seen.verified() || !seen.logon) return End::none;
            first_session_ = seen.session;
            first_logon_ = seen.logon;
        } else if (const auto end = replaced_by(first_session_, first_logon_); end != End::none) return end;
        if (!seen.verified() || seen.lock != Lock::unlocked || !seen.helper) return End::none;
        if (exited_.contains(seen.helper) || prelogon_helpers_.contains(seen.helper))
            return seen.session == session_ ? End::none : End::session_replaced;
        session_ = first_session_;
        logon_ = first_logon_;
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
            due((owed_ & ~bit(Owed::viewer)) != 0, owed_by_, End::unsettled);
            due((owed_ & bit(Owed::viewer)) != 0, viewer_by_, End::unsettled);
            due(true, std::min(grant_, scope_.hard_expiry), End::expired);
            due(outstanding_.has_value(), sent_at_ + outstanding_ms, End::frame_timeout);
            due(!viewer_hidden_ && !switching_route_ && phase_ == Phase::controlling, acknowledged_at_ + visible_ms, End::picture_stale);
            due(!viewer_hidden_ && !switching_route_ && phase_ == Phase::await_frame, announced_at_ + first_frame_ms, End::first_frame);
            if (reason == End::none) return true;
            if (reason == End::unsettled) unpaid_ |= overdue();
            finish(reason, first);
        }
        if (overdue()) lost_ = true;
        if (now_ - stopped_at_ >= observe_ms) phase_ = Phase::ended;
        return false;
    }

    // An older debt keeps its own deadlines. No screen opens until it is paid, so there is never a second one.
    void leave(Time at) {
        unsigned owed = 0;
        if (!held_.empty() || !dispatches_.empty()) owed |= bit(Owed::input);
        if (capture_ || outstanding_) owed |= bit(Owed::helper);
        if ((capture_ && capture_->complete) || outstanding_) owed |= bit(Owed::peer);
        if (outstanding_) owed |= bit(Owed::viewer);
        if (!owed_ && owed) {
            owed_ = owed;
            owed_generation_ = stamp_.generation;
            owed_helper_ = seen_ ? seen_->helper : 0;
            owed_frame_ = outstanding_;
            owed_by_ = at + settle_ms;
            viewer_by_ = at + viewer_settle_ms;
        }
        capture_.reset();
        outstanding_.reset();
        acknowledged_.reset();
        held_.clear();
        dispatches_.clear();
        input_sequence_ = input_elapsed_ = 0;
        switching_route_ = suspended_ = false;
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
    bool viewer_hidden_ = false;
    bool view_ = false, control_ = false, confirmed_ = false, receipt_ = false, lost_ = false, suspended_ = false, switching_route_ = false, direct_epoch_ = false;
    std::optional<Observation> seen_;
    bool anchored_ = false;
    std::uint32_t session_ = 0, logon_ = 0, first_session_ = 0, first_logon_ = 0;
    std::set<std::uint32_t> prelogon_helpers_, exited_;
    Time announced_at_ = 0, acquired_at_ = 0, sent_at_ = 0, acknowledged_at_ = 0, stopped_at_ = 0;
    std::optional<Capture> capture_;
    std::uint32_t next_capture_ = 0;
    std::optional<FrameRef> outstanding_, acknowledged_;
    std::uint64_t last_frame_ = 0;
    std::uint32_t input_sequence_ = 0, input_elapsed_ = 0, next_dispatch_ = 0;
    std::map<std::uint32_t, Dispatch> dispatches_;
    std::set<std::uint32_t> held_;
    unsigned owed_ = 0, unpaid_ = 0;
    std::uint32_t owed_generation_ = 0, owed_helper_ = 0;
    std::optional<FrameRef> owed_frame_;
    Time owed_by_ = 0, viewer_by_ = 0;
};

// Whether the line to the technician is silent, and when he may type again. Every end finds that out for itself, see `timing`. This is
// what the host knows: when it has heard from the viewer, never when the viewer has sent something.
class LineWatch {
public:
    void announced(Time now) { // Another screen begins with nothing from the one before.
        *this = LineWatch(renewed_);
        open_ = true;
        heard_ = before_ = now;
    }
    void left() { *this = LineWatch(renewed_); }

    bool suspended() const { return suspended_; }
    // The last acknowledgment, or the announcement before there is one. The next picture is never one that was begun before it.
    Time heard() const { return heard_; }
    // The viewer waits for a fresh picture, or may be waiting. A resting desktop does not let it wait for the next one then.
    bool hurries() const { return suspended_ || viewer_waits_ || small_ || follow_ != 0; }
    void tab_requested() { follow_ = 2; } // Even a declined move needs fresh receipts to resume typing.
    // The next picture is there to bring typing back, so it has to be small. After one that was too late it is smaller still. The viewer
    // can wait for a reason that nobody sees here, and no picture that takes a second would ever bring it back. So two of those in a row
    // are enough, and it takes two quick ones to end it.
    bool recovering() const { return suspended_ || small_; }
    bool failed() const { return recovering() && failed_; }
    Time silent_at() const { return open_ && !suspended_ ? std::min(heard_, renewed_) + timing::slow_ms : std::numeric_limits<Time>::max(); }

    // A renewal from the viewer. A gap before it counts, also when nobody has looked at the clock in between.
    void renewed(Time now) {
        if (now <= renewed_) return;
        // A delayed earlier renewal can make a viewer-side pause look shorter here. Don't make an idle
        // viewer wait a full refresh interval twice. A picture already on its way may be the first one.
        if (open_ && now - renewed_ >= 1'100) follow_ = 2;
        gap_ = gap_ || (open_ && now - renewed_ >= timing::slow_ms);
        renewed_ = now;
    }
    // True once, when the line has just fallen silent.
    bool suspend(Time now) {
        if (!open_ || suspended_ || (!gap_ && now < silent_at())) return false;
        suspended_ = true;
        small_ = true;
        answered_.reset();
        quicks_ = slows_ = 0;
        return true;
    }
    void published(Time now, Time begun) {
        before_ = std::exchange(published_, now).value_or(before_);
        begun_ = begun;
    }
    // The viewer has painted the picture that was published last. True when he may type again with it: it was begun after the
    // acknowledgment before it, its whole way there and back took less than `recovery_ms`, and everything was let go of.
    bool acknowledged(Time now, bool let_go) {
        if (follow_) --follow_;
        const bool quick = answered_ && now - *answered_ < timing::recovery_ms, slow = recovering() && answered_ && !quick;
        const bool good = suspended_ && let_go && quick && begun_ >= *answered_ && now - renewed_ < timing::slow_ms;
        quicks_ = quick ? quicks_ + 1 : 0;
        slows_ = painted_ && now - heard_ >= timing::recovery_ms ? slows_ + 1 : 0;
        painted_ = true;
        // He has painted the picture before this one at the earliest when it left here, and this one at the latest now. On a slow line that
        // alone says little. He is likely to wait when the answers were nearly that far apart as well, or the last one had come so late. He
        // is back when both were painted soon enough in any case, or when two answers in a row were quick.
        if (now - before_ < timing::recovery_ms || quicks_ >= 2) viewer_waits_ = false;
        else if (now - before_ >= timing::slow_ms) {
            viewer_waits_ = true;
            small_ = small_ || now - heard_ >= timing::slow_ms - answers_vary_ms || heard_ - before_ >= timing::slow_ms - answers_vary_ms;
        }
        small_ = (small_ || slows_ >= 2) && quicks_ < 2;
        heard_ = now;
        answered_ = now;
        if (good) suspended_ = gap_ = false;
        failed_ = recovering() && (failed_ || slow);
        return good;
    }

    LineWatch() = default;

private:
    static constexpr Time answers_vary_ms = 200; // The way of one answer against the next.
    explicit LineWatch(Time renewed) : renewed_(renewed) {}

    bool open_ = false, painted_ = false, suspended_ = false, viewer_waits_ = false, small_ = false, failed_ = false, gap_ = false;
    int follow_ = 0;
    int quicks_ = 0, slows_ = 0; // Answers in a row that came soon after the one before, or late.
    Time heard_ = 0, renewed_ = 0, before_ = 0, begun_ = 0;
    std::optional<Time> published_, answered_; // The second one only counts from the silence on.
};

} // namespace frontera::staff_console
