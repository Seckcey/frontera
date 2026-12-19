#include "staff_console_attempt.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace frontera::staff_peer {
namespace {

using control::Op;
using staff_console::End;
using staff_console::Owed;
using staff_console::Phase;

constexpr unsigned bit(Owed kind) { return static_cast<unsigned>(kind); }

template <std::size_t N> std::string hex(const std::array<std::uint8_t, N>& bytes) {
    std::string text;
    for (const auto byte : bytes) { text += "0123456789abcdef"[byte >> 4]; text += "0123456789abcdef"[byte & 15]; }
    return text;
}

control::Open32 key_of(const std::string& text) {
    control::Open32 key{};
    if (const auto bytes = from_base64url(text, key.size())) std::copy(bytes->begin(), bytes->end(), key.begin());
    return key;
}

// Only to see that nothing changed since the last picture. Two pictures that match by accident cost two seconds, not more.
std::uint64_t fingerprint(const Picture& picture) {
    const auto pixels = picture.pixels();
    std::uint64_t a = 0x9E3779B97F4A7C15, b = 0xC2B2AE3D27D4EB4F ^ std::uint64_t{picture.width()} << 32 ^ picture.height();
    for (std::size_t at = 0; at + 16 <= pixels.size(); at += 16) {
        std::uint64_t x = 0, y = 0;
        std::memcpy(&x, pixels.data() + at, 8);
        std::memcpy(&y, pixels.data() + at + 8, 8);
        a = (a ^ x) * 0xFF51AFD7ED558CCD;
        a ^= a >> 32;
        b = (b ^ y) * 0xC4CEB9FE1A85EC53;
        b ^= b >> 29;
    }
    for (std::size_t at = pixels.size() / 16 * 16; at < pixels.size(); ++at) a = (a ^ pixels[at]) * 0xFF51AFD7ED558CCD;
    return (a ^ b * 0x9FB21C651E98DF25) | 1; // Never zero, which means no picture.
}

const char* name_of(End end) {
    switch (end) {
    case End::none: return "none";
    case End::stop: return "stop";
    case End::revoked: return "revoked";
    case End::expired: return "expired";
    case End::clock: return "clock";
    case End::exhausted: return "exhausted";
    case End::unsettled: return "unsettled";
    case End::frame_timeout: return "frame_timeout";
    case End::picture_stale: return "picture_stale";
    case End::first_frame: return "first_frame";
    case End::panel_lost: return "panel_lost";
    case End::helper_lost: return "helper_lost";
    case End::remote_session: return "remote_session";
    case End::session_replaced: return "session_replaced";
    case End::identity_changed: return "identity_changed";
    case End::signed_out: return "signed_out";
    }
    return "unknown";
}

} // namespace

ConsoleAttempt::ConsoleAttempt(control::Port& agent, TransportPort& sockets, OpenHelper open_helper)
    : agent_(agent), sockets_(sockets), open_helper_(std::move(open_helper)), encoder_([this](const CaptureRef& ref) { return ref.stamp.generation == generation_; }) {}

ConsoleAttempt::~ConsoleAttempt() { generation_ = 0; }

ConsoleAttempt::Time ConsoleAttempt::now() { return static_cast<Time>(std::floor(sockets_.now().monotonic)); }

void ConsoleAttempt::tell(const control::Message& message) {
    if (!agent_.send(message) && !agent_.failed()) stop(End::revoked, "agent_refused"); // It may not be sent, so something here is wrong.
}

// ---- what the Agent says

void ConsoleAttempt::take(const control::Message& message) {
    switch (message.op) {
    case Op::open: return open(message);
    case Op::begin: return begin(message);
    case Op::permit: {
        apply(); // If the one before has run out meanwhile, its screen ends here. A new permit never bridges that.
        if (stopping_) return;
        if (message.permit.version <= (permit_ ? permit_->version : 0) || message.permit.version <= revoked_) return stop(End::revoked, "permit_order");
        permit_ = message.permit;
        seen_at_ = static_cast<double>(permit_->seen_at) / 1'000; // When Windows was looked at, on our own clock. The way here has cost time.
        until_ = static_cast<double>(permit_->until) / 1'000;
        if (seen_at_ > sockets_.now().monotonic + 1) return stop(End::revoked, "permit_clock"); // Nobody can have looked later than now.
        return apply();
    }
    case Op::revoke:
        revoked_ = std::max(revoked_, message.version);
        return apply();
    case Op::helper:
        if (helper_) return stop(End::helper_lost, "second_helper");
        helper_ = open_helper_ ? open_helper_(message) : nullptr;
        helper_id_ = message.helper;
        if (!helper_) stop(End::helper_lost, "helper_refused");
        return;
    case Op::helper_gone:
        if (message.helper != helper_id_) return;
        hear_input(); // Its last words can still be here.
        // What was still on its way or held down is lost with it. The state knows that, and says so below.
        helper_.reset(); // Its process has ended, so nothing of it can still write to the shared memory.
        under_way_.clear();
        typed_.clear();
        helper_id_ = 0;
        if (capturing_) {
            capturing_.reset();
            if (state_) state_->end_capture(now(), scope_, capture_, false);
        }
        // The desktop's own helper is missed, and that ends the attempt. Not when the Agent has said that another one follows: then the
        // screen is left first, as with any other change. What this one still owed is still owed, and its end still shows that.
        if (state_ && message.planned && seen_ && seen_->helper == message.helper) {
            auto left = *seen_;
            left.helper = left.context = left.layout = left.width = left.height = 0;
            left.desktop = staff_console::Desktop::other;
            left.uac = false;
            left.coverage = staff_console::Coverage::none;
            seen_ = left;
            state_->observe(now(), scope_, left);
        }
        if (state_) state_->helper_exited(now(), scope_, message.helper);
        return;
    case Op::stop: return stop(message.reason == 1 ? End::stop : End::revoked, message.reason == 1 ? "stop" : "revoked");
    case Op::release:
        if (message.generation != told_) return stop(End::revoked, "release_order");
        return answer(message.complete);
    case Op::finish:
        finishing_ = true;
        return stop(End::stop, "finish");
    default: return;
    }
}

void ConsoleAttempt::open(const control::Message& message) {
    auto keys = HostKeys::make();
    if (!keys || !agent_.attempt()) return stop(End::revoked, "keys");
    scope_.attempt = hex(*agent_.attempt());
    scope_.connection = hex(message.connection);
    scope_.enrollment = message.enrollment;
    transport_ = std::make_unique<PeerTransport>(std::move(*keys), sockets_, static_cast<TransportObserver&>(*this), Payload::console);
    control::Message reply;
    reply.op = Op::keys;
    reply.exchange_key = key_of(transport_->exchange_key());
    reply.signing_key = key_of(transport_->signing_key());
    tell(reply);
}

void ConsoleAttempt::begin(const control::Message& message) {
    control::Message reply;
    reply.op = Op::begun;
    reply.begin = message.begin;
    tell(reply);
    begun_told_ = true;
    if (stopping_ || !transport_) return;
    const TransportScope scope{message.session, message.binding, message.viewer_origin, fixed_host_origin, message.socket_target, message.authority, static_cast<std::int64_t>(message.hard_expiry)};
    const auto clock = sockets_.now();
    scope_.binding = message.binding;
    scope_.hard_expiry = static_cast<Time>(clock.monotonic) + (scope.hard_expiry - clock.wall);
    state_.emplace(scope_, static_cast<Time>(clock.monotonic), scope_.hard_expiry);
    if (!transport_->start(scope, {scope, message.control_ticket, message.media_ticket})) return stop(End::revoked, "bootstrap");
    apply();
}

// A permit without viewing only says how long the attempt itself may go on.
bool ConsoleAttempt::allowed(double at) const { return permit_ && permit_->view && permit_->version > revoked_ && at < cutoff() && !stopping_; }

// Brings the state machine up to what is allowed now. Anything less closes the screen at once, and a new one needs a new permit.
void ConsoleAttempt::apply() {
    if (!state_ || stopping_) return;
    const auto clock = sockets_.now();
    if (permit_ && clock.monotonic >= until_) return stop(End::expired, "authority_expired");
    if (!allowed(clock.monotonic)) {
        if (std::exchange(applied_, 0)) state_->authority(now(), scope_, false, false);
        // Nobody may see anything, but who is signed in can be known all the same. The first person to sign in is followed from then on.
        const auto& seen = permit_ ? permit_->seen : staff_console::Observation{};
        if (permit_ && !permit_->view && permit_->version > revoked_ && clock.monotonic < seen_at_ + fresh_ms && seen.console && seen.session && seen.verified()) {
            seen_ = seen;
            state_->observe(now(), scope_, seen);
        }
        return;
    }
    if (applied_ == permit_->version) return;
    seen_ = permit_->seen;
    state_->observe(now(), scope_, permit_->seen);
    state_->authority(now(), scope_, permit_->view, permit_->control);
    applied_ = permit_->version;
}

// ---- the order of things

void ConsoleAttempt::step() {
    if (over_) return;
    while (const auto message = agent_.next()) take(*message);
    if (agent_.failed()) stop(End::revoked, "agent_lost");
    if (transport_) transport_->tick();
    if (helper_ && !capturing_) static_cast<void>(helper_->given_back()); // It may want to close, also while nobody asks it for anything.
    apply();
    if (state_) {
        state_->tick(now());
        hear_input();
        if (!stopping_ && state_->phase() >= Phase::stopping) stop(state_->reason(), name_of(state_->reason()));
        if (const auto generation = stopping_ ? 0 : state_->stamp().generation; generation != generation_) {
            generation_ = generation;
            leave_screen();
        }
        type();
        produce();
        settle();
        follow();
    }
    clean();
}

// Announces the screen that counts now. The viewer hears of a switch before anything else.
void ConsoleAttempt::follow() {
    if (stopping_ || !transport_ || transport_->phase() != TransportPhase::active) return;
    const auto generation = state_->stamp().generation;
    control::Message news;
    news.op = Op::screen;
    news.generation = generation;
    if (told_ != generation) {
        if (!transport_->send_switch(generation)) return;
        told_ = generation;
        last_picture_ = sent_picture_ = 0;
        tell(news);
    }
    if (stopping_ || state_->phase() != Phase::switching || !allowed(sockets_.now().monotonic) || !permit_->view || !helper_ || helper_id_ != permit_->seen.helper || capturing_ || encoding_ ||
        !helper_->input_settled() || !state_->screen(now())) return; // No other screen before everything that was typed on the last one is accounted for.
    const auto& seen = permit_->seen;
    staff_console::Message screen;
    screen.op = staff_console::Op::screen;
    screen.generation = generation;
    screen.mapping = state_->stamp().mapping;
    screen.kind = staff_console::classify(seen);
    screen.coverage = seen.coverage;
    screen.width = seen.width;
    screen.height = seen.height;
    if (!transport_->send_screen(screen)) return stop(End::revoked, "screen_not_sent");
    news.version = permit_->version;
    news.mapping = screen.mapping;
    tell(news); // Only now does the Agent let the helper look at it.
}

// Gives back what is over, kind by kind.
void ConsoleAttempt::settle() {
    const auto owed = state_->owed();
    if (!owed || accounted_) return;
    control::Message news;
    news.op = Op::settled;
    news.generation = state_->owed_generation();
    news.complete = true;
    const auto give = [&](Owed kind, bool done) {
        if ((owed & bit(kind)) && done && state_->settle(now(), scope_, news.generation, kind, true)) news.kinds |= static_cast<std::uint8_t>(kind);
    };
    give(Owed::helper, !capturing_ && (!helper_ || helper_->given_back()));
    give(Owed::input, helper_ && helper_->input_settled() && !helper_->input_lost() && under_way_.empty() && !input_lost_);
    give(Owed::peer, !encoding_ && encoder_.given_back(0));
    if (news.kinds) tell(news);
}

void ConsoleAttempt::produce() {
    if (capturing_ && helper_)
        if (auto answer = helper_->finished()) {
            const bool right = answer->ask == *capturing_;
            capturing_.reset();
            picture_until_ = std::min(picture_until_, answer->until); // The helper may have begun it before it was asked.
            picture_nonce_ = answer->nonce;
            if (!right) return stop(End::helper_lost, "wrong_picture");
            const auto room = stopping_ ? 0 : transport_->picture_room();
            const auto judged = sockets_.now().monotonic; // After everything that can take time. One look at the clock decides both.
            if (judged >= picture_until_) answer->picture.clear(); // It ended on its way here, so there is none.
            if (state_->end_capture(static_cast<Time>(std::floor(judged)), scope_, capture_, static_cast<bool>(answer->picture)) && answer->picture) {
                const auto print = fingerprint(answer->picture);
                // A picture that shows the same is not sent again before it is due. It still proves that the screen is live.
                const bool worth = room && (print != sent_picture_ || state_->needs_frame());
                last_picture_ = print;
                const CaptureRef ref{scope_, 0, helper_id_, answer->ask.desktop, answer->ask.stamp, answer->ask.context, {}, capture_, GetTickCount64()};
                const auto left = picture_until_ - sockets_.now().monotonic;
                if (worth && left > 0 && encoder_.begin(ref, std::move(answer->picture), room, GetTickCount64() + static_cast<std::uint64_t>(left))) encoding_ = true;
                else state_->return_capture(now(), scope_, capture_);
            }
        }
    if (encoding_)
        if (auto made = encoder_.finished()) {
            encoding_ = false;
            publish(*made);
        }
    if (capturing_ || encoding_ || !allowed(sockets_.now().monotonic) || !helper_ || helper_id_ != permit_->seen.helper) return;
    const auto phase = state_->phase();
    const bool due = phase == Phase::await_frame || phase == Phase::await_ack || phase == Phase::controlling;
    if (!due || sockets_.now().monotonic - begun_ < pace_ms || (!transport_->picture_room() && !state_->needs_capture())) return;
    const auto number = state_->begin_capture(now(), state_->stamp());
    if (!number) return;
    const auto& seen = permit_->seen;
    const CaptureAsk ask{state_->stamp(), number, seen.context, seen.layout, seen.width, seen.height, seen.desktop, staff_console::classify(seen) == staff_console::ScreenKind::sign_in};
    capture_ = number;
    begun_ = sockets_.now().monotonic;
    picture_until_ = std::min(begun_ + staff_console::ConsoleState::fresh_ms, cutoff());
    if (helper_->begin(ask)) capturing_ = ask;
    else state_->end_capture(now(), scope_, number, false);
}

void ConsoleAttempt::publish(EncodedPicture& made) {
    const bool current = !stopping_ && made.ref.number == capture_ && made.ref.stamp == state_->stamp() && allowed(sockets_.now().monotonic);
    if (current && made.jpeg &&
        transport_->send_console_picture(made.ref.stamp, made.jpeg.view(), picture_nonce_, std::min(picture_until_, cutoff()),
                                         [&](const staff_console::FrameRef& frame) { return allowed(sockets_.now().monotonic) && sockets_.now().monotonic < picture_until_ && state_->frame(now(), scope_, capture_, frame); })) {
        sent_picture_ = last_picture_;
        published_at_ = begun_;
        return;
    }
    if (!stopping_) state_->return_capture(now(), scope_, made.ref.number);
}

// ---- what the connection says

bool ConsoleAttempt::evidence(Evidence kind, std::string_view envelope) {
    control::Message news;
    news.op = Op::evidence;
    news.kind = kind == Evidence::manifest ? 1 : kind == Evidence::stop ? 2 : 3;
    news.envelope = envelope;
    return agent_.send(news); // Without it nobody could check how this ends.
}

bool ConsoleAttempt::granted(const TransportGrant& grant) {
    control::Message news;
    news.op = Op::granted;
    news.sequence = static_cast<std::uint64_t>(grant.sequence);
    news.until = static_cast<std::uint64_t>(std::floor(grant.monotonic_cutoff * 1'000));
    news.wall = static_cast<std::uint64_t>(grant.wall_cutoff);
    news.envelope = grant.local_wire;
    news.other = grant.peer_wire;
    return agent_.send(news);
}

bool ConsoleAttempt::console(const staff_console::Message& message, View proof) {
    const staff_console::FrameRef frame{{message.generation, message.mapping}, message.frame};
    // The helper checks for itself that the viewer has painted a picture of this screen. Only then does it take events for it.
    // Whatever the viewer has typed on the picture before comes first.
    if (message.op == staff_console::Op::ack) {
        if (stopping_) return true;
        acknowledged_at_ = published_at_; // There is never more than one on its way.
        Typed answer;
        answer.frame = frame;
        answer.painted = true;
        answer.proof.assign(proof.begin(), proof.end());
        typed_.push_back(std::move(answer));
        type();
        return true;
    }
    if (message.op == staff_console::Op::input) {
        if (stopping_ || frame.stamp != state_->stamp()) return true; // Typed for a screen that is gone.
        if (typed_.size() >= max_typed) { // More than anybody can type. The viewer begins again with a screen that it has to look at first.
            pause_input();
            return true;
        }
        using Kind = staff_console::InputAction::Kind;
        using staff_console::Effect;
        Typed event;
        event.frame = frame;
        event.sequence = message.input_sequence;
        event.elapsed = message.elapsed_ms;
        // How long it may take is decided now: a quarter of a second for the picture and the event together, see
        // secure_console_input.cpp. The helper knows better than this process when the picture was taken, and decides that for itself.
        const auto read = staff_console::read_proof(proof);
        event.until = std::min(cutoff(), read ? acknowledged_at_ + read->painted_ms + transport_ms : 0.0);
        // What nobody can name is still sent on, because its number is used up at both ends. The helper refuses it. It can have been
        // meant to let go of something.
        if (const auto action = staff_console::read_action(message.body)) event.action = *action; else event.action.kind = Kind::release;
        event.slot = event.action.slot();
        const bool holds = event.action.kind == Kind::key || event.action.kind == Kind::button;
        event.effect = event.action.kind == Kind::release ? Effect::release : holds && event.slot ? event.action.down ? Effect::down : Effect::up : Effect::none;
        event.proof.assign(proof.begin(), proof.end());
        typed_.push_back(std::move(event));
        type();
        return true;
    }
    if (message.op == staff_console::Op::cleared && state_->cleared(now(), frame)) {
        control::Message news;
        news.op = Op::settled;
        news.generation = message.generation;
        news.kinds = static_cast<std::uint8_t>(Owed::viewer);
        news.complete = true;
        return agent_.send(news);
    }
    return true;
}

// ---- what the technician types

// One event after another to the helper, in the order in which they were made. One that has to wait keeps its number.
void ConsoleAttempt::type() {
    while (!typed_.empty() && !stopping_ && state_) {
        auto& event = typed_.front();
        const auto clock = sockets_.now().monotonic;
        if (event.frame.stamp != state_->stamp()) { typed_.pop_front(); continue; }
        if (event.painted) {
            if (state_->ack(now(), event.frame) && helper_ && permit_ && permit_->control) helper_->painted(event.frame.stamp, event.proof);
            typed_.pop_front();
            continue;
        }
        if (under_way_.size() >= max_under_way || state_->input_waits(event.effect, event.slot) || !rate_.take(event.action, clock)) return;
        const Sent word{0, event.action.kind != staff_console::InputAction::Kind::move, event.effect, event.slot};
        const auto number = state_->begin_input(now(), event.frame, event.sequence, event.elapsed, event.effect, event.slot);
        bool sent = false;
        if (number) {
            sent = allowed(sockets_.now().monotonic) && permit_->control && helper_ && helper_->dispatch(event.frame.stamp, number, static_cast<std::uint64_t>(event.until * 1'000), event.proof);
            if (sent) under_way_.push_back({number, word.matters, word.effect, word.slot});
            else state_->complete_input(now(), scope_, number, staff_console::Delivery::refused); // It never left.
        }
        typed_.pop_front();
        if (!sent && word.matters) pause_input(leaves_down(word));
    }
}

// Whether a key or a button stays down when this does not arrive.
bool ConsoleAttempt::leaves_down(const Sent& word) const {
    return word.effect == staff_console::Effect::release ? !held_.empty() : word.effect == staff_console::Effect::up && held_.contains(word.slot);
}

void ConsoleAttempt::hear_input() {
    if (!helper_ || !state_) return;
    while (const auto answer = helper_->answered()) {
        Sent word;
        if (!under_way_.empty() && under_way_.front().number == answer->dispatch) {
            word = under_way_.front();
            under_way_.pop_front();
        }
        if (answer->delivery == staff_console::Delivery::unknown) input_lost_ = true;
        if (answer->stamp != state_->stamp()) continue;
        state_->complete_input(now(), scope_, answer->dispatch, answer->delivery);
        if (answer->delivery == staff_console::Delivery::delivered) {
            using staff_console::Effect;
            if (word.effect == Effect::down) held_.insert(word.slot);
            if (word.effect == Effect::up) held_.erase(word.slot);
            if (word.effect == Effect::release) held_.clear();
        }
        if (answer->delivery == staff_console::Delivery::refused && word.matters) pause_input(leaves_down(word));
    }
    if (helper_->input_lost()) input_lost_ = true;
    if (input_lost_ && !stopping_) return stop(End::revoked, "input_unsettled"); // Nobody can say what became of a key, so nobody goes on.
    if (helper_->input_closed() && !stopping_ && state_->phase() != Phase::switching) leave_screen(), state_->authority(now(), scope_, true, false);
}

// The screen has changed, or it is over. What has not left yet never does.
void ConsoleAttempt::leave_screen() {
    typed_.clear();
    held_.clear(); // The helper lets go of everything when it hears this.
    if (helper_) helper_->leave_input();
}

// A key was lost. On a lock or sign-in screen nobody may go on with half a password, so this screen ends, and the next one begins
// with a picture that the technician has to look at first. On a desktop the other keys go on, unless one would stay down: then
// leaving the screen lets go of it.
void ConsoleAttempt::pause_input(bool leaves_down) {
    if (stopping_ || !permit_ || state_->phase() == Phase::switching) return;
    if (staff_console::classify(permit_->seen) == staff_console::ScreenKind::ordinary && typed_.size() < max_typed && !leaves_down) return;
    leave_screen();
    state_->authority(now(), scope_, true, false); // The next permit brings control back.
}

// ---- the end

void ConsoleAttempt::stop(End why, const char* reason) {
    if (std::exchange(stopping_, true)) return;
    generation_ = 0;
    reason_ = reason;
    if (begun_told_) { // At once, so that the Agent shuts out its helpers before anything else is asked.
        control::Message news;
        news.op = Op::closing;
        news.until = static_cast<std::uint64_t>(std::floor(sockets_.now().monotonic * 1'000)); // The Agent's limits begin here, if it did not stop first.
        agent_.send(news);
    }
    if (state_) state_->stop(now(), scope_, why == End::stop ? End::stop : End::revoked);
    if (transport_ && transport_->phase() != TransportPhase::ended) transport_->stop(reason);
    cleaning_ = true;
}

// The relay may hear "clean" only when this process and the helpers have both let go. The Agent asks the helpers itself.
void ConsoleAttempt::answer(bool helpers_clean) {
    if (!transport_ || transport_->phase() != TransportPhase::stopping || std::exchange(answered_, true)) return;
    transport_->cleaned_up(clean_ && helpers_clean);
}

void ConsoleAttempt::clean_up() {
    cleaning_ = true;
    if (!stopping_) stop(End::revoked, "connection_ended");
}

void ConsoleAttempt::clean() {
    if (!cleaning_) return;
    encoder_.stop();
    typed_.clear();
    if (helper_) helper_->stop();
    hear_input();
    if (capturing_ && helper_ && (helper_->finished() || helper_->given_back())) capturing_.reset();
    if (capturing_ && !helper_) capturing_.reset();
    const bool released = !capturing_ && encoder_.given_back(0) && (!helper_ || (helper_->given_back() && helper_->input_settled()));
    if (released) encoding_ = false;
    if (state_) settle();
    if (released && !accounted_ && begun_told_) {
        // A picture that was on its way when its screen ended is paid for by the viewer's own receipt only. Media is closed now,
        // so a missing receipt never comes, and then this Stop is not called clean.
        const auto owed = state_ ? state_->owed() : 0;
        const bool receipt_lost = (owed & bit(Owed::viewer)) && state_->owed_generation() != state_->stamp().generation;
        clean_ = !receipt_lost && !(owed & ~bit(Owed::viewer)) && !(state_ && state_->lost()) && !input_lost_ && under_way_.empty();
        accounted_ = true;
        control::Message news;
        news.op = Op::account;
        news.generation = told_;
        news.complete = clean_;
        agent_.send(news);
        if (!clean_) answer(false);
    }
    if (agent_.failed()) answer(false); // Nobody can say any more whether the helpers let go.
    const bool closed = !transport_ || transport_->phase() == TransportPhase::prepared || transport_->phase() == TransportPhase::ended;
    if (!released || !closed) return;
    if (begun_told_ && !ended_told_) ended({reason_, false, false, false, {}, 0}); // It never got as far as a connection.
    if (agent_.failed()) over_ = true;
    else if (finishing_) {
        control::Message news;
        news.op = Op::finished;
        agent_.send(news);
        over_ = true;
    }
}

void ConsoleAttempt::ended(const TransportEnd& end) {
    ended_told_ = true;
    bool confirmed = false;
    if (state_) {
        // The relay has closed the viewer's side as well, and signed that. This is what settles a picture that Stop itself cut off.
        if (end.signed_end) state_->settle(now(), scope_, state_->stamp().generation, Owed::viewer, true);
        confirmed = state_->receipt(now(), scope_, end.confirmed) && state_->confirmed();
    }
    control::Message news;
    news.op = Op::ended;
    news.expired = end.expired;
    news.is_signed = end.signed_end;
    news.confirmed = end.confirmed && confirmed;
    news.wall = static_cast<std::uint64_t>(std::max<std::int64_t>(end.ended_at, 0));
    news.why = end.reason.empty() ? "unknown" : end.reason.substr(0, 64);
    agent_.send(news);
}

double ConsoleAttempt::next_wake() {
    const auto at = sockets_.now().monotonic;
    double wake = at + 1'000;
    if (transport_) wake = std::min(wake, transport_->next_wake().value_or(wake));
    if (capturing_ || encoding_ || cleaning_ || !typed_.empty() || !under_way_.empty() || (helper_ && !helper_->input_settled()) || (state_ && state_->owed())) wake = std::min(wake, at + poll_ms);
    if (helper_) wake = std::min(wake, at + pace_ms);
    if (permit_ && !stopping_) {
        wake = std::min(wake, until_);
        if (applied_) wake = std::min({wake, seen_at_ + fresh_ms, begun_ + pace_ms > at ? begun_ + pace_ms : at + pace_ms});
    }
    return std::max(wake, at);
}

} // namespace frontera::staff_peer
