#include "staff_console_attempt.hpp"

#include <algorithm>
#include <cmath>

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

// Which of the fixed words says why the state machine has ended the attempt. `unpaid` is what did not come back.
std::string_view name_of(End end, unsigned unpaid) {
    switch (end) {
    case End::stop: return "local_stop";
    case End::revoked: return "revoked";
    case End::expired: return "hard_expiry";
    case End::clock: return "clock_error";
    case End::exhausted: return "sequence_exhausted";
    case End::unsettled: return unpaid & bit(Owed::input) ? "input_unsettled" : unpaid & bit(Owed::helper) ? "helper_unsettled" : unpaid & bit(Owed::peer) ? "peer_unsettled" : "viewer_unsettled";
    case End::frame_timeout: return "frame_timeout";
    case End::picture_stale: return "picture_stale";
    case End::first_frame: return "first_frame_timeout";
    case End::panel_lost: return "panel_lost";
    case End::helper_lost: return "helper_lost";
    case End::remote_session: return "remote_session";
    case End::session_replaced: return "session_replaced";
    case End::identity_changed: return "identity_changed";
    case End::signed_out: return "signed_out";
    case End::none: break;
    }
    return "unknown";
}

// Who is signed in, and nothing about what can be seen.
staff_console::Observation only_who(staff_console::Observation seen) {
    seen.context = seen.layout = seen.width = seen.height = 0;
    seen.desktop = staff_console::Desktop::other;
    seen.uac = false;
    seen.coverage = staff_console::Coverage::none;
    return seen;
}

std::string_view name_of(staff_console::InputAction::Kind kind) {
    using Kind = staff_console::InputAction::Kind;
    switch (kind) {
    case Kind::move: return "move";
    case Kind::button: return "button";
    case Kind::wheel: return "wheel";
    case Kind::key: return "key";
    case Kind::release: return "release";
    }
    return "none";
}

// The same digests with other marks about what is sharp.
std::shared_ptr<const Shown> marked(const Shown& from, std::vector<std::uint8_t> sharp) {
    auto made = std::make_shared<Shown>();
    made->width = from.width;
    made->height = from.height;
    made->digests = from.digests;
    made->sharp = std::move(sharp);
    return made;
}

} // namespace

ConsoleAttempt::ConsoleAttempt(control::Port& agent, TransportPort& sockets, OpenHelper open_helper, Encode encode, Payload payload, RtcOptions rtc)
    : payload_(payload), rtc_(std::move(rtc)), agent_(agent), sockets_(sockets), open_helper_(std::move(open_helper)), encoder_([this](const CaptureRef& ref) { return ref.stamp.generation == generation_; }, std::move(encode)) {}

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
        if (message.permit.version <= (permit_ ? permit_->version : 0) || message.permit.version <= revoked_) return stop(End::revoked, "permit_order", "agent");
        permit_ = message.permit;
        seen_at_ = static_cast<double>(permit_->seen_at) / 1'000; // When Windows was looked at, on our own clock. The way here has cost time.
        until_ = static_cast<double>(permit_->until) / 1'000;
        if (seen_at_ > sockets_.now().monotonic + 1) return stop(End::revoked, "permit_clock", "agent"); // Nobody can have looked later than now.
        return apply();
    }
    case Op::revoke:
        revoked_ = std::max(revoked_, message.version);
        return apply();
    case Op::helper:
        finish_helper();
        if (next_helper_ || (helper_ && !gone_)) return stop(End::helper_lost, "second_helper", "agent");
        if (gone_) next_helper_ = message; // The last words of the one before come first.
        else take_helper(message);
        return;
    case Op::helper_gone:
        if (next_helper_ && message.helper == next_helper_->helper) finish_helper(true);
        if (message.helper != helper_id_) return;
        // Nothing more is asked of it, and its process can write to no memory any more. Its last words can still be on their way here.
        hear_input();
        helper_id_ = 0;
        typed_.clear();
        if (capturing_) {
            capturing_.reset();
            if (transport_) transport_->abort_capture();
            if (state_) state_->end_capture(now(), scope_, capture_, false);
        }
        // The desktop's own helper is missed, and that ends the attempt. Not when the Agent has said that another one follows: then the
        // screen is left first, as with any other change. What this one still owed is still owed, and its end still shows that.
        if (state_ && message.planned && seen_ && seen_->helper == message.helper) {
            auto left = only_who(*seen_);
            left.helper = 0;
            seen_ = left;
            state_->observe(now(), scope_, left);
        }
        gone_ = Gone{message.helper, sockets_.now().monotonic + last_words_ms};
        return finish_helper();
    case Op::stop: return stop(message.reason == 1 ? End::stop : End::revoked, message.reason == 1 ? "local_stop" : "revoked", "agent");
    case Op::release:
        if (message.generation != told_) return stop(End::revoked, "release_order", "agent");
        return answer(message.complete);
    case Op::finish:
        finishing_ = true;
        return stop(End::stop, "shutdown", "agent");
    default: return;
    }
}

void ConsoleAttempt::take_helper(const control::Message& message) {
    helper_ = open_helper_ ? open_helper_(message) : nullptr;
    helper_id_ = message.helper;
    if (!helper_) stop(End::helper_lost, "helper_refused");
}

// What a helper has given back counts before its end does. A helper whose account is missing has given nothing back, however it ended.
void ConsoleAttempt::finish_helper(bool at_once) {
    if (!gone_) return;
    if (helper_) {
        const bool spent = helper_->spent();
        hear_input();
        if (!at_once && !spent && !helper_->input_settled() && sockets_.now().monotonic < gone_->by) return;
        hear_input(); // What came with that very question is there as well. Nothing is thrown away unheard.
        if (state_) settle();
    }
    const auto helper = std::exchange(gone_, std::nullopt)->helper;
    helper_.reset();
    left_by_.reset();
    if (state_) {
        const auto before = state_->unpaid();
        state_->helper_exited(now(), scope_, helper);
        if (state_->unpaid() & ~before & bit(Owed::input)) input_fails("helper_exit_owed");
    }
    under_way_.clear();
    if (const auto next = std::exchange(next_helper_, std::nullopt)) take_helper(*next);
}

// The first step after which something that was typed or held can never be accounted for.
void ConsoleAttempt::input_fails(std::string_view step, const Sent* word) {
    if (first_failure_) return;
    if (!word && !under_way_.empty()) word = &under_way_.front();
    first_failure_ = input_;
    first_failure_->first = step;
    if (!word) return;
    first_failure_->dispatch = word->number;
    first_failure_->kind = word->kind;
}

void ConsoleAttempt::open(const control::Message& message) {
    auto keys = HostKeys::make();
    if (!keys || !agent_.attempt()) return stop(End::revoked, "keys");
    scope_.attempt = hex(*agent_.attempt());
    scope_.connection = hex(message.connection);
    scope_.enrollment = message.enrollment;
    transport_ = std::make_unique<PeerTransport>(std::move(*keys), sockets_, static_cast<TransportObserver&>(*this), payload_, std::move(rtc_));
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
    if (!transport_->start(scope, {scope, message.control_ticket, message.media_ticket})) return stop(End::revoked, "bootstrap", "agent");
    apply();
}

// A permit without viewing only says how long the attempt itself may go on.
bool ConsoleAttempt::allowed(double at) const { return permit_ && permit_->view && permit_->version > revoked_ && at < cutoff() && !stopping_; }

// Brings the state machine up to what is allowed now. Anything less closes the screen at once, and a new one needs a new permit.
void ConsoleAttempt::apply() {
    if (!state_ || stopping_) return;
    const auto clock = sockets_.now();
    if (permit_ && clock.monotonic >= until_) return stop(End::expired, "authority_expired", "agent");
    if (!allowed(clock.monotonic)) {
        if (std::exchange(applied_, 0)) state_->authority(now(), scope_, false, false);
        // Nobody may see anything, but who is signed in can be known all the same. The first person to sign in is followed from then on.
        // Nothing else counts, also not that the panel with Stop is covered for a moment. When it is lost, the Agent ends the attempt.
        const auto& seen = permit_ ? permit_->seen : staff_console::Observation{};
        if (permit_ && !permit_->view && permit_->version > revoked_ && clock.monotonic < seen_at_ + fresh_ms && seen.console && seen.session && seen.verified()) {
            seen_ = only_who(seen);
            state_->observe(now(), scope_, *seen_);
        }
        return;
    }
    if (applied_ == permit_->version) return;
    seen_ = permit_->seen;
    state_->observe(now(), scope_, permit_->seen);
    if (state_->showing() && permit_->control != announced_control_) state_->restart(now()); // The viewer was told something else with this screen.
    state_->authority(now(), scope_, permit_->view, permit_->control);
    applied_ = permit_->version;
}

// ---- the order of things

void ConsoleAttempt::step() {
    if (over_) return;
    while (const auto message = agent_.next()) take(*message);
    if (agent_.failed()) stop(End::revoked, "agent_lost", "agent");
    if (transport_ && transport_->v3()) apply(); // A permit lapse invalidates any queued tail first.
    if (transport_) transport_->tick();
    finish_helper();
    if (helper_ && !capturing_) static_cast<void>(helper_->given_back()); // It may want to close, also while nobody asks it for anything.
    apply();
    if (state_) {
        state_->tick(now());
        const auto overdue = [&] { if (state_->unpaid() & bit(Owed::input)) input_fails("settlement_timeout"); }; // Unless something else came first.
        overdue();
        hear_input();
        mind_line();
        overdue();
        if (!stopping_ && state_->phase() >= Phase::stopping) stop(state_->reason(), name_of(state_->reason(), state_->unpaid()));
        if (const auto generation = stopping_ ? 0 : state_->stamp().generation; generation != generation_) {
            generation_ = generation;
            leave_screen();
        }
        type();
        tell_pause();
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
    screen.control = staff_console::takes_input(screen.kind, permit_->control);
    announced_control_ = permit_->control;
    kind_ = screen.kind;
    if (transport_->v3()) {
        // Only an actual Windows desktop transition buys a new trial. A new
        // mapping, observer restart, helper or route on that desktop does not.
        const bool ordinary = screen.kind == staff_console::ScreenKind::ordinary;
        if (ordinary && !ordinary_) ++tenure_;
        ordinary_ = ordinary;
        transport_->tenure(tenure_);
    }
    if (!transport_->send_screen(screen)) return stop(End::revoked, "screen_not_sent");
    published_quality_ = quality_ = staff_console::Quality::automatic; // The new screen gets its own choice after its first ACK.
    line_.announced(now());
    news.version = permit_->version;
    news.mapping = screen.mapping;
    tell(news); // Only now does the Agent let the helper look at it.
}

// The viewer sees for itself when no picture comes. When only its renewals are missing, nobody else can tell it that nothing is typed. On a
// lock or sign-in screen the new screen says so.
void ConsoleAttempt::visibility(bool hidden) {
    if (state_ && !stopping_) state_->viewer_hidden(now(), hidden);
}
void ConsoleAttempt::freeze(bool switching) {
    if (!state_ || stopping_) return;
    if (!switching && kind_ != staff_console::ScreenKind::ordinary) return begin_anew();
    pending_.reset(); // Neither a switch nor a pause can carry an unconfirmed tile base.
    shown_ = {};
    state_->route_freeze(switching);
    for (auto& event : typed_) event.limit = 0;
    if (helper_knows_ && let_go_ && state_->showing()) {
        hold_input();
        if (let_go_) { input_lost_ = true; stop(End::revoked, "input_unsettled"); }
    }
}
bool ConsoleAttempt::released() {
    return !stopping_ && let_go_ && !input_lost_ && under_way_.empty() && typed_.empty() &&
        (!transport_->frozen() || (!capturing_ && !encoding_)) && (!helper_ || (helper_->given_back() && (!left_by_ || helper_->input_settled())));
}
bool ConsoleAttempt::cleared(std::uint32_t generation) {
    if (!state_ || generation != told_ || stopping_) return false;
    control::Message news;
    news.op = Op::settled;
    news.generation = generation;
    news.kinds = static_cast<std::uint8_t>(Owed::viewer);
    news.complete = true;
    return agent_.send(news);
}
bool ConsoleAttempt::resumable() {
    return state_ && state_->showing() && allowed(sockets_.now().monotonic) && permit_->view && helper_ && helper_id_ == permit_->seen.helper;
}
void ConsoleAttempt::reopened() {
    if (state_ && !stopping_) state_->route_open(now());
    pending_.reset();
    shown_ = {};
}

void ConsoleAttempt::tell_pause() {
    if (transport_ && transport_->v3()) return;
    if (stopping_ || !state_->showing() || kind_ != staff_console::ScreenKind::ordinary || !announced_control_ || line_.suspended() == told_paused_) return;
    if (transport_->send_paused(!told_paused_)) told_paused_ = !told_paused_;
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
            if (!right) return stop(End::helper_lost, "wrong_picture", "helper");
            const auto judged = sockets_.now().monotonic; // After everything that can take time. One look at the clock decides both.
            if (judged >= picture_until_) answer->picture.clear(); // It ended on its way here, so there is none.
            if (state_->end_capture(static_cast<Time>(std::floor(judged)), scope_, capture_, static_cast<bool>(answer->picture)) && answer->picture) {
                captured_at_ = begun_;
                transport_->source_acquired();
                encode(*answer, judged);
            } else transport_->abort_capture();
        }
    if (encoding_)
        if (auto made = encoder_.finished()) {
            encoding_ = false;
            publish(*made);
        }
    if (stopping_ || capturing_ || encoding_ || !allowed(sockets_.now().monotonic) || !helper_ || helper_id_ != permit_->seen.helper) return;
    if (!state_->showing() || sockets_.now().monotonic - begun_ < pace_ms || ((pending_ || !transport_->record_room()) && !state_->needs_capture())) return;
    if (!transport_->reserve_capture()) return;
    const auto number = state_->begin_capture(now(), state_->stamp());
    if (!number) { transport_->abort_capture(); return; }
    const auto& seen = permit_->seen;
    const CaptureAsk ask{state_->stamp(), number, seen.context, seen.layout, seen.width, seen.height, seen.desktop, staff_console::classify(seen) == staff_console::ScreenKind::sign_in};
    capture_ = number;
    begun_ = sockets_.now().monotonic;
    picture_until_ = begun_ + picture_ms;
    if (helper_->begin(ask)) capturing_ = ask;
    else { transport_->abort_capture(); state_->end_capture(now(), scope_, number, false); }
}

// A genuine capture. The encoder compares it with what the viewer shows and makes whatever is missing. When nothing may be sent now, the
// capture has still proven that the screen is live.
void ConsoleAttempt::encode(CaptureAnswer& answer, double judged) {
    // The next picture is never one from before the last acknowledgment came. The viewer relies on that after a silence.
    const bool later = transport_->v3() || (capture_ != capture_at_receipt_ && static_cast<Time>(std::floor(begun_)) >= line_.heard());
    auto room = stopping_ || pending_ || !later ? 0 : transport_->record_room();
    const bool ordinary = permit_ && staff_console::classify(permit_->seen) == staff_console::ScreenKind::ordinary;
    const bool recovers = transport_->v3() ? transport_->paused() : line_.recovering();
    if (recovers) room = std::min(room, line_.failed() ? small_recovery_room : recovery_room);
    // The next capture would be as slow as this one. When that would be too late for a resting screen, this one goes out.
    const bool late = judged + std::max(pace_ms, judged - begun_) >= published_at_ + staff_console::timing::refresh_ms;
    const auto left = picture_until_ - sockets_.now().monotonic; // Leave can end sooner. Then its screen ends as well, and the encoder hears that.
    EncodeTask task;
    task.independent = transport_->direct_route();
    task.tiles = !task.independent && ordinary && staff_console::tile_count(answer.ask.width, answer.ask.height) > 0;
    task.offer_quality = !transport_->v3() && ordinary && !shown_.shown;
    task.offer_move = task.offer_quality && announced_control_;
    if (ordinary && !recovers) task.quality = quality_;
    if (task.quality == staff_console::Quality::faster) room = std::min(room, faster_bytes);
    // A screen without tiles gets better only with another whole picture. That is worth it when the last one had filled its room, and
    // there is more room now.
    const bool better = !task.tiles && room > whole_room_ && counts_.last_bytes * 2 >= whole_room_ && judged >= published_at_ + better_ms;
    const bool due = state_->needs_frame() || line_.hurries() || late || better || (ordinary && !recovers && quality_ != published_quality_);
    task.ref = {scope_, 0, helper_id_, answer.ask.desktop, answer.ask.stamp, answer.ask.context, {}, capture_, GetTickCount64()};
    task.picture = std::move(answer.picture);
    task.room = room;
    task.until_ms = GetTickCount64() + static_cast<std::uint64_t>(std::max(left, 0.0));
    task.due = transport_->v3() ? transport_->needs_whole() || transport_->paused() || state_->needs_frame() ||
        judged >= published_at_ + staff_console::direct_refresh_ms || quality_ != published_quality_ : due;
    // Until typing is back nothing is made sharper, because that would make this picture larger. So the encoder is told that all of it is.
    task.shown = !task.independent && (transport_->needs_whole() || (transport_->v3() && recovers)) ? nullptr :
        recovers && shown_.shown ? marked(*shown_.shown, std::vector<std::uint8_t>(shown_.shown->sharp.size(), 1)) : shown_.shown;
    encoding_changes_ = recovers;
    encoding_quality_ = task.quality;
    if (room && left > 0 && encoder_.begin(std::move(task))) {
        encoding_ = true;
        encoding_over_ = shown_.id;
        encoding_room_ = room;
    } else { transport_->abort_capture(); state_->return_capture(now(), scope_, capture_); }
}

// Every outcome has its place here. What could not be made this time is simply tried again with the next capture. Only an encoder that
// fails again and again is broken.
void ConsoleAttempt::publish(EncodedPicture& made) {
    const bool whole = made.outcome == Encoding::whole, tiles = made.outcome == Encoding::tiles;
    switch (made.outcome) {
    case Encoding::whole: counts_.fallback += made.emergency; break;
    case Encoding::tiles: break;
    case Encoding::unchanged: ++counts_.unchanged; break;
    case Encoding::oversize: ++counts_.oversize; break;
    case Encoding::cancelled: ++counts_.cancelled; break;
    case Encoding::expired: ++counts_.expired; break;
    case Encoding::codec_error: ++counts_.codec_error; break;
    case Encoding::none:
    case Encoding::invalid_capture: ++counts_.invalid; break;
    }
    codec_errors_ = made.outcome == Encoding::codec_error ? codec_errors_ + 1 : 0;
    if (codec_errors_ >= codec_tries && !stopping_) return stop(End::revoked, "codec_error");

    const bool current = !stopping_ && made.ref.number == capture_ && made.ref.stamp == state_->stamp() && allowed(sockets_.now().monotonic);
    if (current && (whole || tiles)) {
        const auto count = static_cast<std::uint32_t>(made.tiles.size());
        auto after = made.after;
        if (tiles && encoding_changes_ && after && shown_.shown && shown_.shown->sharp.size() == after->sharp.size()) { // What did not go out now is as sharp as it was.
            auto sharp = shown_.shown->sharp;
            for (const auto& tile : made.tiles) if (tile.index < sharp.size()) sharp[tile.index] = after->sharp[tile.index];
            after = marked(*after, std::move(sharp));
        }
        std::size_t bytes = whole ? whole_overhead_bytes + made.jpeg.size() : staff_console::tiles_overhead_bytes;
        for (const auto& tile : made.tiles) bytes += staff_console::tile_overhead_bytes + tile.data.size();
        const auto accept = [&](const staff_console::FrameRef& frame) { return allowed(sockets_.now().monotonic) && sockets_.now().monotonic < picture_until_ && (transport_->v3() ? state_->publish_direct(now(), scope_, capture_, frame) : state_->frame(now(), scope_, capture_, frame)); };
        const auto until = std::min(picture_until_, cutoff());
        const auto frame = whole ? transport_->send_console_picture(made.ref.stamp, made.jpeg.view(), picture_nonce_, until, accept)
                                 : transport_->send_console_tiles(made.ref.stamp, std::exchange(made.tiles, {}), encoding_over_, picture_nonce_, until, accept);
        if (frame) {
            published_quality_ = encoding_quality_; // The choice may have changed while this picture was being made.
            if (!transport_->direct_route()) pending_ = Pending{*frame, after};
            else shown_.shown = after; // Source comparison only. This never authorizes input or a delta.
            published_at_ = sockets_.now().monotonic;
            line_.published(now(), static_cast<Time>(std::floor(begun_)));
            if (whole) whole_room_ = encoding_room_;
            counts_.whole += whole;
            counts_.tiles += count;
            counts_.last_bytes = bytes;
            return;
        }
        ++counts_.unsent;
    }
    transport_->abort_capture();
    if (!stopping_) state_->return_capture(now(), scope_, made.ref.number);
}

// The viewer has painted this picture. So from now on it is the one that tiles go over, also when the line was silent in between.
void ConsoleAttempt::painted(const Typed& word) {
    if (transport_->v3()) {
        if (transport_->frozen() || !state_->painted_direct(now(), word.frame, transport_->paused())) return;
        if (pending_ && pending_->frame == word.frame) {
            shown_ = {word.frame.id, pending_->after};
            pending_.reset();
        } else shown_.id = word.frame.id;
        painted_at_ = word.at;
        if (transport_->paused() || !announced_control_ || !staff_console::takes_input(kind_, announced_control_)) return;
        if (!helper_ || !helper_->painted(word.frame.stamp, word.proof)) return stop(End::revoked, "input_unsettled");
        input_.helper = helper_id_;
        input_.stamp = word.frame.stamp;
        helper_knows_ = interactive_ = true;
        return;
    }
    if (!state_->ack(now(), word.frame)) return;
    capture_at_receipt_ = capture_; // A capture and its preceding receipt can fall in the same clock tick.
    if (pending_ && pending_->frame == word.frame) shown_ = {pending_->frame.id, pending_->after};
    pending_.reset();
    painted_at_ = word.at;
    const bool silent = line_.suspended();
    const bool goes_on = line_.acknowledged(static_cast<Time>(std::floor(word.at)), let_go_);
    if (silent && goes_on) state_->resume();
    // In a silence the helper hears only of the picture with which typing goes on. But it counts the events of a screen from the first one
    // on, so it has to know the screen before any of them comes.
    if (!helper_ || !permit_ || !permit_->control || (silent && !goes_on && helper_knows_)) return;
    if (helper_->painted(word.frame.stamp, word.proof)) {
        if (!helper_knows_) {
            input_ = {};
            input_.helper = helper_id_;
            input_.stamp = word.frame.stamp;
        }
        helper_knows_ = true;
    }
    if (silent && !goes_on) hold_input();
    else interactive_ = staff_console::takes_input(kind_, announced_control_);
}

// The helper lets go of everything, and counts no picture from before this for any event.
void ConsoleAttempt::hold_input() {
    held_.clear();
    let_go_ = !(helper_ && helper_->suspend());
    let_go_by_ = sockets_.now().monotonic + staff_console::timing::local_settle_ms;
}

// The line can fall silent, and that takes no permission away. The helper lets go of everything, what comes late is never typed, and the
// screen, the numbers of its events and the picture under its tiles all stay. LineWatch says when typing goes on.
void ConsoleAttempt::mind_line() {
    if (stopping_ || !transport_) return;
    line_.renewed(static_cast<Time>(std::floor(transport_->peer_renewed_at()))); // Also between two screens, or the next one would begin with a gap.
    if (!state_->showing()) return;
    if (!transport_->v3() && line_.suspend(now())) {
        ++counts_.silence;
        // Nobody goes on with half a password, whoever has noticed the silence. A page on which nobody could have typed yet may stay.
        if (interactive_ && kind_ != staff_console::ScreenKind::ordinary) return begin_anew();
        state_->suspend();
        hold_input();
    }
    if (let_go_) return;
    if (helper_ && helper_->let_go()) {
        let_go_ = true;
        held_.clear(); // Also what had gone down just before.
        input_.held = 0;
        state_->let_go();
    } else if (sockets_.now().monotonic >= let_go_by_) {
        input_fails("suspend_timeout");
        input_lost_ = true;
        stop(End::revoked, "input_unsettled");
    }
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
    if (message.op == staff_console::Op::move_tab) {
        mind_line();
        if (allowed(sockets_.now().monotonic) && permit_->control && kind_ == staff_console::ScreenKind::ordinary &&
            state_->control() && frame.stamp == state_->stamp() && frame.id == shown_.id && !suspended() &&
            helper_knows_ && helper_) {
            line_.tab_requested();
            if (typed_.empty() && under_way_.empty()) helper_->move_tab(frame.stamp, proof);
        }
        return true;
    }
    if (message.op == staff_console::Op::quality) {
        // Transport already checked the signature, ordinary screen and painted frame. A permit controls
        // when we can send pictures, not whether we remember this screen's preference.
        if (!stopping_ && frame.stamp == state_->stamp()) quality_ = message.quality;
        return true;
    }
    if (message.op == staff_console::Op::ack || message.op == staff_console::Op::input) mind_line(); // A silence that ends with this very message was one.
    // The helper checks for itself that the viewer has painted a picture of this screen. Only then does it take events for it.
    // Whatever the viewer has typed on the picture before comes first.
    if (message.op == staff_console::Op::ack) {
        if (stopping_) return true;
        Typed answer;
        answer.at = sockets_.now().monotonic;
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
            transport_->input_refused(message.input_sequence);
            pause_input();
            return true;
        }
        using Kind = staff_console::InputAction::Kind;
        using staff_console::Effect;
        Typed event;
        event.frame = frame;
        event.at = sockets_.now().monotonic;
        event.limit = transport_->v3() ? std::min(cutoff(), transport_->input_cutoff()) : 0;
        event.sequence = message.input_sequence;
        event.elapsed = message.elapsed_ms;
        // What nobody can name is still sent on, because its number is used up at both ends. The helper refuses it. It can have been
        // meant to let go of something.
        if (const auto action = staff_console::read_action(message.body)) event.action = *action; else event.action.kind = Kind::release;
        event.slot = event.action.slot();
        const bool ordinary = permit_ && staff_console::classify(permit_->seen) == staff_console::ScreenKind::ordinary;
        const bool holds = (event.action.kind == Kind::key || event.action.kind == Kind::button) && !event.action.tap(ordinary);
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
    // A lock or sign-in screen after a silence, or the viewer has lost the picture under its tiles.
    if (message.op == staff_console::Op::resync && !stopping_ && frame.stamp == state_->stamp()) {
        ++counts_.resync;
        begin_anew();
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
            painted(event);
            typed_.pop_front();
            continue;
        }
        // While the line is silent nothing is typed, so nothing waits for its turn either. The helper refuses it all.
        const bool silent = suspended();
        if (under_way_.size() >= max_under_way || (!silent && (state_->input_waits(event.effect, event.slot) || !rate_.take(event.action, clock)))) return;
        const Sent word{0, event.sequence, event.action.kind != staff_console::InputAction::Kind::move, event.effect, event.slot, name_of(event.action.kind)};
        auto number = state_->begin_input(now(), event.frame, event.sequence, event.elapsed, event.effect, event.slot);
        // What is refused here still goes to the helper, because it counts them as well, and ends the screen when one is missing.
        const bool accepted = number != 0;
        if (!number && event.frame.stamp == state_->stamp()) number = state_->pass_input(event.effect, event.slot);
        bool sent = false;
        if (number) {
            // A refused number must reach the helper for accounting. A cutoff
            // already in the past makes that signed event non-executable.
            const double until = !transport_->v3() ? cutoff() :
                accepted && !silent && clock < event.limit ? std::min(event.limit, cutoff()) : 0.001;
            sent = allowed(sockets_.now().monotonic) && permit_->control && helper_ && helper_->dispatch(event.frame.stamp, number, static_cast<std::uint64_t>(until * 1'000), event.proof); // How old it may be is for the helper to say, which knows when the picture was taken.
            if (sent) {
                under_way_.push_back({number, word.sequence, word.matters, word.effect, word.slot, word.kind});
                input_.released.reset(); // What was let go of before says nothing about this one.
                ++input_.started;
                if (word.matters) { input_.dispatch = number; input_.kind = word.kind; }
            }
            else state_->input_not_sent(number);
        }
        typed_.pop_front();
        // A missing move must fence its dependent click too. Unlike a
        // refused dispatch the helper has no move identity for this one.
        if (!sent && (word.matters || transport_->v3())) {
            transport_->input_refused(word.sequence);
            pause_input(leaves_down(word));
        }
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
        if (answer->stamp == input_.stamp) ++input_.finished;
        if (answer->delivery == staff_console::Delivery::unknown) {
            input_fails("result_unknown", &word);
            input_lost_ = true;
        }
        if (answer->stamp != state_->stamp()) continue;
        const bool stays = answer->placement == secure_console::InputPlacement::same;
        state_->complete_input(now(), scope_, answer->dispatch, answer->delivery, stays);
        if (answer->delivery == staff_console::Delivery::delivered) {
            using staff_console::Effect;
            if (word.effect == Effect::down && stays) held_.insert(word.slot);
            if (word.effect == Effect::up) held_.erase(word.slot);
            if (word.effect == Effect::release) held_.clear();
            input_.held = held_.size();
        }
        if (answer->delivery == staff_console::Delivery::refused && word.matters) {
            transport_->input_refused(word.sequence);
            pause_input(leaves_down(word));
        }
    }
    input_.released = helper_->input_released();
    if (helper_->input_lost()) {
        input_fails("released_incomplete");
        input_lost_ = true;
    }
    // Also when nothing was held as far as anybody here knows. No other screen opens before the helper has said so.
    if (left_by_ && helper_->input_settled()) left_by_.reset();
    if (left_by_ && sockets_.now().monotonic >= *left_by_) {
        input_fails("release_timeout");
        input_lost_ = true;
    }
    if (input_lost_ && !stopping_) return stop(End::revoked, "input_unsettled"); // Nobody can say what became of a key, so nobody goes on.
    // A word about a screen that was left here already changes nothing about the one after it.
    if (const auto closed = helper_->closed_screen(); closed && *closed == state_->stamp() && !stopping_) begin_anew();
}

// The screen has changed, or it is over. What has not left yet never does.
void ConsoleAttempt::leave_screen() {
    if (transport_) transport_->abort_capture();
    typed_.clear();
    held_.clear(); // The helper lets go of everything when it hears this.
    shown_ = {};
    pending_.reset();
    line_.left();
    helper_knows_ = interactive_ = told_paused_ = false;
    let_go_ = true; // From here on the helper's word about the whole screen counts.
    if (!helper_) return;
    helper_->leave_input();
    if (!left_by_ && !helper_->input_settled()) left_by_ = sockets_.now().monotonic + staff_console::timing::local_settle_ms;
}

// The same screen once more, over the same connection. It begins with a whole picture that the technician has to see first, and only
// when everything of this one was given back.
void ConsoleAttempt::begin_anew() {
    if (!state_->showing()) return;
    leave_screen();
    state_->restart(now());
}

// A key was lost. On a lock or sign-in screen nobody may go on with half a password, so this screen ends, and the next one begins
// with a picture that the technician has to look at first. On a desktop the other keys go on, unless one would stay down: then
// leaving the screen lets go of it.
void ConsoleAttempt::pause_input(bool leaves_down) {
    if (stopping_ || !permit_ || !permit_->control || !state_->showing()) return; // Without control there was nothing to lose.
    if (transport_->v3() && !leaves_down && typed_.size() < max_typed && kind_ == staff_console::ScreenKind::ordinary) {
        if (!suspended()) transport_->pause_direct();
        return;
    }
    if (staff_console::classify(permit_->seen) == staff_console::ScreenKind::ordinary && typed_.size() < max_typed && !leaves_down) return;
    begin_anew();
}

// ---- the end

void ConsoleAttempt::stop(End why, std::string_view reason, std::string_view origin) {
    if (std::exchange(stopping_, true)) return; // The first reason stays, whatever goes wrong afterwards.
    generation_ = 0;
    reason_ = reason;
    if (begun_told_) { // At once, so that the Agent shuts out its helpers before anything else is asked.
        control::Message news;
        news.op = Op::closing;
        news.until = static_cast<std::uint64_t>(std::floor(sockets_.now().monotonic * 1'000)); // The Agent's limits begin here, if it did not stop first.
        news.trigger = end_trigger(reason);
        news.summary = numbers(origin);
        agent_.send(news);
    }
    if (state_) state_->stop(now(), scope_, why == End::stop ? End::stop : End::revoked);
    if (transport_ && transport_->phase() != TransportPhase::ended) transport_->stop(reason_);
    cleaning_ = true;
}

// What the Agent writes down about this end. Only numbers, so nothing in it can say what was seen or typed. `code` is the exact reason,
// see staff_console_end.hpp.
std::string ConsoleAttempt::numbers(std::string_view origin) {
    const auto at = sockets_.now().monotonic;
    std::string line = "origin=" + std::string(origin);
    const auto add = [&](const char* name, std::uint64_t value) { line += std::string(" ") + name + "=" + std::to_string(value); };
    const auto age = [&](const char* name, double since) {
        if (since > 0) add(name, static_cast<std::uint64_t>(std::max(at - since, 0.0)));
        else line += std::string(" ") + name + "=unavailable";
    };
    add("code", end_code(reason_));
    age("last_capture_age_ms", captured_at_);
    age("last_paint_age_ms", painted_at_);
    age("last_peer_lease_age_ms", transport_ ? transport_->peer_renewed_at() : 0);
    add("lease_remaining_ms", static_cast<std::uint64_t>(std::max(transport_ ? transport_->leased_until() - at : 0.0, 0.0)));
    add("budget_bytes", transport_ ? transport_->budget() : 0);
    add("last_picture_bytes", counts_.last_bytes);
    add("whole_count", counts_.whole);
    add("tile_count", counts_.tiles);
    add("unchanged_count", counts_.unchanged);
    add("oversize_count", counts_.oversize);
    add("fallback_count", counts_.fallback);
    add("expired_count", counts_.expired);
    add("cancelled_count", counts_.cancelled);
    add("codec_error_count", counts_.codec_error);
    add("invalid_capture_count", counts_.invalid);
    add("unsent_count", counts_.unsent);
    add("resync_count", counts_.resync);
    add("silence_count", counts_.silence);
    add("silent", line_.suspended());
    add("screen_count", told_);
    // The first step after which some input could never be accounted for. What nobody here knows is left out.
    line += " input_first=" + std::string(first_failure_ ? first_failure_->first : "none");
    if (!first_failure_ || !first_failure_->helper) return line;
    const auto& input = *first_failure_;
    add("input_helper", input.helper);
    add("input_generation", input.stamp.generation);
    add("input_mapping", input.stamp.mapping);
    if (input.dispatch) add("input_dispatch", input.dispatch);
    line += " input_kind=" + std::string(input.kind);
    add("input_held", input.held);
    add("input_started", input.started);
    add("input_finished", input.finished);
    if (input.released) add("input_released", *input.released);
    return line;
}

// The relay may hear "clean" only when this process and the helpers have both let go. The Agent asks the helpers itself.
void ConsoleAttempt::answer(bool helpers_clean) {
    if (!transport_ || transport_->phase() != TransportPhase::stopping || std::exchange(answered_, true)) return;
    transport_->cleaned_up(clean_ && helpers_clean);
}

void ConsoleAttempt::clean_up() {
    cleaning_ = true;
    if (!stopping_) stop(End::revoked, transport_->reason(), transport_->ended_by_relay() ? "relay" : "peer");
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
    if (released && !accounted_ && begun_told_ && (!transport_ || !transport_->settling(sockets_.now().monotonic))) {
        // A picture that was on its way when its screen ended is paid for by the viewer's own receipt only. Media is closed now,
        // so a missing receipt never comes, and then this Stop is not called clean.
        const auto owed = state_ ? state_->owed() : 0;
        const bool receipt_lost = (owed & bit(Owed::viewer)) && state_->owed_generation() != state_->stamp().generation;
        clean_ = (!transport_ || !transport_->unsettled()) && !receipt_lost && !(owed & ~bit(Owed::viewer)) && !(state_ && state_->lost()) && !input_lost_ && under_way_.empty();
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
        if (end.signed_end && (!transport_ || !transport_->v3() || end.confirmed)) state_->settle(now(), scope_, state_->stamp().generation, Owed::viewer, true);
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
    // A suspended screen stays open, so input_settled() remains false even after
    // all keys are up. Only poll for actual work or settlement during the outage.
    if (capturing_ || encoding_ || cleaning_ || gone_ || !let_go_ || !typed_.empty() || !under_way_.empty() ||
        (helper_ && (!line_.suspended() || left_by_) && !helper_->input_settled()) || (state_ && state_->owed()))
        wake = std::min(wake, at + poll_ms);
    if (helper_) wake = std::min(wake, at + pace_ms);
    if (state_ && !stopping_ && !transport_->v3()) wake = std::min(wake, static_cast<double>(line_.silent_at()));
    if (permit_ && !stopping_) {
        wake = std::min(wake, until_);
        if (applied_) wake = std::min({wake, seen_at_ + fresh_ms, begun_ + pace_ms > at ? begun_ + pace_ms : at + pace_ms});
    }
    return std::max(wake, at);
}

} // namespace frontera::staff_peer
