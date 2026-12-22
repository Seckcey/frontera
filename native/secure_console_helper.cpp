#include "secure_console_helper.hpp"

#include <algorithm>
#include <cstring>

#include <bcrypt.h>

namespace frontera::secure_console {
namespace {

// Nobody can know it before the picture is given out. All zero means that there is none.
std::optional<LinkId> fresh_nonce() {
    LinkId nonce{};
    if (BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 || !records::any(nonce)) return std::nullopt;
    return nonce;
}

} // namespace

// ---- the two ends

std::optional<agent_link::Message> AgentEnd::next() {
    if (broken_) return std::nullopt;
    const auto record = pipe_.next();
    if (!record) return std::nullopt;
    auto message = agent_link::decode(*record, link_, received_ + 1);
    if (!message || message->op >= agent_link::Op::ready || !order_.next(message->op)) { // Not what only a helper may say.
        broken_ = true;
        return std::nullopt;
    }
    ++received_;
    return message;
}

bool AgentEnd::send(const agent_link::Message& message) {
    if (failed() || message.op < agent_link::Op::ready) return false;
    auto record = agent_link::encode(message, link_, sent_ + 1);
    if (!record || !order_.next(message.op)) return false;
    ++sent_;
    return pipe_.send(std::move(*record));
}

std::optional<peer_link::Message> PeerEnd::next() {
    if (broken_) return std::nullopt;
    const auto record = pipe_.next();
    if (!record) return std::nullopt;
    auto message = peer_link::decode(*record, link_, received_ + 1);
    if (!message || (message->op < peer_link::Op::answer) != helper_ || !order_.next(*message)) { // Each end hears only what the other one may say.
        broken_ = true;
        return std::nullopt;
    }
    ++received_;
    return message;
}

bool PeerEnd::send(const peer_link::Message& message) {
    if (failed() || (message.op >= peer_link::Op::answer) != helper_) return false;
    auto record = peer_link::encode(message, link_, sent_ + 1);
    if (!record || !order_.next(message)) return false;
    ++sent_;
    return pipe_.send(std::move(*record));
}

// ---- what is allowed

// The panel and the link count alike.
static_assert(static_cast<int>(PanelState::lost) == static_cast<int>(agent_link::Panel::lost) && static_cast<int>(PanelLoss::stop) == static_cast<int>(agent_link::PanelEnd::stop) &&
              static_cast<int>(PanelLoss::silent) == static_cast<int>(agent_link::PanelEnd::hung) && static_cast<int>(PanelLoss::destroyed) == static_cast<int>(agent_link::PanelEnd::destroyed));

bool Allowance::panel_fits_held(std::uint32_t breaks, std::uint64_t at) const {
    if (!now_.panel) return true;
    const auto panel = now_.panel->now();
    return proven(panel, at) && panel.breaks == breaks;
}

std::optional<std::uint64_t> Allowance::panel_proof(std::uint32_t breaks, const std::function<std::uint64_t()>& clock) const {
    const std::scoped_lock held(lock_);
    if (!now_.panel) return std::nullopt;
    const auto panel = now_.panel->now(); // One look, so the number belongs to this very proof.
    // A proof can be published while we wait for the snapshot, or go stale in that same wait.
    return proven(panel, clock()) && panel.breaks == breaks && panel.control ? std::optional(panel.quiet) : std::nullopt;
}

bool Allowance::fits(const CaptureRef& ref, std::uint64_t at) const {
    const std::scoped_lock held(lock_);
    if (!now_.open || at >= now_.until) return false;
    if (!panel_fits_held(now_.breaks, at)) return false;
    auto wanted = now_.ref;
    wanted.number = ref.number;
    wanted.began_ms = ref.began_ms;
    wanted.until = ref.until;
    return wanted == ref;
}

ConsoleHelper::ConsoleHelper(AgentPort& agent, Attach attach, std::unique_ptr<ScreenSource> source, Clock clock, std::unique_ptr<DisplayPort> display, std::unique_ptr<ConsoleInput> input)
    : agent_(agent), attach_(std::move(attach)), clock_(std::move(clock)),
      capture_(std::move(source), [allowance = allowance_, clock = clock_](const CaptureRef& ref) { return allowance->fits(ref, clock()); }), display_(std::move(display)),
      input_(std::move(input), [this](const peer_link::Message& news) { return attachment_.peer && !peer_closing_ && attachment_.peer->send(news); }) {}

ConsoleHelper::~ConsoleHelper() {
    allowance_->close();
    if (may_wake_) *may_wake_ = false;
}

bool ConsoleHelper::allowed() const {
    const auto now = clock_();
    return permit_ && latest_ && !stopped_ && now < permit_->at && now < latest_->at + fresh_us && panel_holds();
}

bool ConsoleHelper::panel_holds() const {
    if (!ordinary_) return true;
    if (panel_told_ != PanelLoss::none) return false; // Its end was said. Nothing that it says afterwards counts, also when it only hung.
    const auto panel = attachment_.panel->now();
    return proven(panel, clock_()) && panel.breaks == breaks_;
}

std::uint64_t ConsoleHelper::limit() const {
    const auto end = std::min(permit_->at, latest_->at + fresh_us);
    return ordinary_ ? std::min(end, attachment_.panel->now().at + panel_fresh_us) : end;
}

// Before anything renews it, and before a picture goes on. So a renewal that comes too late never hides the gap.
void ConsoleHelper::follow_leave() {
    const bool open = allowed();
    if (!open || clock_() >= leave_until_) gap_ = true;
    leave_until_ = open ? limit() : 0;
}

bool ConsoleHelper::serves(const agent_link::Message& leave) const {
    const auto& facts = latest_->facts;
    if (ordinary_) return leave.kind == staff_console::ScreenKind::ordinary && !leave.prelogon && facts.desktop == Desktop::standard && !facts.ui_access;
    return leave.kind != staff_console::ScreenKind::ordinary;
}

bool ConsoleHelper::wanted() const {
    if (!allowed() || !ask_ || !permit_->stamp.mapping) return false;
    const auto& facts = latest_->facts;
    return ask_->stamp == permit_->stamp && ask_->context == permit_->context && ask_->layout == permit_->layout && ask_->desktop == facts.desktop && ask_->page == (facts.desktop == Desktop::winlogon) &&
           ask_->width == facts.layout->width && ask_->height == facts.layout->height;
}

// Tells the capture thread what holds now.
void ConsoleHelper::refresh() {
    follow_leave();
    if (!allowed()) return allowance_->close();
    Allowance::Now now;
    now.open = true;
    now.until = limit();
    now.panel = attachment_.panel;
    now.breaks = breaks_;
    now.ref = {{}, latest_->facts.session, helper_, latest_->facts.desktop, permit_->stamp, permit_->context, *latest_->facts.layout, 0, 0};
    allowance_->set(now);
    if (!permit_->stamp.mapping) return; // Only to be compared. Nobody sees it, so nobody types on it.
    input_.permit({permit_->stamp, permit_->kind, permit_->prelogon, permit_->control, now.ref.session, helper_, permit_->context, permit_->page_revision, now.ref.desktop, now.ref.layout, now.until,
                   permit_->manifest, permit_->viewer, [cancelled = attachment_.input_cancelled] { return !cancelled || cancelled(); },
                   // Asked again right before every key. Stop on the panel counts here at once as well.
                   ordinary_ ? std::function<std::optional<std::uint64_t>()>([allowance = allowance_, clock = clock_, breaks = breaks_] { return allowance->panel_proof(breaks, clock); }) : nullptr,
                   ordinary_ ? std::function<std::uint64_t()>([panel = attachment_.panel] { return panel->interruptions(); }) : nullptr,
                   [panel = attachment_.panel](bool down, std::function<bool()> valid) { if (panel) panel->move_tab(down, std::move(valid)); }});
}

void ConsoleHelper::looked(const std::optional<SurfaceFacts>& facts, std::uint64_t at, agent_link::Keys keys) {
    const auto panel = attachment_.panel ? attachment_.panel->now() : PanelEvidence{}; // Set once, before the first look.
    const std::scoped_lock held(looks_lock_);
    if (arrived_.size() < 64) arrived_.push_back(facts ? std::optional(Look{*facts, at, panel, keys}) : std::nullopt);
}

// ---- what happens

void ConsoleHelper::step() {
    if (over_) return;
    take_panel(); // Whoever pressed Stop comes before everything else.
    while (const auto message = agent_.next()) take(*message);
    if (agent_.failed() && !finishing_) { // Without the Agent there is no permission for anything.
        finishing_ = true;
        finishing_at_ = clock_();
        withdraw();
    }
    take_looks();
    take_peer();
    take_capture();
    expire();
    begin_capture();
    follow_display();
    input_.step(clock_());
    account();
    end();
}

void ConsoleHelper::take(const agent_link::Message& message) {
    using agent_link::Op;
    switch (message.op) {
    case Op::open: {
        attachment_ = attach_(message, [until = control_until_, clock = clock_] { return clock() < *until; });
        const bool ordinary = message.role == agent_link::Role::ordinary;
        if (!attachment_.peer || attachment_.memory.size() < slot_header_bytes || ordinary != (attachment_.panel != nullptr)) {
            finishing_ = true;
            finishing_at_ = clock_();
            return;
        }
        helper_ = message.helper;
        ordinary_ = ordinary; // Only now, when it has its panel as well.
        position_requested_ = ordinary && message.panel_position != 0;
        agent_link::Message reply;
        reply.op = Op::ready;
        agent_.send(reply);
        return;
    }
    case Op::permit: {
        const auto look = looks_.find(message.look);
        // It has to rest on something that this helper has seen itself, and still be what Windows shows.
        const bool known = look != looks_.end() && look->second.facts.layout && latest_ && latest_->facts.layout && look->second.facts.desktop == latest_->facts.desktop &&
                           look->second.facts.layout == latest_->facts.layout && look->second.facts.session == latest_->facts.session && (!ordinary_ || (look->second.panel.state == PanelState::visible && look->second.panel.breaks == breaks_ && panel_holds()));
        if (finishing_ || message.revision <= revision_ || !known || !serves(message)) return withdraw();
        if (permit_ && clock_() >= permit_->at) withdraw(); // The one before had already ended. This one never bridges that.
        auto leave = message;
        // It was on its way when the page went. It may still be compared, but nobody gets to see another page under its name.
        // The same goes for leave that names another page than the one that was compared last.
        if (latest_->facts.desktop == Desktop::winlogon && (leave.context <= dead_context_ || !leave.page_revision || leave.page_revision != page_)) leave.stamp.mapping = 0;
        const bool same = permit_ && permit_->stamp == leave.stamp && permit_->context == leave.context && permit_->layout == leave.layout;
        if (!same) capture_.invalidate(); // Another screen. A picture that began for the one before is worthless.
        revision_ = message.revision;
        permit_ = leave;
        if (leave.stamp.mapping) {
            last_stamp_ = leave.stamp;
            *control_until_ = leave.control ? while_permitted : 0;
        }
        return refresh();
    }
    case Op::revoke:
        revision_ = std::max(revision_, message.revision);
        withdraw();
        owes_account_ = message.revision;
        withdrawn_at_ = clock_();
        return;
    case Op::wake: {
        const auto look = looks_.find(message.look);
        const bool known = look != looks_.end() && look->second.facts.layout && latest_ && look->second.facts.desktop == latest_->facts.desktop && look->second.facts.layout == latest_->facts.layout &&
                           look->second.facts.session == latest_->facts.session;
        const bool first = message.revision > revision_ && !may_wake_;
        revision_ = std::max(revision_, message.revision);
        wake_revision_ = message.revision;
        may_wake_ = std::make_shared<std::atomic<bool>>(true);
        const auto still = [open = may_wake_, clock = clock_, until = std::min(message.at, latest_ ? latest_->at + fresh_us : 0), cancelled = attachment_.cancelled] {
            return *open && clock() < until && (!cancelled || !cancelled());
        };
        if (finishing_ || !first || !known || !display_ || ordinary_ || latest_->facts.desktop == Desktop::other || latest_->facts.session != message.session || !still() ||
            !display_->begin_wake({latest_->facts.desktop, message.session, message.prelogon}, still)) {
            agent_link::Message news;
            news.op = Op::display;
            news.revision = message.revision;
            news.woken = known && first ? agent_link::Wake::late : agent_link::Wake::other_screen;
            agent_.send(news);
        }
        return;
    }
    case Op::keep: {
        if (finishing_ || message.revision <= revision_) return;
        revision_ = message.revision;
        agent_link::Message news;
        news.op = Op::display;
        news.revision = message.revision;
        keep_revision_ = message.revision;
        keep_until_ = message.on && display_ && !ordinary_ ? message.at : 0; // Nobody's open desktop is kept awake.
        news.on = display_ && !ordinary_ && display_->keep(message.on && clock_() < message.at);
        agent_.send(news);
        return;
    }
    case Op::finish:
        finishing_ = asked_to_finish_ = true;
        finishing_at_ = clock_();
        return withdraw();
    default: return;
    }
}

// The page is not the one that the Agent has named. It may be compared further, and nothing of it is shown.
void ConsoleHelper::hide() {
    page_ = 0;
    if (!permit_) return;
    dead_context_ = std::max(dead_context_, permit_->context);
    permit_->stamp.mapping = 0;
    input_.withdraw(clock_());
    capture_.invalidate();
    answer_nothing();
    refresh();
}

// At once, whatever is going on. Giving everything back takes a little longer, see account.
void ConsoleHelper::withdraw() {
    if (permit_) dead_context_ = std::max(dead_context_, permit_->context); // The next first picture could be of another page.
    page_ = 0;
    if (permit_) forget_ = true; // What the page was compared with goes too, whoever ends this.
    void_ = true;
    if (*control_until_ == while_permitted) *control_until_ = clock_() + control_rests_us;
    permit_.reset();
    allowance_->close();
    input_.withdraw(clock_());
    if (may_wake_) *may_wake_ = false; // Whatever was allowed, this too.
    capture_.invalidate();
    answer_nothing();
}

// The panel speaks for itself on its own thread, and nothing is given out from the moment that it says no. This takes back what was
// allowed, and tells the Agent when the panel is gone for good. A panel that says nothing at all is gone as well.
void ConsoleHelper::take_panel() {
    if (!ordinary_) return;
    auto panel = attachment_.panel->now();
    const auto now = clock_();
    if (!panel.closed && panel.state != PanelState::lost && now > panel.beat && now - panel.beat >= panel_silent_us) panel.loss = PanelLoss::silent;
    if (permit_ && (!proven(panel, now) || panel.breaks != breaks_)) withdraw();
    breaks_ = panel.breaks;
    if (panel.loss == PanelLoss::none || panel_told_ != PanelLoss::none) return;
    panel_told_ = panel.loss;
    agent_link::Message news;
    news.op = agent_link::Op::panel_end;
    news.helper = helper_;
    news.look = latest_ ? latest_->facts.sequence : 0;
    news.at = now;
    news.panel_end = static_cast<agent_link::PanelEnd>(panel.loss);
    agent_.send(news);
}

// The Agent does not act on every reason while this helper is leaving, and it hears only the first one. So a panel that hung, or where
// somebody has pressed Stop after that first reason, leaves something open. Then this helper never calls its end complete, and the Agent
// ends the attempt without another helper.
bool ConsoleHelper::panel_settled() const {
    return !ordinary_ || (panel_told_ != PanelLoss::silent && attachment_.panel->now().loss == panel_told_);
}

void ConsoleHelper::take_looks() {
    std::vector<std::optional<Look>> arrived;
    {
        const std::scoped_lock held(looks_lock_);
        arrived.swap(arrived_);
    }
    if (!helper_) return; // Nobody has asked this helper for anything yet.
    for (auto& look : arrived) {
        if (!look) { // Windows would not say. Nothing is known until it does.
            latest_.reset();
            withdraw();
            continue;
        }
        const bool same = latest_ && latest_->facts.desktop == look->facts.desktop && latest_->facts.layout == look->facts.layout && latest_->facts.session == look->facts.session;
        // The panel can have been away and back between two looks, for example when the task bar moves. The Agent has to hear of every
        // such break, so the first look after one never names the panel as proven. It then starts over with new proofs and a new screen.
        if (ordinary_ && std::exchange(breaks_told_, look->panel.breaks) != look->panel.breaks && look->panel.state == PanelState::visible) look->panel.state = PanelState::starting;
        latest_ = look;
        looks_[look->facts.sequence] = *look;
        while (looks_.size() > 16) looks_.erase(looks_.begin());
        agent_link::Message news;
        news.op = agent_link::Op::look;
        news.look = look->facts.sequence;
        news.at = look->at;
        news.session = look->facts.session;
        news.desktop = look->facts.desktop;
        news.ui_access = look->facts.ui_access;
        news.display = look->facts.layout;
        news.keys = look->keys;
        if (ordinary_) {
            // One that was lost without ever being proven has no proof to name. The Agent hears that it is gone in any case.
            news.panel = look->panel.state == PanelState::lost && !look->panel.sequence ? agent_link::Panel::starting : static_cast<agent_link::Panel>(look->panel.state);
            news.panel_sequence = look->panel.sequence;
            news.panel_at = look->panel.at;
            if (position_requested_ && news.panel == agent_link::Panel::visible) news.panel_position = look->panel.position;
        }
        agent_.send(news);
        if (!same) withdraw(); // The Agent decides about the new one.
    }
    refresh(); // A newer look lets the same permission last longer, and an old one does not.
}

void ConsoleHelper::take_peer() {
    if (!attachment_.peer) return;
    while (const auto message = attachment_.peer->next()) {
        if (input_.heard(*message, clock_())) continue;
        if (message->op == peer_link::Op::ask) {
            if (peer_closing_) continue; // It crossed our last word, which answers it.
            ask_ = message->ask;
            asked_at_ = clock_();
        } else if (message->op == peer_link::Op::done) {
            peer_done_ = true;
        } else if (message->op == peer_link::Op::give_back && message->publication == published_) {
            SecureZeroMemory(attachment_.memory.data(), used_);
            used_ = 0;
            published_ = 0;
            peer_link::Message done;
            done.op = peer_link::Op::wiped;
            done.publication = message->publication;
            attachment_.peer->send(done);
        }
    }
    // The peer can be faster than the Agent's own word. A picture that nobody permits in half a second is none.
    if (ask_ && !working_ && !wanted() && (finishing_ || clock_() - asked_at_ >= patience_us)) answer_nothing();
}

void ConsoleHelper::answer_nothing() {
    if (!ask_ || !attachment_.peer) return;
    peer_link::Message none;
    none.op = peer_link::Op::answer;
    none.ask = *std::exchange(ask_, std::nullopt);
    attachment_.peer->send(none);
}

void ConsoleHelper::take_capture() {
    if (!working_) return;
    const auto result = capture_.finished();
    if (!result) return;
    const auto ref = *std::exchange(working_, std::nullopt);
    if (permit_ && (clock_() >= permit_->at || !panel_holds())) withdraw(); // Now, because collecting can take a while. It only counts while there is leave.
    if (void_) { // It is of a time before the last break. Not even its comparison counts, because the page begins again.
        if (result->taken) capture_.discard(ref);
        return;
    }
    if (result->page) {
        agent_link::Message news;
        news.op = agent_link::Op::page;
        news.sequence = result->page->sequence;
        news.look = latest_ ? latest_->facts.sequence : 1;
        news.at = began_at_;
        news.page_revision = result->page->revision;
        news.comparison = result->page->comparison;
        agent_.send(news);
        ++pages_told_;
        if (result->page->comparison == PageComparison::initial || result->page->comparison == PageComparison::same) page_ = permit_ ? result->page->revision : 0;
        else hide();
    }
    if (!result->taken) return;
    // The page may be compared for as long as leave is renewed, because nobody sees anything of that. Its picture has an end of its own.
    follow_leave();
    const bool named = ref.desktop != Desktop::winlogon || (result->page && permit_ && result->page->revision == permit_->page_revision);
    if (wanted() && !gap_ && named && clock_() < ref.until && ask_->stamp == ref.stamp && ask_->context == ref.context && !published_ && !attachment_.peer->failed()) publish(ref);
    else capture_.discard(ref);
}

// The picture and all that belongs to it go into the memory first. Only then does the peer hear of it.
void ConsoleHelper::publish(const CaptureRef& ref) {
    const auto nonce = fresh_nonce();
    if (!nonce) return capture_.discard(ref);
    CaptureWitness witness;
    const auto picture = capture_.hand_over(ref, &witness);
    follow_leave();
    if (!picture || !*picture || gap_ || clock_() >= ref.until) return;
    const auto pixels = picture->pixels();
    if (slot_header_bytes + pixels.size() > attachment_.memory.size()) return answer_nothing();
    used_ = slot_header_bytes + pixels.size();
    std::memcpy(attachment_.memory.data() + slot_header_bytes, pixels.data(), pixels.size());
    follow_leave();
    if (gap_ || clock_() >= ref.until) { // Copying took too long, or somebody has pressed Stop meanwhile. Nobody has heard of it yet.
        SecureZeroMemory(attachment_.memory.data(), used_);
        used_ = 0;
        return;
    }
    const SlotHeader header{slot_magic, ++publication_, ask_->number, picture->width(), picture->height()};
    std::memcpy(attachment_.memory.data(), &header, sizeof(header));
    published_ = publication_;
    peer_link::Message news;
    news.op = peer_link::Op::answer;
    news.ask = *std::exchange(ask_, std::nullopt);
    news.publication = published_;
    news.until = ref.until;
    news.nonce = *nonce;
    input_.published({ref, *nonce, began_at_, permit_->page_revision, std::move(witness.focus), std::move(witness.unbroken)}); // First, because the viewer can be quick.
    attachment_.peer->send(news); // If it does not arrive, the memory stays taken, and the next account says so.
}

void ConsoleHelper::begin_capture() {
    // One capture may already be on its way. The next one must follow the
    // panel's decision and, if it moved, require a new proof and permit.
    if (ordinary_ && attachment_.panel->deciding_step()) return;
    if (working_ || forget_ || !allowed()) return;
    const auto now = clock_();
    const bool page = latest_->facts.desktop == Desktop::winlogon;
    // The sign-in page is compared at a steady pace, because silence is doubt. Any other screen is looked at only when asked.
    if (page ? now - began_at_ < pace_us || (permit_->revision == began_revision_ && now - began_at_ < pace_us + renewal_us) : !wanted()) return;
    const CaptureRef ref{{}, latest_->facts.session, helper_, latest_->facts.desktop, permit_->stamp, permit_->context, *latest_->facts.layout, number_ + 1, GetTickCount64(), now + picture_us};
    if (!capture_.begin(ref, page)) return;
    ++number_;
    working_ = ref;
    began_at_ = now;
    began_revision_ = permit_->revision;
    void_ = gap_ = false;
    leave_until_ = limit();
}

// After a withdrawal, once everything has ended. A part that never ends is named, not left out. A question about the keyboard that never
// comes back is named as well, but nobody waits for it: the keys are accounted for without it. The Agent then replaces this helper.
void ConsoleHelper::account() {
    if (!owes_account_) return;
    const bool idle = !working_ && capture_.given_back(0) && (!display_ || display_->idle());
    if (idle && !capture_.page_forgotten()) capture_.page_may_start_again(); // The first picture of the page goes as well.
    const bool wiped = idle && capture_.page_forgotten(), returned = !published_;
    const auto input = input_.account();
    if (!(wiped && returned && input.work_settled && input.inputs_released) && clock_() - withdrawn_at_ < settle_us) return;
    agent_link::Message news;
    news.op = agent_link::Op::account;
    news.revision = *std::exchange(owes_account_, std::nullopt);
    news.stamp = last_stamp_;
    news.capture = number_;
    news.publication = publication_;
    news.work_settled = idle && input.work_settled && !input.stuck;
    news.inputs_released = input.inputs_released;
    news.last_dispatch = input.last_dispatch;
    news.started = input.started;
    news.ended = input.finished;
    news.held = input.held;
    news.delivery_doubted = input.delivery_doubted;
    news.private_wiped = wiped;
    news.shared_returned = returned;
    agent_.send(news);
}

// Leave that ran out ends as completely as leave that was taken back, only that nobody has asked for an account. And whoever wanted
// the display to stay on has to say so again and again.
void ConsoleHelper::expire() {
    const auto now = clock_();
    if (permit_ && now >= permit_->at) withdraw();
    if (forget_ && !working_ && capture_.given_back(0)) {
        forget_ = false;
        if (!capture_.page_forgotten()) capture_.page_may_start_again();
    }
    if (keep_until_ && now >= keep_until_) {
        keep_until_ = 0;
        agent_link::Message news;
        news.op = agent_link::Op::display;
        news.revision = keep_revision_;
        news.on = display_->keep(false);
        agent_.send(news);
    }
}

void ConsoleHelper::follow_display() {
    if (!display_ || !may_wake_) return;
    const auto result = display_->finished();
    if (!result) return;
    agent_link::Message news;
    news.op = agent_link::Op::display;
    news.revision = wake_revision_;
    news.woken = *result;
    agent_.send(news);
}

// Says that no more requests are taken, once nothing is open. The peer then waits for nothing either, and says so.
void ConsoleHelper::close_peer() {
    if (!attachment_.peer || peer_closing_ || ask_ || published_ || !input_.settled()) return;
    peer_link::Message news;
    news.op = peer_link::Op::closing;
    peer_closing_ = attachment_.peer->send(news);
}

void ConsoleHelper::end() {
    if (!finishing_) return;
    if (!std::exchange(stopped_, true)) {
        capture_.stop();
        input_.stop(clock_());
    }
    working_.reset();
    const bool kept = display_ && display_->keep(false), waking = display_ && !display_->idle();
    close_peer();
    const bool late = clock_() - finishing_at_ >= settle_us;
    const bool idle = capture_.given_back(0) && !owes_account_;
    const bool nobody = !attachment_.peer || attachment_.peer->failed(); // The one who would give it back is gone.
    if (!late && !(idle && !kept && !waking && (peer_done_ || nobody))) return;
    if (ordinary_) {
        // Stop can be pressed until the very end. So the panel goes last, and its last word comes before ours.
        attachment_.panel->close();
        if (!late && !attachment_.panel->now().closed) return;
        take_panel();
    }
    if (used_) SecureZeroMemory(attachment_.memory.data(), used_); // Also when nobody gave it back. The peer has no business in it any more.
    if (asked_to_finish_ && !late && panel_settled() && !published_ && !owes_account_ && !kept && !waking) {
        agent_link::Message news;
        news.op = agent_link::Op::finished;
        agent_.send(news);
    }
    over_ = true;
}

bool ConsoleHelper::capture_rests() {
    if (over_) return true;
    if (working_) return false;
    return finishing_ ? capture_.given_back(0) : !owes_account_ || (capture_.given_back(0) && capture_.page_forgotten());
}

std::uint64_t ConsoleHelper::next_wake() {
    const auto now = clock_();
    if (working_ || owes_account_ || finishing_ || input_.busy()) return now + 2'000;
    auto wake = now + pace_us;
    if (ask_) wake = std::min(wake, asked_at_ + patience_us);
    // Only the sign-in page is looked at without being asked. Everything else waits for an event.
    if (allowed() && latest_->facts.desktop == Desktop::winlogon) wake = std::min(wake, began_at_ + pace_us + (permit_->revision == began_revision_ ? renewal_us : 0));
    if (permit_) wake = std::min(wake, limit());
    if (keep_until_) wake = std::min(wake, keep_until_);
    if (display_ && !display_->idle()) wake = std::min(wake, now + 2'000);
    return std::max(wake, now + 1'000); // Whatever was due now has just been done.
}

} // namespace frontera::secure_console
