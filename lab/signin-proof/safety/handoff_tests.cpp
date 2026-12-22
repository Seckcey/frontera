// Tests for the two parts of the helper: the protected one for the lock curtain and the sign-in page, and the ordinary one for the
// open desktop with its Stop panel. Windows and the panel are played, and all pictures are made up. Both links are the real
// records in the real order.

#include "../../../native/staff_shared_helper.hpp"

#include <atomic>
#include <deque>
#include <iostream>
#include <stdexcept>

using namespace frontera;
using namespace frontera::secure_console;
using AgentMessage = agent_link::Message;
using AgentOp = agent_link::Op;
using SlotMessage = peer_link::Message;
using staff_console::ScreenKind;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

const LinkId agent_id{1}, peer_id{2};
constexpr std::uint32_t width = 64, height = 48, helper_number = 5, session = 2;

struct Stage {
    std::atomic<Desktop> front{Desktop::standard};
    std::atomic<int> copies{0};
    std::function<void()> in_copy = [] {};
};

class Screen final : public ScreenSource {
public:
    explicit Screen(std::shared_ptr<Stage> stage) : stage_(std::move(stage)) {}
    bool enter(const CaptureRef& ref) override { return ref.desktop == stage_->front; }
    bool steady() override { return true; }
    std::function<bool()> unbroken() override { return [] { return true; }; }
    bool copy(const LayoutIdentity& layout, Picture& into) override {
        ++stage_->copies;
        if (!into.reserve(layout.width, layout.height)) return false;
        std::fill(into.pixels().begin(), into.pixels().end(), std::uint8_t{77});
        stage_->in_copy();
        return true;
    }
    std::optional<FocusShape> focus(const LayoutIdentity&) override { return FocusShape{7, {42}, 50004, true, true, {10, 10, 30, 20}}; }

private:
    std::shared_ptr<Stage> stage_;
};

// The panel's thread, played. Its word can change at any moment and from any thread.
class PlayedPanel final : public PanelPort {
public:
    PanelEvidence now() const override {
        const std::scoped_lock held(lock_);
        auto copy = evidence_;
        if (during_read) during_read(copy);
        return copy;
    }
    std::function<void(PanelEvidence&)> during_read;
    std::uint64_t interruptions() const noexcept override { return interruptions_; }
    bool deciding = false;
    bool deciding_step() const noexcept override { return deciding; }
    void close() override {
        if (at_close) at_close();
        if (!hangs) { const std::scoped_lock held(lock_); evidence_.closed = true; }
    }
    bool hangs = false;
    std::function<void()> at_close; // Somebody is faster than the end.
    void beat(std::uint64_t at) { const std::scoped_lock held(lock_); evidence_.beat = at; }
    void move(std::uint32_t position) { const std::scoped_lock held(lock_); evidence_.position = position; }
    std::function<bool()> control; // What the real one asks before every proof, and then shows.
    void prove(std::uint64_t at) { const bool says = control && control(); const std::scoped_lock held(lock_); evidence_.control = says; evidence_.state = PanelState::visible; evidence_.at = evidence_.beat = at; evidence_.quiet = interruptions_; ++evidence_.sequence; }
    void doubt() { ++interruptions_; const std::scoped_lock held(lock_); if (evidence_.state == PanelState::visible) ++evidence_.breaks; evidence_.state = PanelState::starting; }
    void lose(PanelLoss why) { ++interruptions_; const std::scoped_lock held(lock_); if (evidence_.state == PanelState::visible) ++evidence_.breaks; evidence_.state = PanelState::lost; evidence_.loss = why; }

private:
    mutable std::mutex lock_;
    std::atomic<std::uint64_t> interruptions_{0};
    PanelEvidence evidence_{PanelState::starting, PanelLoss::none, 0, 0, 0, 0};
};

struct Display final : DisplayPort {
    struct Seen { int wakes = 0; bool on = false; };
    std::shared_ptr<Seen> seen;
    explicit Display(std::shared_ptr<Seen> it) : seen(std::move(it)) {}
    bool begin_wake(const WakeFor&, std::function<bool()>) override { ++seen->wakes; return true; }
    std::optional<agent_link::Wake> finished() override { return std::nullopt; }
    bool idle() const override { return true; }
    bool keep(bool on) override { return seen->on = on; }
};

template <class M> struct End final : LinkPort<M> {
    std::deque<std::vector<std::uint8_t>>*from = nullptr, *to = nullptr;
    std::uint32_t sent = 0, received = 0;
    bool cut = false;
    std::optional<M> next() override {
        if (from->empty()) return std::nullopt;
        const auto bytes = from->front();
        from->pop_front();
        std::optional<M> message;
        if constexpr (std::is_same_v<M, AgentMessage>) message = agent_link::decode(bytes, agent_id, ++received);
        else message = peer_link::decode(bytes, peer_id, ++received);
        check(message.has_value(), "only valid records arrive");
        return message;
    }
    bool send(const M& message) override {
        if (cut) return false;
        const auto bytes = [&] {
            if constexpr (std::is_same_v<M, AgentMessage>) return agent_link::encode(message, agent_id, ++sent);
            else return peer_link::encode(message, peer_id, ++sent);
        }();
        check(bytes.has_value(), "only valid records are said: " + std::to_string(static_cast<int>(message.op)));
        to->emplace_back(bytes->begin(), bytes->end());
        return true;
    }
    bool failed() const override { return cut; }
};

// A keyboard that only notes what arrives. Shift and the digits are all that these tests need.
struct Noted { std::mutex lock; std::string all; std::string read() { const std::scoped_lock held(lock); return all; } };
struct Desk final : InputDesk {
    struct Keys final : Keyboard {
        std::optional<Place> find(wchar_t digit) const override { return Place{static_cast<std::uint16_t>(digit), false, false}; }
        std::uint16_t scan(std::uint16_t key) const override { return key; }
        std::optional<wchar_t> gives(std::uint16_t key, std::uint16_t, bool) const override { return static_cast<wchar_t>(key); }
    };
    std::shared_ptr<Noted> noted;
    explicit Desk(std::shared_ptr<Noted> on) : noted(std::move(on)) {}
    bool enter(Desktop) override { return true; }
    bool settled(const InputPermit&) override { return true; }
    std::unique_ptr<Keyboard> keyboard() override { return std::make_unique<Keys>(); }
    bool reachable(bool) override { return true; }
    bool modifiers_down(bool) override { return false; }
    bool is_down(const Stroke&) override { return false; }
    std::optional<Pixel> cursor() override { return Pixel{}; }
    std::size_t send(std::span<const Stroke> strokes) override {
        const std::scoped_lock held(noted->lock);
        for (const auto& stroke : strokes) noted->all += (stroke.up ? "-" : "+") + std::to_string(stroke.code) + " ";
        return strokes.size();
    }
};

// One that types nothing and says what the test wants.
struct Told final : ConsoleInput {
    InputAccount said;
    std::function<std::optional<std::uint64_t>()> proof;
    void permit(const InputPermit& permit) override { proof = permit.panel_proof; }
    void published(const InputPicture&) override {}
    bool painted(const SignedAck&) override { return false; }
    bool dispatch(const InputDispatch&) override { return false; }
    void withdraw() override {}
    void suspend() override {}
    void resume() override {}
    void fence(const InputFence&) override {}
    std::optional<InputResult> completed() override { return std::nullopt; }
    InputAccount account() const override { return said; }
    void stop() override {}
};

struct World {
    std::shared_ptr<Stage> stage = std::make_shared<Stage>();
    std::shared_ptr<PlayedPanel> panel = std::make_shared<PlayedPanel>();
    std::shared_ptr<Display::Seen> display = std::make_shared<Display::Seen>();
    std::shared_ptr<std::atomic<std::uint64_t>> now = std::make_shared<std::atomic<std::uint64_t>>(10'000'000);
    std::deque<std::vector<std::uint8_t>> agent_out, agent_in, peer_out, peer_in;
    End<AgentMessage> helper_end, agent;
    std::vector<std::uint8_t> memory = std::vector<std::uint8_t>(slot_header_bytes + width * height * 4);
    std::unique_ptr<ConsoleHelper> helper;
    std::unique_ptr<staff_peer::SharedHelper> peer;
    bool ordinary = true, gives_panel = true, beating = true, proving = true, looking = true, permitting = true;
    bool types = false; // The technician may type as well.
    bool signs_in = false; // A protected helper, on the sign-in page.
    std::function<bool()> control; // As the panel gets it.
    std::uint64_t revision = 0, look = 0;
    staff_console::Stamp stamp{1, 1};
    std::vector<AgentMessage> heard;
    LinkId shown{}; // The number of the picture that came last.

    explicit World(bool is_ordinary = true, bool with_panel = true, std::unique_ptr<ConsoleInput> input = nullptr, std::uint32_t position = 0) : ordinary(is_ordinary), gives_panel(with_panel) {
        helper_end.from = agent.to = &agent_out;
        helper_end.to = agent.from = &agent_in;
        helper = std::make_unique<ConsoleHelper>(helper_end, [this, position](const AgentMessage& open, std::function<bool()> asks) {
            control = panel->control = std::move(asks);
            ConsoleHelper::Attachment made;
            check(open.session == session, "Open names the session");
            check(open.panel_position == position, "Open round trips the requested position, including unset");
            auto end = std::make_unique<End<SlotMessage>>();
            end->from = &peer_out;
            end->to = &peer_in;
            made.peer = std::move(end);
            made.memory = memory;
            made.cancelled = made.input_cancelled = [] { return false; };
            if (gives_panel) made.panel = panel;
            return made;
        }, std::make_unique<Screen>(stage), [now = now] { return now->load(); }, std::make_unique<Display>(display), std::move(input));
        auto end = std::make_unique<End<SlotMessage>>();
        end->from = &peer_in;
        end->to = &peer_out;
        peer = std::make_unique<staff_peer::SharedHelper>(std::move(end), memory);
        auto open = message(AgentOp::open);
        open.helper = helper_number;
        open.peer_link = peer_id;
        open.section = 1;
        open.section_bytes = static_cast<std::uint32_t>(memory.size());
        open.channel = 2;
        open.cancel = 3;
        open.input_cancel = 4;
        open.role = ordinary ? agent_link::Role::ordinary : agent_link::Role::secure;
        open.session = session;
        open.panel_position = position;
        agent.send(open);
        step();
    }
    static AgentMessage message(AgentOp op) { AgentMessage made; made.op = op; return made; }
    static LayoutIdentity layout() { return {1, 0, 1, L"monitor", 0, 0, width, height, 1, 96}; }
    void listen() { while (const auto got = agent.next()) heard.push_back(*got); }
    void step() { helper->step(); listen(); }
    void see() { helper->looked(SurfaceFacts{++look, 0, session, helper_number, stage->front, stage->front == Desktop::other ? std::nullopt : std::optional(layout()), false}, *now); }
    const AgentMessage* last(AgentOp op) const { for (auto it = heard.rbegin(); it != heard.rend(); ++it) if (it->op == op) return &*it; return nullptr; }
    int count(AgentOp op) const { return static_cast<int>(std::count_if(heard.begin(), heard.end(), [&](const auto& it) { return it.op == op; })); }
    AgentMessage permission(ScreenKind kind = ScreenKind::ordinary) {
        auto made = message(AgentOp::permit);
        const auto* seen = last(AgentOp::look);
        made.revision = ++revision;
        made.look = seen->look;
        made.at = *now + 250'000;
        made.stamp = stamp;
        made.layout = 1;
        made.kind = kind;
        if (signs_in) { // A page is only compared until it has a name.
            const auto* compared = last(AgentOp::page);
            made.context = 1;
            made.page_revision = compared ? compared->page_revision : 0;
            if (!made.page_revision) made.stamp = {};
        }
        if (types && made.stamp.mapping) {
            made.control = true;
            made.manifest.fill(1);
            made.viewer.fill(2);
        }
        return made;
    }
    // What the viewer has signed about the picture that came last. Who signed is not the question here.
    std::vector<std::uint8_t> proof(staff_console::Op op, const std::string& text = {}, std::uint32_t event = 0) const {
        staff_console::Message made;
        made.op = op;
        made.generation = stamp.generation;
        made.mapping = stamp.mapping;
        made.frame[7] = 1;
        std::copy(shown.begin(), shown.end(), made.frame.begin() + 8);
        made.input_sequence = event;
        made.body.assign(text.begin(), text.end());
        const auto inner = staff_console::encode(made, staff_console::Direction::viewer_to_host);
        check(inner.has_value(), "a record that a viewer could write");
        std::vector<std::uint8_t> all(staff_console::proof_magic.begin(), staff_console::proof_magic.end());
        all.resize(all.size() + 4); // Painted just now.
        all.insert(all.end(), inner->begin(), inner->end());
        all.resize(all.size() + staff_console::signature_bytes, 1);
        return all;
    }
    void revoke() { auto made = message(AgentOp::revoke); made.revision = ++revision; agent.send(made); }
    // Ten milliseconds for everybody. The capture has a thread of its own, so it gets a real moment as well.
    void turn() {
        *now += 10'000;
        if (beating) panel->beat(*now);
        if (*now % 100'000 == 0) {
            if (proving) panel->prove(*now);
            if (looking) see();
            step();
            const auto* seen = last(AgentOp::look);
            if (permitting && seen && (signs_in || seen->panel == agent_link::Panel::visible)) agent.send(permission(signs_in ? ScreenKind::sign_in : ScreenKind::ordinary));
        }
        step();
        Sleep(1);
    }
    bool until(auto&& reached, int turns = 100) { for (int at = 0; at < turns; ++at) { if (reached()) return true; turn(); } return reached(); }
    void run(std::uint64_t time) { for (const auto end = *now + time; *now < end;) turn(); }
    CaptureAsk wanted() { return {stamp, ++number, signs_in ? 1u : 0u, 1, width, height, stage->front, signs_in}; }
    std::uint32_t number = 0;
    // One picture, or none.
    bool picture(int turns = 100) {
        if (!look && looking) run(200'000); // The first look is a change, and that answers every question with nothing.
        check(peer->begin(wanted()), "the peer may ask");
        std::optional<staff_peer::CaptureAnswer> answer;
        check(until([&] { if (!answer) answer = peer->finished(); return answer.has_value(); }, turns), "every question has an answer");
        const bool there = static_cast<bool>(answer->picture);
        shown = answer->nonce;
        answer.reset();
        until([&] { return peer->given_back(); }, 20);
        return there;
    }
    bool empty() const { return std::all_of(memory.begin(), memory.end(), [](auto byte) { return !byte; }); }
};

void parts() {
    {
        auto input = std::make_unique<Told>();
        const auto told = input.get();
        World it(true, true, std::move(input));
        it.types = true;
        it.run(300'000);
        check(told->proof && told->proof().has_value(), "an ordinary typing permit");
        it.panel->during_read = [&](PanelEvidence& panel) { panel.at = ++*it.now; };
        check(told->proof().has_value(), "a fresh proof published while taking the snapshot is not in the future");
        it.panel->during_read = [&](PanelEvidence& panel) { panel.at = *it.now; *it.now += panel_fresh_us; };
        check(!told->proof(), "waiting for the panel counts against freshness");
        it.panel->during_read = {};
    }
    for (const auto position : {0u, 1u, 1'000'001u, 3'000'001u}) {
        World it(true, true, nullptr, position);
        it.panel->move(2'250'001);
        it.panel->prove(*it.now);
        it.see();
        it.helper->step();
        check(!it.agent_in.empty(), "a moved panel is reported");
        const auto bytes = it.agent_in.front();
        it.listen();
        const auto* look = it.last(AgentOp::look);
        check(look && look->panel == agent_link::Panel::visible && look->panel_position == (position ? 2'250'001u : 0u),
              "a position is returned only when Open requested it");
        auto legacy = *look;
        legacy.panel_position = 0;
        const auto old = agent_link::encode(legacy, agent_id, 2);
        check(old && (position ? bytes.size() == old->size() + 4 : std::equal(bytes.begin(), bytes.end(), old->begin(), old->end())),
              "a legacy Agent reads every byte through Keys with no trailing word");
    }
    {
        World it;
        check(it.count(AgentOp::ready) == 1, "an ordinary helper with its panel is ready");
        check(it.picture() && it.empty(), "and shows the open desktop");
        const auto look = *it.last(AgentOp::look);
        check(look.panel == agent_link::Panel::visible && look.panel_sequence && look.panel_at, "the Agent hears about the panel with every look");
        auto placed = look;
        placed.panel_position = 2'250'001;
        const auto moved = agent_link::encode(placed, agent_id, 1);
        check(moved && agent_link::decode(*moved, agent_id, 1) == placed, "an ordinary tab can name a position");
        placed.panel_position = 3'000'002;
        check(!agent_link::encode(placed, agent_id, 1), "nothing past the bottom of the work area");
        placed.panel_position = 1;
        placed.panel = agent_link::Panel::none;
        placed.panel_sequence = placed.panel_at = 0;
        check(!agent_link::encode(placed, agent_id, 1), "no position for a protected helper");
        check(it.until([&] { return it.last(AgentOp::look)->panel_sequence > look.panel_sequence + 2; }), "again and again");
    }
    for (const bool ordinary : {true, false}) {
        World it(ordinary, !ordinary);
        check(!it.count(AgentOp::ready) && !it.helper->started(), ordinary ? "without a panel there is no ordinary helper" : "a protected helper never has one");
        it.run(50'000);
        check(it.stage->copies == 0, "and nothing is looked at");
    }
    for (const auto kind : {ScreenKind::locked, ScreenKind::sign_in, ScreenKind::unknown}) {
        World it;
        it.permitting = false;
        it.run(200'000);
        auto leave = it.permission(kind);
        if (kind == ScreenKind::unknown) leave.stamp = {};
        it.agent.send(leave);
        check(!it.picture() && it.stage->copies == 0, "an ordinary helper never looks at anything else");
    }
    {
        World it(false, false);
        it.permitting = false;
        it.run(200'000);
        it.agent.send(it.permission(ScreenKind::ordinary));
        check(!it.picture() && it.stage->copies == 0, "a protected one never at an open desktop");
        check(it.last(AgentOp::look)->panel == agent_link::Panel::none && !it.last(AgentOp::look)->panel_sequence, "and it says nothing about a panel");
        it.agent.send(it.permission(ScreenKind::locked));
        check(it.picture(), "the lock curtain is on the same desktop, and that one is its part");
    }
    {
        World it;
        it.run(200'000);
        auto wake = World::message(AgentOp::wake);
        wake.revision = ++it.revision;
        wake.look = it.last(AgentOp::look)->look;
        wake.at = *it.now + 200'000;
        wake.session = session;
        it.agent.send(wake);
        auto keep = World::message(AgentOp::keep);
        keep.revision = ++it.revision;
        keep.on = true;
        keep.at = *it.now + 200'000;
        it.agent.send(keep);
        it.run(50'000);
        check(!it.display->wakes && !it.display->on, "nobody's open desktop is woken or kept awake");
    }
}

// The panel is proven, and then it is not.
void proofs() {
    {
        World it;
        it.run(300'000);
        const auto copies = it.stage->copies.load();
        it.panel->deciding = true;
        check(it.peer->begin(it.wanted()), "asked during a viewer step");
        it.run(80'000);
        check(it.stage->copies == copies && !it.peer->finished(), "no new capture until the move has been decided");
        it.panel->deciding = false;
        check(it.until([&] { return it.stage->copies > copies; }), "a declined move allows the follow-up picture");
    }
    {
        World it;
        it.proving = false;
        it.run(600'000);
        check(it.last(AgentOp::look)->panel == agent_link::Panel::starting && it.last(AgentOp::look)->panel_sequence == 0, "a panel that was never proven is named so");
        it.permitting = false;
        it.agent.send(it.permission());
        check(!it.picture() && !it.stage->copies, "leave is worth nothing before it is proven");
        it.proving = it.permitting = true;
        check(it.picture(), "then it begins");
    }
    { // To the microsecond.
        World it;
        it.run(300'000);
        it.proving = it.looking = it.permitting = false;
        it.panel->prove(*it.now);
        const auto proven_at = it.now->load();
        it.see();
        it.step();
        auto leave = it.permission();
        leave.at = *it.now + 900'000;
        it.agent.send(leave);
        it.step();
        *it.now = proven_at + 240'000;
        it.see(); // A newer look does not make the proof any younger.
        it.step();
        *it.now = proven_at + 249'999;
        const auto copies = it.stage->copies.load();
        check(it.peer->begin(it.wanted()), "asked");
        for (int at = 0; at < 10; ++at) { it.helper->step(); Sleep(1); }
        check(it.stage->copies == copies + 1, "a proof lasts for a quarter of a second");
        *it.now = proven_at + 250'000;
        const auto answer = it.peer->finished();
        check(!answer || !answer->picture || answer->until <= static_cast<double>(proven_at + 250'000) / 1'000, "a picture that began with it ends with it");
        it.helper->step();
        check(it.stage->copies == copies + 1, "and nothing begins after that");
    }
    { // Away for a moment. Leave from before does not count, also when it arrives late.
        World it;
        check(it.picture(), "shown");
        it.permitting = it.proving = it.looking = false;
        const auto late = it.permission();
        it.panel->doubt();
        it.panel->prove(*it.now);
        it.agent.send(late);
        const auto copies = it.stage->copies.load();
        check(!it.picture() && it.stage->copies == copies, "leave that was given before a break never opens it again");
        it.proving = it.looking = it.permitting = true;
        check(it.picture(), "new leave for a new proof does");
        check(!it.count(AgentOp::panel_end), "and nothing has ended");
    }
    { // In the middle of a picture.
        for (const bool stop : {false, true}) {
            World it;
            it.run(300'000);
            it.stage->in_copy = [&] { if (stop) it.panel->lose(PanelLoss::stop); else it.panel->doubt(); };
            it.proving = false;
            it.panel->prove(*it.now);
            check(!it.picture() && it.empty() && it.stage->copies > 0, stop ? "Stop in the middle of a picture: nobody gets it" : "and neither after a doubt in the middle of one");
        }
    }
    { // After the picture was taken, right before it would be given out. Nobody has told the helper's own thread yet.
        World it;
        it.run(300'000);
        it.proving = it.looking = it.permitting = false;
        it.panel->prove(*it.now);
        it.see();
        it.step();
        it.agent.send(it.permission());
        check(it.peer->begin(it.wanted()), "asked");
        it.helper->step();
        Sleep(20);
        it.panel->doubt();
        it.helper->step();
        std::optional<staff_peer::CaptureAnswer> answer;
        it.until([&] { if (!answer) answer = it.peer->finished(); return answer.has_value(); }, 80);
        check(answer && !answer->picture && it.empty(), "a finished picture is not given out without the panel");
    }
}

void ends() {
    for (const auto why : {PanelLoss::stop, PanelLoss::closed, PanelLoss::covered, PanelLoss::structure, PanelLoss::destroyed}) {
        World it;
        check(it.picture(), "shown");
        it.proving = false;
        it.panel->lose(why);
        it.step();
        const auto* end = it.last(AgentOp::panel_end);
        check(end && end->panel_end == static_cast<agent_link::PanelEnd>(why) && end->helper == helper_number && end->look == it.last(AgentOp::look)->look && end->at == *it.now, "the Agent hears at once why it ended");
        const auto copies = it.stage->copies.load();
        it.permitting = false;
        it.run(100'000);
        check(it.last(AgentOp::look)->panel == agent_link::Panel::lost, "every look says so as well");
        it.agent.send(it.permission());
        check(!it.picture() && it.stage->copies == copies, "and no leave opens it again");
        check(it.count(AgentOp::panel_end) == 1, "it is said once");
        it.revoke();
        it.run(100'000);
        const auto* account = it.last(AgentOp::account);
        check(account && account->work_settled && account->inputs_released && account->private_wiped && account->shared_returned && account->publication == 1, "the account is as complete as after any other end");
    }
    { // Lost without ever having been there.
        World it;
        it.proving = false;
        it.panel->lose(PanelLoss::structure);
        it.run(200'000);
        check(it.count(AgentOp::panel_end) == 1 && it.last(AgentOp::panel_end)->panel_end == agent_link::PanelEnd::broken && it.last(AgentOp::look)->panel != agent_link::Panel::visible, "one that could not be made ends it too");
    }
    { // The panel's thread hangs.
        World it;
        check(it.picture(), "shown");
        it.proving = false;
        it.panel->prove(*it.now);
        const auto last = it.now->load();
        const auto quiet = [&](std::uint64_t until) { // Nobody beats.
            while (*it.now < until) { *it.now += 10'000; if (*it.now % 100'000 == 0) { it.see(); it.step(); if (it.last(AgentOp::look)->panel == agent_link::Panel::visible) it.agent.send(it.permission()); } it.step(); Sleep(0); }
        };
        quiet(last + 260'000);
        const auto copies = it.stage->copies.load();
        check(it.peer->begin(it.wanted()), "asked");
        quiet(last + 1'900'000);
        auto answer = it.peer->finished();
        check(answer && !answer->picture && it.stage->copies == copies && !it.count(AgentOp::panel_end), "after a quarter of a second nothing is shown, and it may still come back");
        quiet(last + 2'010'000);
        check(it.count(AgentOp::panel_end) == 1 && it.last(AgentOp::panel_end)->panel_end == agent_link::PanelEnd::hung, "after two seconds it is over");
        it.proving = true; // It only hung, and goes on as if nothing had happened.
        ++it.stamp.generation;
        ++it.stamp.mapping;
        it.run(300'000);
        check(!it.picture() && it.stage->copies == copies && it.count(AgentOp::panel_end) == 1, "and it stays over");
    }
    { // Somebody presses Stop in the same moment in which the Agent takes everything back or ends the helper.
        for (const bool finish : {false, true}) {
            World it;
            check(it.picture(), "shown");
            it.permitting = it.proving = false;
            it.revoke();
            if (finish) it.agent.send(World::message(AgentOp::finish));
            it.panel->lose(PanelLoss::stop);
            it.step();
            check(it.count(AgentOp::panel_end) == 1 && it.last(AgentOp::panel_end)->panel_end == agent_link::PanelEnd::stop, "Stop is heard all the same");
            if (finish) check(it.until([&] { it.peer->given_back(); return it.helper->over(); }, 150) && it.last(AgentOp::finished), "and the helper still ends in order");
        }
    }
    for (const auto why : {PanelLoss::stop, PanelLoss::closed}) { // Pressed at the very last moment, when everything else has already ended.
        World it;
        check(it.picture(), "shown");
        it.permitting = it.proving = false;
        it.revoke();
        it.agent.send(World::message(AgentOp::finish));
        it.panel->at_close = [&] { if (it.panel->now().state != PanelState::lost) it.panel->lose(why); };
        check(it.until([&] { it.peer->given_back(); return it.helper->over(); }, 150), "the helper ends");
        const auto place = [&](AgentOp op) { return std::find_if(it.heard.begin(), it.heard.end(), [&](const auto& m) { return m.op == op; }) - it.heard.begin(); };
        check(it.count(AgentOp::panel_end) == 1 && it.last(AgentOp::panel_end)->panel_end == static_cast<agent_link::PanelEnd>(why) && it.count(AgentOp::finished) == 1 && place(AgentOp::panel_end) < place(AgentOp::finished),
              "the panel's last word comes before the helper's");
    }
    // The PC is being locked, and the Agent has asked the helper to end. It acts on no reason but Stop by then. The first reason that it
    // hears is another one, and only after that the panel gets to a Stop that was already pressed.
    for (const auto first : {PanelLoss::silent, PanelLoss::covered, PanelLoss::structure})
        for (const auto then : {PanelLoss::stop, PanelLoss::closed, PanelLoss::none}) {
            World it;
            check(it.picture(), "shown");
            it.permitting = it.proving = false;
            it.panel->hangs = true;
            it.panel->doubt();
            it.revoke();
            it.agent.send(World::message(AgentOp::finish));
            if (first == PanelLoss::silent) it.beating = false; else it.panel->lose(first);
            const auto turn = [&] { it.peer->given_back(); return it.count(AgentOp::panel_end) == 1; };
            check(it.until(turn, 220) && it.last(AgentOp::panel_end)->panel_end == static_cast<agent_link::PanelEnd>(first) && !it.helper->over(), "the Agent hears the first reason");
            it.beating = true; // It goes on, in time for the end.
            it.panel->hangs = false;
            if (then != PanelLoss::none) it.panel->lose(then);
            check(it.until([&] { it.peer->given_back(); return it.helper->over(); }, 10), "the helper ends in time");
            const bool settled = first != PanelLoss::silent && then == PanelLoss::none;
            check(it.count(AgentOp::finished) == (settled ? 1 : 0) && it.count(AgentOp::panel_end) == 1,
                  settled ? "a panel that only went with its desktop leaves nothing open" : "a Stop that was not told, or a panel that hung, is never a complete end");
        }
    { // A panel that cannot be taken down. Nobody can say whether somebody has pressed Stop there.
        World it;
        check(it.picture(), "shown");
        it.permitting = it.proving = false;
        it.panel->hangs = true;
        it.revoke();
        it.agent.send(World::message(AgentOp::finish));
        check(it.until([&] { it.peer->given_back(); return it.helper->over(); }, 300) && !it.count(AgentOp::finished), "so the helper never calls its end complete");
    }
    { // The task bar moves between two looks. The panel is away and back before anybody looks again.
        World it;
        it.run(300'000);
        for (int round = 0; round < 3; ++round) {
            check(it.last(AgentOp::look)->panel == agent_link::Panel::visible, "proven");
            it.panel->doubt();
            it.panel->prove(*it.now);
            it.see();
            it.step();
            check(it.last(AgentOp::look)->panel == agent_link::Panel::starting && it.last(AgentOp::look)->panel_sequence, "the Agent hears of it, although the panel is proven again");
            *it.now += 1'000;
            it.panel->prove(*it.now);
            it.see();
            it.step();
            check(it.last(AgentOp::look)->panel == agent_link::Panel::visible, "and of the next proof as a new one");
        }
        check(!it.count(AgentOp::panel_end), "nothing has ended");
    }
    { // The desktop goes away because the PC is locked or Windows asks for an approval.
        World it;
        check(it.picture(), "shown");
        it.proving = false;
        it.panel->doubt();
        it.stage->front = Desktop::other;
        it.see();
        it.step();
        it.permitting = false;
        it.run(300'000);
        check(!it.count(AgentOp::panel_end) && it.last(AgentOp::look)->panel == agent_link::Panel::starting && it.last(AgentOp::look)->desktop == Desktop::other, "that is nobody's Stop");
        it.stage->front = Desktop::standard;
        it.proving = it.permitting = true;
        ++it.stamp.generation;
        ++it.stamp.mapping;
        it.run(200'000);
        check(it.picture(), "and it goes on once the desktop and the panel are back");
    }
}

// Something covers the Stop tab, and later it does not any more. Nobody may see or type meanwhile, and nothing has ended.
void covered() {
    const auto noted = std::make_shared<Noted>();
    const auto now = std::make_shared<std::shared_ptr<std::atomic<std::uint64_t>>>(); // The clock belongs to the world, which is made together with its input.
    World it(true, true, console_input([noted] { return std::make_unique<Desk>(noted); }, [] { return std::unique_ptr<FocusSource>(); }, [now] { return *now ? (*now)->load() : 0; },
                                       [](const auto&, auto, const auto&) { return true; }));
    *now = it.now;
    it.types = true;
    std::uint32_t dispatched = 0;
    for (int round = 1; round <= 3; ++round) {
        check(it.picture(), "shown");
        check(it.peer->painted(it.stamp, it.proof(staff_console::Op::ack)) && it.peer->dispatch(it.stamp, ++dispatched, *it.now + 200'000, it.proof(staff_console::Op::input, "{\"type\":\"key\",\"key\":\"Shift\",\"vk\":16,\"down\":true}", 1)), "the technician holds a key");
        std::optional<staff_peer::InputAnswer> answer;
        check(it.until([&] { if (!answer) answer = it.peer->answered(); return answer.has_value(); }) && answer->delivery == staff_console::Delivery::delivered, "which is down");
        std::string typed;
        for (int at = 1; at < round; ++at) typed += "+16 -16 ";
        check(noted->read() == typed + "+16 ", "and stays down: " + noted->read());

        it.proving = false;
        it.panel->doubt();
        it.step();
        check(it.until([&] { return noted->read() == typed + "+16 -16 "; }, 20), "it is let go as soon as the tab is covered: " + noted->read());
        check(it.until([&] { return it.peer->input_closed(); }, 20), "and the peer hears that this screen gets no more events");
        const auto copies = it.stage->copies.load();
        check(!it.picture() && it.stage->copies == copies, "nobody sees anything either");
        it.revoke(); // The Agent takes it back as well, and asks what is left.
        check(it.until([&] { const auto* account = it.last(AgentOp::account); return account && account->revision == it.revision; }, 20), "the account is there at once");
        const auto* account = it.last(AgentOp::account);
        check(account->work_settled && account->inputs_released && !account->delivery_doubted && !account->held && account->started == dispatched && account->ended == dispatched, "and complete");
        it.run(3'000'000);
        check(!it.count(AgentOp::panel_end) && !it.helper->over() && it.last(AgentOp::look)->panel == agent_link::Panel::starting && it.last(AgentOp::look)->panel_sequence, "nothing has ended, however long that takes");
        check(it.peer->input_settled() && !it.peer->input_lost(), "and no key is missing");
        ++it.stamp.generation; // The Agent begins with a new screen, once the tab is there again.
        ++it.stamp.mapping;
        it.proving = true;
        it.run(200'000);
    }
    it.proving = false;
    it.panel->doubt();
    it.panel->lose(PanelLoss::covered); // It stays covered for too long. That is the panel's own word.
    it.step();
    check(it.count(AgentOp::panel_end) == 1 && it.last(AgentOp::panel_end)->panel_end == agent_link::PanelEnd::covered, "only then the desktop's part is over");
}

// The peer's end alone. The test says what the helper says, word by word.
struct RawLink {
    std::deque<std::vector<std::uint8_t>> to_peer, to_helper;
    std::vector<std::uint8_t> memory = std::vector<std::uint8_t>(slot_header_bytes);
    End<SlotMessage> helper;
    End<SlotMessage>* end = nullptr;
    std::unique_ptr<staff_peer::SharedHelper> peer;
    staff_console::Stamp stamp{4, 2};

    RawLink() {
        helper.from = &to_helper;
        helper.to = &to_peer;
        auto made = std::make_unique<End<SlotMessage>>();
        made->from = &to_peer;
        made->to = &to_helper;
        end = made.get();
        peer = std::make_unique<staff_peer::SharedHelper>(std::move(made), memory);
    }
    void say(peer_link::Op op, bool released = true, std::uint32_t dispatch = 0) {
        SlotMessage message;
        message.op = op;
        message.stamp = stamp;
        message.dispatch = dispatch;
        if (op == peer_link::Op::result) message.outcome = InputOutcome::delivered;
        else message.work_settled = message.inputs_released = released;
        helper.send(message);
    }
};

// The helper closes a screen and settles it before anybody here has looked again. Both words still count.
void closed_and_settled_between_two_looks() {
    RawLink it;
    auto& peer = *it.peer;
    it.say(peer_link::Op::input_closed);
    check(peer.given_back(), "somebody asks for something else, and that reads the link"); // As every step of an attempt does.
    const auto fence = it.helper.next();
    check(fence && fence->op == peer_link::Op::fence && fence->stamp == it.stamp, "the helper hears at once that nothing more comes");
    it.say(peer_link::Op::released);
    check(peer.given_back() && peer.input_settled() && !peer.input_lost() && peer.input_released() == true, "everything of that screen came back");
    check(!peer.spent(), "more could come");
    const auto closed = peer.closed_screen();
    check(closed == it.stamp && !peer.closed_screen(), "and that it was closed is still told, once");
    it.say(peer_link::Op::input_closed);
    it.end->cut = true;
    check(peer.spent() && peer.closed_screen() == it.stamp, "what had arrived before the link broke is still heard");
}

// The last result and everything behind it come just after somebody has asked for answers in vain. Whatever is asked next, nothing is
// settled, lost or closed before that result was taken.
void words_in_order() {
    const std::vector<std::pair<const char*, std::function<void(staff_peer::SharedHelper&)>>> questions{
        {"settled", [](auto& peer) { check(!peer.input_settled(), "not settled yet"); }}, {"lost", [](auto& peer) { check(!peer.input_lost(), "not lost yet"); }},
        {"released", [](auto& peer) { check(!peer.input_released(), "no account yet"); }}, {"closed", [](auto& peer) { check(!peer.closed_screen(), "not closed yet"); }},
        {"let go", [](auto& peer) { check(!peer.let_go(), "nothing let go of yet"); }}, {"given back", [](auto& peer) { check(peer.given_back(), "the memory is another matter"); }},
        {"a picture", [](auto& peer) { check(!peer.finished(), "there is none"); }}, {"spent", [](auto& peer) { static_cast<void>(peer.spent()); }}};
    for (const auto& [first, ask] : questions) for (const bool released : {true, false}) for (const bool over : {true, false}) {
        RawLink it;
        auto& peer = *it.peer;
        check(!peer.answered(), "nothing has come yet");
        for (const std::uint32_t number : {7u, 8u}) it.say(peer_link::Op::result, true, number);
        it.say(peer_link::Op::suspended, released);
        it.say(peer_link::Op::input_closed);
        it.say(peer_link::Op::released, released);
        it.end->cut = over; // Its process has ended right after that.
        ask(peer);
        for (const std::uint32_t number : {7u, 8u}) {
            check(!peer.input_lost() && !peer.input_released() && !peer.closed_screen() && !peer.let_go(), std::string("nothing is known too early, asked first: ") + first);
            const auto answer = peer.answered();
            check(answer && answer->dispatch == number && answer->delivery == staff_console::Delivery::delivered, "one result after another");
        }
        check(!peer.answered() && peer.input_settled() && peer.input_lost() == !released && peer.input_released() == released && peer.closed_screen() == it.stamp, std::string("and then all of it, asked first: ") + first);
    }
}

// The line to the technician is silent. The helper lets go of everything, the screen stays, and typing goes on with the first picture
// that was begun after that.
void silent_line() {
    const auto noted = std::make_shared<Noted>();
    const auto now = std::make_shared<std::shared_ptr<std::atomic<std::uint64_t>>>();
    World it(true, true, console_input([noted] { return std::make_unique<Desk>(noted); }, [] { return std::unique_ptr<FocusSource>(); }, [now] { return *now ? (*now)->load() : 0; },
                                       [](const auto&, auto, const auto&) { return true; }));
    *now = it.now;
    it.types = true;
    std::uint32_t number = 0, event = 0;
    std::string typed;
    const auto press = [&](bool down) { // What becomes of one key.
        check(it.peer->dispatch(it.stamp, ++number, *it.now + 200'000, it.proof(staff_console::Op::input, std::string("{\"type\":\"key\",\"key\":\"Shift\",\"vk\":16,\"down\":") + (down ? "true}" : "false}"), ++event)), "an event goes to the helper, also in a silence");
        std::optional<staff_peer::InputAnswer> answer;
        check(it.until([&] { if (!answer) answer = it.peer->answered(); return answer.has_value(); }) && answer->dispatch == number, "and has its answer");
        return answer->delivery;
    };
    check(!it.peer->suspend() && !it.peer->let_go(), "before a picture was painted there is nothing to let go of");
    check(it.picture() && it.peer->painted(it.stamp, it.proof(staff_console::Op::ack)), "shown");
    for (int round = 0; round < 3; ++round) {
        check(press(true) == staff_console::Delivery::delivered, "a key is down");
        typed += "+16 ";
        check(noted->read() == typed && it.peer->suspend() && !it.peer->suspend(), "silent, said once");
        bool done = false;
        check(it.until([&] { return done = done || it.peer->let_go(); }, 30) && !it.peer->let_go(), "everything is let go of, and that is said once");
        typed += "-16 ";
        check(it.peer->input_released() == true, "its account is about everything until then");
        check(noted->read() == typed && !it.peer->input_closed() && !it.peer->input_lost() && !it.peer->input_settled(), "and the screen stays");
        check(press(false) == staff_console::Delivery::refused && press(true) == staff_console::Delivery::refused && noted->read() == typed, "what comes late is never typed");
        check(!it.peer->input_released(), "and about nothing that was sent after it");
        check(it.picture(), "pictures go on");
        check(press(true) == staff_console::Delivery::refused, "and do not bring it back by themselves");
        check(it.peer->painted(it.stamp, it.proof(staff_console::Op::ack)) && press(true) == staff_console::Delivery::delivered && press(false) == staff_console::Delivery::delivered, "one that was painted does, with the next number");
        typed += "+16 -16 ";
        check(noted->read() == typed, "and nothing was typed twice: " + noted->read());
    }
    check(press(true) == staff_console::Delivery::delivered && it.peer->suspend(), "silent once more");
    it.peer->leave_input(); // The screen changes before the helper has answered.
    check(it.until([&] { return it.peer->input_settled(); }, 50) && !it.peer->input_lost() && !it.peer->let_go() && !it.peer->suspend(), "then the word about the whole screen is enough");
    check(noted->read() == typed + "+16 -16 ", "and nothing is down");
}

// What the Stop tab says. It goes by what the Agent allows on this screen, and not by every moment without leave.
void words() {
    const auto noted = std::make_shared<Noted>();
    const auto now = std::make_shared<std::shared_ptr<std::atomic<std::uint64_t>>>();
    World it(true, true, console_input([noted] { return std::make_unique<Desk>(noted); }, [] { return std::unique_ptr<FocusSource>(); }, [now] { return *now ? (*now)->load() : 0; },
                                       [](const auto&, auto, const auto&) { return true; }));
    *now = it.now;
    const auto next = [&] { ++it.stamp.generation; ++it.stamp.mapping; it.proving = it.permitting = true; };
    const auto taken_back = [&] { it.permitting = false; it.revoke(); it.step(); };
    it.permitting = false;
    it.run(300'000);
    check(it.control && !it.control() && it.last(AgentOp::look)->panel == agent_link::Panel::visible, "before the Agent has said anything, the technician can only look");
    it.permitting = true;
    it.run(300'000);
    check(it.picture() && !it.control(), "also when the Agent lets him only look, as while an old key is still open");
    taken_back();
    check(!it.control(), "and afterwards");

    it.types = true;
    next();
    check(it.until([&] { return it.control(); }, 30), "control is said as soon as the Agent allows it");
    for (int round = 0; round < 3; ++round) { // Covered, or another screen. All of that is over in a moment.
        if (round % 2) { it.proving = false; it.panel->doubt(); }
        taken_back();
        bool same = true;
        for (const auto end = *it.now + 2'500'000; *it.now < end; it.turn()) same = same && it.control();
        check(same, "a short break changes no words");
        next();
        it.run(300'000);
        check(it.control() && it.picture(), "and then it goes on");
    }
    taken_back();
    const auto began = it.now->load();
    check(it.until([&] { return !it.control(); }, 400) && *it.now - began >= 2'990'000 && *it.now - began <= 3'050'000, "without leave it is looking only again, after three seconds");
    check(!it.until([&] { return it.control(); }, 100), "for as long as that lasts");
    next();
    it.run(300'000);
    check(it.control(), "control again");
    taken_back();
    it.types = false;
    next();
    it.permitting = false;
    it.see();
    it.step();
    it.panel->prove(*it.now);
    it.agent.send(it.permission());
    it.step();
    check(!it.control(), "and a screen that is only for looking says so at once");

    // Nobody types before whoever sits there can read it. The panel looks ten times a second, and leave can come in between.
    World strict(true, true, console_input([noted] { return std::make_unique<Desk>(noted); }, [] { return std::unique_ptr<FocusSource>(); }, [now] { return (*now)->load(); },
                                           [](const auto&, auto, const auto&) { return true; }));
    *now = strict.now;
    strict.types = true;
    const auto says = std::exchange(strict.panel->control, [] { return false; }); // It has not written it down yet.
    check(strict.picture() && strict.control(), "leave is there, and a picture is shown");
    std::uint32_t events = 0;
    const auto shift = [&] {
        ++events;
        check(strict.peer->painted(strict.stamp, strict.proof(staff_console::Op::ack)) && strict.peer->dispatch(strict.stamp, events, *strict.now + 200'000, strict.proof(staff_console::Op::input, "{\"type\":\"key\",\"key\":\"Shift\",\"vk\":16,\"down\":true}", events)), "a key comes");
        std::optional<staff_peer::InputAnswer> answer;
        check(strict.until([&] { if (!answer) answer = strict.peer->answered(); return answer.has_value(); }), "and has a result");
        return answer->delivery;
    };
    check(shift() == staff_console::Delivery::refused && noted->read().empty(), "nobody types while the tab says that he can only look");
    strict.panel->control = says;
    check(strict.until([&] { return strict.panel->now().control; }, 20), "the tab is proven with the new words");
    check(strict.picture() && shift() == staff_console::Delivery::delivered && noted->read() == "+16 ", "and as soon as it says that he has control, it works");
}

// Somebody takes leave back while Windows is asked what has the keyboard, before a digit or after it, and Windows does not come back.
// There is one account for that, and it comes at once.
void asked() {
    struct Slow final : FocusSource {
        struct Seen { std::atomic<int> mute{0}; std::atomic<bool> out{false}; HANDLE speak = CreateEventW(nullptr, TRUE, FALSE, nullptr); ~Seen() { CloseHandle(speak); } };
        std::shared_ptr<Seen> seen;
        explicit Slow(std::shared_ptr<Seen> on) : seen(std::move(on)) {}
        void wait(int which) const { if (seen->mute == which) { seen->mute = 0; seen->out = true; WaitForSingleObject(seen->speak, INFINITE); } }
        static FocusShape box() { return {7, {42}, 50004, true, true, {10, 10, 30, 20}}; }
        std::optional<FocusShape> read(Desktop, const LayoutIdentity&) override { wait(1); return box(); }
        FocusReading after(Desktop, const LayoutIdentity&) override { wait(2); return {box(), true, false}; }
    };
    for (const int which : {1, 2}) {
        const auto noted = std::make_shared<Noted>();
        const auto seen = std::make_shared<Slow::Seen>();
        const auto now = std::make_shared<std::shared_ptr<std::atomic<std::uint64_t>>>();
        World it(false, false, console_input([noted] { return std::make_unique<Desk>(noted); }, [seen] { return std::make_unique<Slow>(seen); }, [now] { return *now ? (*now)->load() : 0; },
                                             [](const auto&, auto, const auto&) { return true; }));
        *now = it.now;
        it.stage->front = Desktop::winlogon;
        it.signs_in = it.types = true;
        check(it.until([&] { return it.last(AgentOp::page) && it.last(AgentOp::page)->page_revision; }) && it.picture(), "the sign-in page is shown");
        seen->mute = which;
        check(it.peer->painted(it.stamp, it.proof(staff_console::Op::ack)) && it.peer->dispatch(it.stamp, 1, *it.now + 200'000, it.proof(staff_console::Op::input, "{\"type\":\"key\",\"key\":\"7\",\"vk\":55,\"down\":true}", 1)), "a digit comes");
        it.helper->step();
        for (const auto end = GetTickCount64() + 2'000; !seen->out && GetTickCount64() < end;) Sleep(0);
        const std::string typed = which == 1 ? "" : "+55 -55 ";
        check(seen->out && noted->read() == typed, which == 1 ? "Windows is asked before the digit" : "Windows is asked after the digit");

        it.permitting = false;
        it.revoke();
        const auto began = it.now->load();
        check(it.until([&] { return it.count(AgentOp::account) == 1; }, 60) && *it.now - began < 200'000, "the account is there at once");
        const auto account = *it.last(AgentOp::account);
        check(!account.work_settled, "and the first one already says that something is still going on");
        check(account.inputs_released && !account.delivery_doubted && !account.held && account.last_dispatch == 1 && account.started == static_cast<std::uint32_t>(which - 1) && account.ended == account.started, "with the truth about every key");
        check(account.private_wiped && account.shared_returned, "and everything else came back");
        it.run(300'000);
        check(!it.peer->input_settled(), "nothing is settled for the peer while the result still waits for somebody to take it");
        const auto answer = it.peer->answered();
        check(answer && answer->dispatch == 1 && answer->delivery == (which == 1 ? staff_console::Delivery::refused : staff_console::Delivery::delivered) && !it.peer->answered(), "there is one, and it is the truth");
        check(it.until([&] { return it.peer->input_settled(); }, 60) && !it.peer->input_lost() && noted->read() == typed, "no key is missing for the peer either");
        SetEvent(seen->speak);
        check(it.until([&] { it.revoke(); it.step(); return it.last(AgentOp::account)->work_settled; }, 60) && noted->read() == typed, "once it is back, nothing is going on any more, and its late answer has done nothing");
    }
}

// The same, as the account names it.
void stuck() {
    for (const bool never : {false, true}) {
        auto input = std::make_unique<Told>();
        input->said.stuck = never;
        input->said.last_dispatch = input->said.started = input->said.finished = 4;
        World it(false, false, std::move(input));
        it.run(200'000);
        it.revoke();
        const auto began = it.now->load();
        check(it.until([&] { return it.count(AgentOp::account) == 1; }) && *it.now - began < 100'000, "the account is there at once");
        const auto& account = *it.last(AgentOp::account);
        check(account.work_settled == !never && account.inputs_released && !account.delivery_doubted && !account.held && account.started == 4 && account.ended == 4, "and no key is in doubt");
    }
}

} // namespace

int main() {
    try {
        parts();
        proofs();
        ends();
        covered();
        silent_line();
        closed_and_settled_between_two_looks();
        words_in_order();
        words();
        asked();
        stuck();
        std::cout << checks << " handoff checks passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Failed after " << checks << " checks: " << error.what() << '\n';
        return 1;
    }
}
