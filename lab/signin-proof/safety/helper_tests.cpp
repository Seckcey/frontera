// Tests for the helper: the shared cases of its two links, what it does with every permission and withdrawal, and the shared
// memory together with the media peer's real end of it. Windows is played, and all pictures are made up.
// Usage: helper_tests <helper_vectors.txt>

#include "../../../native/staff_shared_helper.hpp"

#include <atomic>
#include <deque>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>

using namespace frontera;
using namespace frontera::secure_console;
using AgentMessage = agent_link::Message;
using AgentOp = agent_link::Op;
using SlotMessage = peer_link::Message;
using SlotOp = peer_link::Op;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

// ---- the shared cases

std::string hex(std::span<const std::uint8_t> bytes) {
    std::string text;
    for (const auto byte : bytes) { text += "0123456789abcdef"[byte >> 4]; text += "0123456789abcdef"[byte & 15]; }
    return text;
}
std::vector<std::uint8_t> unhex(const std::string& text) {
    std::vector<std::uint8_t> bytes;
    if (text != "-") for (std::size_t at = 0; at < text.size(); at += 2) bytes.push_back(static_cast<std::uint8_t>(std::stoi(text.substr(at, 2), nullptr, 16)));
    return bytes;
}
struct Fields {
    std::ostringstream out;
    bool first = true;
    template <class T> Fields& operator()(const char* name, const T& value) { out << (std::exchange(first, false) ? "" : ",") << name << '=' << value; return *this; }
};
std::string describe(const AgentMessage& m) {
    Fields f;
    switch (m.op) {
    case AgentOp::open: f("helper", m.helper)("peer", hex(m.peer_link))("section", m.section)("bytes", m.section_bytes)("channel", m.channel)("cancel", m.cancel)("role", static_cast<int>(m.role))("session", m.session)("inputcancel", m.input_cancel); break;
    case AgentOp::permit: f("revision", m.revision)("look", m.look)("at", m.at)("generation", m.stamp.generation)("mapping", m.stamp.mapping)("context", m.context)("layout", m.layout)("page", m.page_revision)
            ("kind", static_cast<int>(m.kind))("prelogon", m.prelogon)("control", m.control)("digest", hex(m.manifest))("viewer", hex(m.viewer)); break;
    case AgentOp::panel_end: f("helper", m.helper)("look", m.look)("at", m.at)("reason", static_cast<int>(m.panel_end)); break;
    case AgentOp::wake: f("revision", m.revision)("look", m.look)("at", m.at)("session", m.session)("prelogon", m.prelogon); break;
    case AgentOp::keep: f("revision", m.revision)("on", m.on)("at", m.at); break;
    case AgentOp::display: f("revision", m.revision)("woken", static_cast<int>(m.woken))("on", m.on); break;
    case AgentOp::revoke: f("revision", m.revision); break;
    case AgentOp::look: {
        f("look", m.look)("at", m.at)("session", m.session)("desktop", static_cast<int>(m.desktop))("uiaccess", m.ui_access);
        const auto panel = [&] { f("panel", static_cast<int>(m.panel))("panelsequence", m.panel_sequence)("panelat", m.panel_at)("keys", static_cast<int>(m.keys)); };
        if (!m.display) { f("display", "none"); panel(); break; }
        std::vector<std::uint8_t> name;
        for (const wchar_t unit : m.display->monitor) { name.push_back(static_cast<std::uint8_t>(unit >> 8)); name.push_back(static_cast<std::uint8_t>(unit)); }
        f("adapter", m.display->adapter)("source", m.display->source)("target", m.display->target)("monitor", hex(name))("left", m.display->left)("top", m.display->top)("width", m.display->width)("height", m.display->height)
            ("rotation", m.display->rotation)("dpi", m.display->dpi);
        panel();
        break;
    }
    case AgentOp::page: f("sequence", m.sequence)("look", m.look)("at", m.at)("page", m.page_revision)("comparison", static_cast<int>(m.comparison)); break;
    case AgentOp::account:
        f("revision", m.revision)("generation", m.stamp.generation)("mapping", m.stamp.mapping)("capture", m.capture)("publication", m.publication)("work", m.work_settled)("inputs", m.inputs_released)("private", m.private_wiped)
            ("shared", m.shared_returned)("last", m.last_dispatch)("started", m.started)("finished", m.ended)("held", m.held)("doubted", m.delivery_doubted); break;
    default: return "-";
    }
    return f.out.str();
}
std::string describe(const SlotMessage& m) {
    if (m.op == SlotOp::done || m.op == SlotOp::closing) return "-";
    Fields f;
    if (m.op == SlotOp::dispatch) f("dispatch", m.dispatch)("until", m.until);
    if (m.op >= SlotOp::paint && m.op != SlotOp::answer && m.op != SlotOp::wiped) {
        f("generation", m.stamp.generation)("mapping", m.stamp.mapping);
        if (m.op == SlotOp::paint || m.op == SlotOp::dispatch) f("proof", hex(m.proof));
        if (m.op == SlotOp::fence || m.op == SlotOp::suspend || m.op == SlotOp::released || m.op == SlotOp::suspended) f("last", m.dispatch);
        if (m.op == SlotOp::result) f("dispatch", m.dispatch)("outcome", static_cast<int>(m.outcome))("placement", static_cast<int>(m.placement));
        if (m.op == SlotOp::released) f("work", m.work_settled);
        if (m.op == SlotOp::released || m.op == SlotOp::suspended) f("inputs", m.inputs_released)("doubted", m.delivery_doubted);
        return f.out.str();
    }
    if (m.op == SlotOp::ask || m.op == SlotOp::answer)
        f("number", m.ask.number)("generation", m.ask.stamp.generation)("mapping", m.ask.stamp.mapping)("context", m.ask.context)("layout", m.ask.layout)("width", m.ask.width)("height", m.ask.height)
            ("desktop", static_cast<int>(m.ask.desktop))("page", m.ask.page);
    if (m.op != SlotOp::ask) f("publication", m.publication);
    if (m.op == SlotOp::answer) f("until", m.until)("nonce", hex(m.nonce));
    return f.out.str();
}

void shared(const char* path) {
    std::ifstream file(path);
    LinkId link{};
    int good = 0, bad = 0, orders = 0;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::istringstream words(line);
        std::string kind, which, name, op, sequence, result, data, fields;
        words >> kind >> which;
        if (kind == "link") { const auto bytes = unhex(which); std::copy(bytes.begin(), bytes.end(), link.begin()); continue; }
        if (kind == "order") {
            words >> result >> data;
            std::vector<int> ops;
            std::istringstream list(data);
            for (std::string part; std::getline(list, part, ',');) ops.push_back(std::stoi(part));
            agent_link::Order order;
            for (std::size_t at = 0; at < ops.size(); ++at) check(order.next(static_cast<AgentOp>(ops[at])) == (result == "ok" || at + 1 < ops.size()), which + " at " + std::to_string(at));
            ++orders;
            continue;
        }
        words >> name >> op >> sequence >> result >> data >> fields;
        const auto bytes = unhex(data);
        const auto number = static_cast<std::uint32_t>(std::stoul(sequence));
        const auto compare = [&](const auto& read, auto encode) {
            check(read.has_value() == (result == "ok"), name + " should be " + result);
            if (!read) { ++bad; return; }
            check(describe(*read) == fields && static_cast<int>(read->op) == std::stoi(op), name + " has the agreed fields, not " + describe(*read));
            const auto again = encode(*read, link, number);
            check(again && std::ranges::equal(*again, bytes), name + " is written the same way");
            ++good;
        };
        if (which == "C") compare(agent_link::decode(bytes, link, number), agent_link::encode);
        else compare(peer_link::decode(bytes, link, number), peer_link::encode);
    }
    check(good == 87 && bad == 211 && orders == 23, "the shared cases were read: " + std::to_string(good) + ", " + std::to_string(bad) + ", " + std::to_string(orders));
}

void slot_order() {
    const CaptureAsk first{{1, 1}, 5, 1, 1, 64, 48, Desktop::winlogon, true};
    auto second = first;
    second.number = 6;
    const auto say = [](SlotOp op, const CaptureAsk& ask, std::uint32_t publication) { SlotMessage m; m.op = op; m.ask = ask; m.publication = publication; return m; };
    const auto ends_at = [&](const char* what, std::initializer_list<SlotMessage> list, std::size_t at) {
        peer_link::Order order;
        std::size_t place = 0;
        for (const auto& message : list) { check(order.next(message) == (place < at), std::string(what) + " at " + std::to_string(place)); if (++place > at) break; }
    };
    ends_at("a whole turn", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 1), say(SlotOp::give_back, {}, 1), say(SlotOp::wiped, {}, 1), say(SlotOp::ask, second, 0), say(SlotOp::answer, second, 0)}, 6);
    ends_at("a second ask", {say(SlotOp::ask, first, 0), say(SlotOp::ask, second, 0)}, 1);
    ends_at("an old number", {say(SlotOp::ask, second, 0), say(SlotOp::answer, second, 0), say(SlotOp::ask, first, 0)}, 2);
    ends_at("another picture", {say(SlotOp::ask, first, 0), say(SlotOp::answer, second, 1)}, 1);
    ends_at("a skipped publication", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 2)}, 1);
    ends_at("an ask before it was given back", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 1), say(SlotOp::ask, second, 0)}, 2);
    ends_at("an ask before it was wiped", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 1), say(SlotOp::give_back, {}, 1), say(SlotOp::ask, second, 0)}, 3);
    ends_at("another one given back", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 1), say(SlotOp::give_back, {}, 2)}, 2);
    ends_at("wiped before it was given back", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 1), say(SlotOp::wiped, {}, 1)}, 2);
    ends_at("nothing to give back", {say(SlotOp::give_back, {}, 1)}, 0);
    ends_at("closing in between", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 0), say(SlotOp::closing, {}, 0), say(SlotOp::done, {}, 0), say(SlotOp::ask, second, 0)}, 4);
    ends_at("an ask that met closing, for the peer", {say(SlotOp::ask, first, 0), say(SlotOp::closing, {}, 0), say(SlotOp::done, {}, 0), say(SlotOp::closing, {}, 0)}, 3);
    ends_at("an ask that met closing, for the helper", {say(SlotOp::closing, {}, 0), say(SlotOp::ask, first, 0), say(SlotOp::ask, second, 0)}, 2);
    ends_at("nothing is answered after closing", {say(SlotOp::closing, {}, 0), say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 0)}, 2);
    ends_at("closing while a picture is out", {say(SlotOp::ask, first, 0), say(SlotOp::answer, first, 1), say(SlotOp::closing, {}, 0)}, 2);
    ends_at("done before closing", {say(SlotOp::done, {}, 0)}, 0);

    // Input has an order of its own. Every list begins with a picture, because nobody answers a screen without one.
    const auto put = [](SlotOp op, std::uint32_t generation, std::uint32_t mapping, std::uint32_t dispatch = 0) { SlotMessage m; m.op = op; m.stamp = {generation, mapping}; m.dispatch = dispatch; return m; };
    const auto lane = [&](const char* what, std::initializer_list<SlotMessage> list, std::size_t at) {
        peer_link::Order order;
        check(order.next(say(SlotOp::ask, first, 0)) && order.next(say(SlotOp::answer, first, 1)) && order.next(say(SlotOp::give_back, {}, 1)) && order.next(say(SlotOp::wiped, {}, 1)), "a picture");
        std::size_t place = 0;
        for (const auto& message : list) { check(order.next(message) == (place < at), std::string(what) + " at " + std::to_string(place)); if (++place > at) break; }
    };
    const auto paint = put(SlotOp::paint, 1, 1), one = put(SlotOp::dispatch, 1, 1, 1), two = put(SlotOp::dispatch, 1, 1, 2), closed = put(SlotOp::input_closed, 1, 1), came = put(SlotOp::result, 1, 1, 1),
               came_two = put(SlotOp::result, 1, 1, 2), fence = put(SlotOp::fence, 1, 1, 2), back = put(SlotOp::released, 1, 1, 2), end = say(SlotOp::closing, {}, 0);
    lane("two events on one screen, and then the next one", {paint, one, came, two, paint, came_two, closed, fence, back, put(SlotOp::paint, 2, 2), put(SlotOp::dispatch, 2, 2, 3)}, 11);
    lane("the peer leaves first", {paint, one, two, fence, came, closed, came_two, back, end}, 9);
    lane("events that meet a screen that closes", {paint, closed, one, two, came, came_two, fence, back}, 8);
    lane("a screen that nobody typed on", {closed, put(SlotOp::fence, 1, 1), put(SlotOp::released, 1, 1), put(SlotOp::input_closed, 2, 2)}, 4);
    lane("a paint that met a closing screen", {closed, paint, put(SlotOp::fence, 1, 1), put(SlotOp::released, 1, 1)}, 4);
    lane("what was on its way when the helper closed", {end, paint, one, put(SlotOp::fence, 1, 1), say(SlotOp::done, {}, 0)}, 5);
    lane("an event before any paint", {one}, 0);
    lane("an event that comes twice", {paint, one, one}, 2);
    lane("a missing event", {paint, one, put(SlotOp::dispatch, 1, 1, 3)}, 2);
    lane("an event of another screen", {paint, put(SlotOp::dispatch, 1, 2, 1)}, 1);
    lane("another screen before this one is settled", {paint, one, came, put(SlotOp::paint, 2, 2)}, 3);
    lane("another screen while it is closing", {paint, closed, put(SlotOp::paint, 2, 2)}, 2);
    lane("a result that nobody asked for", {paint, came}, 1);
    lane("a result that comes twice", {paint, one, came, came}, 3);
    lane("results in another order", {paint, one, two, came_two}, 3);
    lane("a result of another screen", {paint, one, put(SlotOp::result, 2, 1, 1)}, 2);
    lane("an event after the fence", {paint, one, put(SlotOp::fence, 1, 1, 1), two}, 3);
    lane("a paint after the fence", {paint, put(SlotOp::fence, 1, 1), paint}, 2);
    lane("a second fence", {paint, put(SlotOp::fence, 1, 1), put(SlotOp::fence, 1, 1)}, 2);
    lane("a fence that counts wrong", {paint, one, fence}, 2);
    lane("closed twice", {paint, closed, closed}, 2);
    lane("released before the fence", {paint, closed, put(SlotOp::released, 1, 1)}, 2);
    lane("released before it was closed", {paint, put(SlotOp::fence, 1, 1), put(SlotOp::released, 1, 1)}, 2);
    lane("released without every result", {paint, one, closed, put(SlotOp::fence, 1, 1, 1), put(SlotOp::released, 1, 1, 1)}, 4);
    lane("released with another number", {paint, one, came, closed, put(SlotOp::fence, 1, 1, 1), back}, 5);
    lane("the same screen again", {closed, put(SlotOp::fence, 1, 1), put(SlotOp::released, 1, 1), paint}, 3);
    lane("the same mapping again", {closed, put(SlotOp::fence, 1, 1), put(SlotOp::released, 1, 1), put(SlotOp::paint, 2, 1)}, 3);
    lane("closing before it is settled", {paint, end}, 1);

    // A silent line.
    const auto hush = [&](std::uint32_t last) { return put(SlotOp::suspend, 1, 1, last); };
    const auto quiet = [&](std::uint32_t last) { return put(SlotOp::suspended, 1, 1, last); };
    lane("silent two times, and then the screen is left", {paint, one, came, hush(1), quiet(1), paint, two, hush(2), came_two, quiet(2), fence, closed, back, put(SlotOp::paint, 2, 2)}, 14);
    lane("an event that was sent before the answer", {paint, one, hush(1), two, came, quiet(1), came_two}, 7);
    lane("left without waiting for the answer", {paint, hush(0), put(SlotOp::fence, 1, 1), closed, quiet(0), put(SlotOp::released, 1, 1)}, 6);
    lane("left, and it was never answered", {paint, hush(0), put(SlotOp::fence, 1, 1), closed, put(SlotOp::released, 1, 1), put(SlotOp::paint, 2, 2), put(SlotOp::suspend, 2, 2)}, 7);
    lane("silent on a screen that nobody has painted yet", {hush(0), quiet(0), paint, one}, 4);
    lane("silent while the helper closes the screen", {paint, closed, hush(0), quiet(0), put(SlotOp::fence, 1, 1), put(SlotOp::released, 1, 1)}, 6);
    lane("silent when the helper has closed", {end, hush(0), say(SlotOp::done, {}, 0)}, 3);
    lane("silent again before the answer", {paint, hush(0), hush(0)}, 2);
    lane("silent after the fence", {paint, put(SlotOp::fence, 1, 1), hush(0)}, 2);
    lane("silent on another screen", {paint, put(SlotOp::suspend, 2, 2)}, 1);
    lane("silent on one from before", {closed, put(SlotOp::fence, 1, 1), put(SlotOp::released, 1, 1), hush(0)}, 3);
    lane("a silence that counts wrong", {paint, one, hush(2)}, 2);
    lane("an answer that nobody asked for", {paint, quiet(0)}, 1);
    lane("an answer that comes twice", {paint, hush(0), quiet(0), quiet(0)}, 3);
    lane("an answer for another number", {paint, one, hush(1), came, quiet(0)}, 4);
    lane("an answer before the result", {paint, one, hush(1), quiet(1)}, 3);
    lane("an answer of another screen", {paint, hush(0), put(SlotOp::suspended, 1, 2)}, 2);
    lane("an answer after the end", {paint, hush(0), put(SlotOp::fence, 1, 1), closed, put(SlotOp::released, 1, 1), quiet(0)}, 5);
    peer_link::Order without;
    check(!without.next(paint), "a paint without any picture");
}

// ---- the helper in a played Windows

struct Stage {
    std::atomic<int> front{1};          // What is on the screen. Its color, and the page's look.
    std::atomic<int> switches{0};       // How often Windows moved to another desktop.
    std::atomic<bool> winlogon{true}, hangs{false}, fails{false}, amid{false}; // The last one: in_copy is running.
    std::function<void()> in_copy = [] {}; // On the capture thread, in the middle of a picture.
    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<int> copies{0};
    ~Stage() { CloseHandle(release); }
};

class Screen final : public ScreenSource {
public:
    explicit Screen(std::shared_ptr<Stage> stage) : stage_(std::move(stage)) {}
    bool enter(const CaptureRef& ref) override { settled_ = stage_->switches; return (ref.desktop == Desktop::winlogon) == stage_->winlogon; }
    bool steady() override { return settled_ == stage_->switches; }
    std::function<bool()> unbroken() override { return [stage = stage_, settled = settled_] { return settled == stage->switches; }; }
    bool copy(const LayoutIdentity& layout, Picture& into) override {
        ++stage_->copies;
        if (stage_->hangs) WaitForSingleObject(stage_->release, INFINITE);
        if (stage_->fails || !into.reserve(layout.width, layout.height)) return false;
        const auto color = static_cast<std::uint8_t>(stage_->front * 20);
        std::fill(into.pixels().begin(), into.pixels().end(), color);
        stage_->amid = true;
        stage_->in_copy();
        stage_->amid = false;
        return true;
    }
    std::optional<FocusShape> focus(const LayoutIdentity&) override { return FocusShape{7, {42}, 50004, true, true, {10, 10, 30, 20}}; }

private:
    std::shared_ptr<Stage> stage_;
    int settled_ = -1;
};

// A display that does nothing by itself. The test says when the other thread gets its turn.
struct PlayedDisplay final : DisplayPort {
    struct Seen { int wakes = 0, kept = 0, given = 0; bool on = false, waking = false, stuck = false; WakeFor screen{}; std::function<bool()> still; std::optional<agent_link::Wake> result; };
    std::shared_ptr<Seen> seen;
    explicit PlayedDisplay(std::shared_ptr<Seen> it) : seen(std::move(it)) {}
    bool begin_wake(const WakeFor& screen, std::function<bool()> still) override { ++seen->wakes; seen->waking = true; seen->screen = screen; seen->still = std::move(still); return true; }
    std::optional<agent_link::Wake> finished() override { return std::exchange(seen->result, std::nullopt); }
    bool idle() const override { return !seen->waking; }
    bool keep(bool on) override { if (on && !seen->on) ++seen->kept; if (!on && seen->on) ++seen->given; return seen->on = on || (seen->on && seen->stuck); }
};

const LinkId agent_id{1}, peer_id{2};

// Both ends in one process, through the real records and the real order.
template <class M, class Codec> struct Wire {
    std::deque<records::Buffer> to_helper, from_helper;
    bool cut = false;
};
struct AgentCodec {
    static auto encode(const AgentMessage& m, std::uint32_t n) { return agent_link::encode(m, agent_id, n); }
    static auto decode(std::span<const std::uint8_t> b, std::uint32_t n) { return agent_link::decode(b, agent_id, n); }
};
struct PeerCodec {
    static auto encode(const SlotMessage& m, std::uint32_t n) { return peer_link::encode(m, peer_id, n); }
    static auto decode(std::span<const std::uint8_t> b, std::uint32_t n) { return peer_link::decode(b, peer_id, n); }
};
template <class M, class Codec, bool Helper> struct End final : LinkPort<M> {
    std::shared_ptr<Wire<M, Codec>> wire;
    std::uint32_t sent = 0, received = 0;
    std::function<bool(const M&)> allowed = [](const M&) { return true; };
    explicit End(std::shared_ptr<Wire<M, Codec>> on) : wire(std::move(on)) {}
    std::optional<M> next() override {
        auto& from = Helper ? wire->to_helper : wire->from_helper;
        if (from.empty()) return std::nullopt;
        const auto bytes = from.front();
        from.pop_front();
        auto message = Codec::decode(bytes, ++received);
        check(message && allowed(*message), "only what follows ever arrives");
        return message;
    }
    bool send(const M& message) override {
        if (wire->cut) return false;
        const auto bytes = Codec::encode(message, sent + 1);
        check(bytes && allowed(message), "only what follows is ever said: " + std::to_string(static_cast<int>(message.op)));
        ++sent;
        (Helper ? wire->from_helper : wire->to_helper).push_back(*bytes);
        return true;
    }
    bool failed() const override { return wire->cut; }
};
using AgentWire = Wire<AgentMessage, AgentCodec>;
using SlotWire = Wire<SlotMessage, PeerCodec>;

struct World {
    std::shared_ptr<Stage> stage = std::make_shared<Stage>();
    std::shared_ptr<PlayedDisplay::Seen> display = std::make_shared<PlayedDisplay::Seen>();
    std::shared_ptr<std::atomic<bool>> cancelled = std::make_shared<std::atomic<bool>>(false);
    std::shared_ptr<std::atomic<std::uint64_t>> now = std::make_shared<std::atomic<std::uint64_t>>(10'000'000);
    std::shared_ptr<AgentWire> agent_wire = std::make_shared<AgentWire>();
    std::shared_ptr<SlotWire> slot_wire = std::make_shared<SlotWire>();
    End<AgentMessage, AgentCodec, true> helper_end{agent_wire};
    End<AgentMessage, AgentCodec, false> agent{agent_wire};
    agent_link::Order order_helper, order_agent;
    std::vector<std::uint8_t> memory = std::vector<std::uint8_t>(slot_header_bytes + 64 * 48 * 4);
    std::unique_ptr<ConsoleHelper> helper;
    std::unique_ptr<staff_peer::SharedHelper> peer;
    std::function<void()> in_clock; // Whenever the helper itself asks for the time.
    std::thread::id own_thread = std::this_thread::get_id();
    bool attaches = true, looking = true, permitting = true;
    std::uint64_t revision = 0, look = 0, last_permit = 0, last_look = 0;
    std::uint32_t width = 64, layout_number = 1, context = 1, number = 0;
    staff_console::Stamp stamp{1, 1};
    std::vector<AgentMessage> heard;

    World() {
        helper_end.allowed = [this](const AgentMessage& m) { return order_helper.next(m.op); };
        agent.allowed = [this](const AgentMessage& m) { return order_agent.next(m.op); };
        helper = std::make_unique<ConsoleHelper>(helper_end, [this](const AgentMessage& open, const std::function<bool()>&) {
            ConsoleHelper::Attachment made;
            check(open.peer_link == peer_id && open.section_bytes == memory.size(), "Open arrives as it was said");
            if (!attaches) return made;
            auto end = std::make_unique<End<SlotMessage, PeerCodec, true>>(slot_wire);
            end->allowed = [order = std::make_shared<peer_link::Order>()](const SlotMessage& m) { return order->next(m); };
            made.peer = std::move(end);
            made.memory = memory;
            made.cancelled = [flag = cancelled] { return flag->load(); };
            return made;
        }, std::make_unique<Screen>(stage), [this] { if (in_clock && std::this_thread::get_id() == own_thread) in_clock(); return now->load(); }, std::make_unique<PlayedDisplay>(display));
        auto end = std::make_unique<End<SlotMessage, PeerCodec, false>>(slot_wire);
        end->allowed = [order = std::make_shared<peer_link::Order>()](const SlotMessage& m) { return order->next(m); };
        peer = std::make_unique<staff_peer::SharedHelper>(std::move(end), memory);
    }
    ~World() { SetEvent(stage->release); }
    static AgentMessage message(AgentOp op) { AgentMessage made; made.op = op; return made; }
    LayoutIdentity layout() const { return {1, 0, 1, L"monitor", 0, 0, width, 48, 1, 96}; }
    Desktop desktop() const { return stage->winlogon ? Desktop::winlogon : Desktop::standard; }
    World& open() {
        auto made = message(AgentOp::open);
        made.helper = 5;
        made.peer_link = peer_id;
        made.section = 1;
        made.section_bytes = static_cast<std::uint32_t>(memory.size());
        made.channel = 2;
        made.cancel = 3;
        made.role = agent_link::Role::secure;
        made.session = 2;
        made.input_cancel = 4;
        agent.send(made);
        helper->step();
        listen();
        return *this;
    }
    void see(agent_link::Keys keys = agent_link::Keys::clear) {
        helper->looked(SurfaceFacts{++look, 0, 2, 5, desktop(), layout(), false}, *now, keys);
        last_look = *now;
    }
    AgentMessage permission(bool shown = true, std::uint64_t lasts = 250'000) {
        auto made = message(AgentOp::permit);
        made.revision = ++revision;
        const auto* seen = last(AgentOp::look); // The Agent knows only what it was told.
        made.look = seen->look;
        made.at = seen->at + lasts;
        made.stamp = shown ? stamp : staff_console::Stamp{};
        made.context = context;
        made.layout = layout_number;
        made.kind = stage->winlogon ? staff_console::ScreenKind::sign_in : staff_console::ScreenKind::locked;
        if (const auto* compared = last(AgentOp::page); shown && stage->winlogon && compared) made.page_revision = compared->page_revision;
        return made;
    }
    bool viewing = true;
    void permit() { agent.send(permission(viewing)); last_permit = *now; }
    void revoke() { auto made = message(AgentOp::revoke); made.revision = ++revision; agent.send(made); }
    void listen() { while (const auto got = agent.next()) heard.push_back(*got); }
    std::string pages() const { std::string all; for (const auto& m : heard) if (m.op == AgentOp::page) all += "?ISC"[static_cast<int>(m.comparison)]; return all; }
    const AgentMessage* last(AgentOp op) const { for (auto it = heard.rbegin(); it != heard.rend(); ++it) if (it->op == op) return &*it; return nullptr; }
    int count(AgentOp op) const { return static_cast<int>(std::count_if(heard.begin(), heard.end(), [&](const auto& it) { return it.op == op; })); }
    void step() { helper->step(); listen(); }
    // Time passes for everybody. The capture thread works in real time, so it gets a moment each time. Not Sleep, which can take
    // sixteen milliseconds: the comparison of the page has a real limit of its own.
    static void moment() {
        LARGE_INTEGER began{}, now{}, frequency{};
        QueryPerformanceFrequency(&frequency);
        QueryPerformanceCounter(&began);
        do { SwitchToThread(); QueryPerformanceCounter(&now); } while ((now.QuadPart - began.QuadPart) * 2'000 < frequency.QuadPart);
    }
    void turn(std::uint64_t us = 10'000) {
        *now += us;
        if (looking && *now - last_look >= 100'000) see();
        if (permitting && *now - last_permit >= 50'000 && last(AgentOp::look)) permit();
        step();
        moment();
        step();
        // On a busy PC that thread can wait long for its turn. The clock of this test stands still meanwhile, unless it is held up on purpose.
        for (const auto end = GetTickCount64() + 500; !helper->capture_rests() && !stage->hangs && !stage->amid && GetTickCount64() < end;) { moment(); step(); }
    }
    void run(std::uint64_t us) { for (std::uint64_t at = 0; at < us; at += 10'000) turn(); }
    CaptureAsk wanted() { return {stamp, ++number, context, layout_number, width, 48, desktop(), stage->winlogon.load()}; }
    // The peer asks and waits. Nothing when the helper had no picture.
    std::optional<staff_peer::CaptureAnswer> picture(std::optional<CaptureAsk> ask = std::nullopt, int turns = 120) {
        check(peer->begin(ask ? *ask : wanted()), "the peer may ask");
        for (int at = 0; at < turns; ++at) { if (auto answer = peer->finished()) return answer; turn(); }
        return std::nullopt;
    }
    bool empty() const { return std::all_of(memory.begin(), memory.end(), [](std::uint8_t byte) { return !byte; }); }
    template <class F> bool until(F done, int turns = 400) { for (int at = 0; at < turns; ++at) { if (done()) return true; turn(); } return done(); }
};
bool shows(const std::optional<staff_peer::CaptureAnswer>& answer, int front) {
    if (!answer || !answer->picture) return false;
    const auto pixels = answer->picture.pixels();
    return std::all_of(pixels.begin(), pixels.end(), [&](std::uint8_t byte) { return byte == front * 20; });
}

void pictures() {
    World it;
    it.open();
    check(it.last(AgentOp::ready) && it.helper->started(), "the helper is ready");
    it.run(300'000);
    check(it.last(AgentOp::look)->display == it.layout() && it.last(AgentOp::look)->desktop == Desktop::winlogon && it.count(AgentOp::look) >= 3, "it says what it sees");
    for (const auto keys : {agent_link::Keys::down, agent_link::Keys::unknown, agent_link::Keys::not_read, agent_link::Keys::clear}) {
        it.see(keys);
        it.step();
        check(it.last(AgentOp::look)->look == it.look && it.last(AgentOp::look)->keys == keys, "and with every look whether a key is down");
    }
    for (int round = 0; round < 12; ++round) {
        const auto answer = it.picture();
        check(answer.has_value(), "an answer arrives");
        check(shows(answer, 1), "a picture arrives, in round " + std::to_string(round) + ", page " + (it.last(AgentOp::page) ? std::to_string(static_cast<int>(it.last(AgentOp::page)->comparison)) : "none"));
        check(answer->ask.number == it.number && it.peer->given_back() && it.empty(), "once, and the memory is empty again");
    }
    check(it.last(AgentOp::page)->comparison == PageComparison::same, "the page is compared all the while");
    const auto pages = it.count(AgentOp::page);
    it.run(1'000'000);
    check(it.count(AgentOp::page) >= pages + 8, "also when nobody asks for a picture");

    // The page changes. The picture of it is not given out, and the Agent hears about it.
    it.permitting = false;
    it.stage->front = 2;
    const auto changed = it.picture();
    check(changed && !changed->picture && std::count_if(it.heard.begin(), it.heard.end(), [](const auto& m) { return m.op == AgentOp::page && m.comparison == PageComparison::changed; }) == 1 &&
              it.last(AgentOp::page)->comparison != PageComparison::same, "a changed page gives no picture, is told once, and never counts as the same again: " + it.pages() + (changed ? changed->picture ? " with a picture" : " without one" : " no answer"));

    it.permitting = true;
    const auto hidden = it.picture();
    check(hidden && !hidden->picture, "leave for the old page never shows the new one");
    it.run(300'000);
    check(it.last(AgentOp::page)->comparison == PageComparison::same, "which is compared meanwhile");
    ++it.context;
    ++it.stamp.generation;
    ++it.stamp.mapping;
    check(shows(it.picture(), 2), "with its own name it is shown");
    it.permitting = false;

    // The lock screen is not compared, and it is looked at only when somebody asks.
    it.revoke();
    it.stage->winlogon = false;
    it.context = 0;
    it.stamp = {3, 3};
    it.see();
    it.permitting = true;
    it.run(300'000);
    const auto copies = it.stage->copies.load();
    it.run(800'000);
    check(it.stage->copies == copies, "nobody asked, so nothing is looked at");
    check(shows(it.picture(), 2), "until somebody does");
}

// Everything that a wanted picture names has to be what is allowed now.
void permissions() {
    const std::vector<std::pair<const char*, std::function<void(CaptureAsk&)>>> wrongs{
        {"another generation", [](auto& ask) { ++ask.stamp.generation; }}, {"another mapping", [](auto& ask) { ++ask.stamp.mapping; }}, {"another page", [](auto& ask) { ++ask.context; }}, {"another layout", [](auto& ask) { ++ask.layout; }},
        {"another width", [](auto& ask) { ++ask.width; }}, {"another desktop", [](auto& ask) { ask.desktop = Desktop::standard; ask.page = false; }}, {"a page that is none", [](auto& ask) { ask.page = false; }}};
    World it;
    it.open().run(300'000);
    for (const auto& [what, change] : wrongs) {
        auto ask = it.wanted();
        change(ask);
        const auto before = it.now->load();
        const auto answer = it.picture(ask);
        check(answer && !answer->picture && *it.now - before >= 490'000 && *it.now - before < 560'000, std::string(what) + " gives nothing, after half a second");
    }
    check(shows(it.picture(), 1), "the right one does");

    { // The peer can be faster than the Agent.
        World early;
        early.permitting = false;
        early.open().run(200'000);
        check(early.peer->begin(early.wanted()), "asked before it is allowed");
        early.run(300'000);
        check(!early.peer->finished() && !early.stage->copies, "nothing is looked at without leave");
        early.permitting = true;
        std::optional<staff_peer::CaptureAnswer> answer;
        check(early.until([&] { answer = early.peer->finished(); return answer.has_value(); }, 30) && shows(answer, 1), "then the picture follows");
    }
    { // Comparing without showing.
        World quiet;
        quiet.viewing = false;
        quiet.open().run(600'000);
        check(quiet.count(AgentOp::page) >= 4 && quiet.last(AgentOp::page)->comparison == PageComparison::same, "the page may be compared without being shown");
        const auto answer = quiet.picture();
        check(answer && !answer->picture && quiet.empty(), "and nobody gets to see it");
        quiet.viewing = true;
        const auto first = quiet.last(AgentOp::page)->page_revision;
        check(shows(quiet.picture(), 1) && quiet.last(AgentOp::page)->page_revision == first, "once it may be shown it is still the same page");
    }
    { // The page changes while it is only compared. Leave for the one before was already on its way, under a name that was never used.
        World late;
        late.viewing = false;
        late.open().run(400'000);
        late.permitting = false;
        const auto travelling = late.permission(true);
        late.stage->front = 2;
        const auto pages = late.count(AgentOp::page);
        check(travelling.page_revision && late.until([&] { return late.count(AgentOp::page) > pages && late.last(AgentOp::page)->comparison == PageComparison::changed; }, 40), "another page is noticed");
        late.agent.send(travelling);
        const auto answer = late.picture();
        check(answer && !answer->picture && late.empty(), "and it is not shown as the page before");
        ++late.context;
        ++late.stamp.generation;
        ++late.stamp.mapping;
        late.permitting = late.viewing = true;
        late.see();
        late.run(300'000);
        check(shows(late.picture(), 2), "only under its own");
        late.permitting = false;
        auto nameless = late.permission(true);
        nameless.page_revision = 0;
        late.agent.send(nameless);
        const auto none = late.picture();
        check(none && !none->picture, "a sign-in page is never shown without its name");
    }
    // A page is being compared when newer leave and a request arrive. Its picture lives for half a second, as long as there is leave all the while.
    for (const std::string what : {"renewed", "old", "old while it is copied", "no look", "no leave while it is copied"}) {
        World own;
        own.open().run(300'000);
        own.permitting = own.looking = false;
        own.run(40'000);
        own.see();
        own.step();
        own.agent.send(own.permission(true, 100'000));
        own.stage->hangs = true;
        const auto copies = own.stage->copies.load();
        const auto first_end = *own.now + 100'000;
        const auto pages = own.count(AgentOp::page);
        check(own.until([&] { return own.stage->copies > copies; }, 30), "a page is being compared");
        const std::uint64_t began = *own.now; // Or one turn before.
        const auto renew = [&] { own.see(); own.step(); own.agent.send(own.permission(true, 900'000)); own.step(); }; // So a look counts for less.
        renew();
        check(own.peer->begin(own.wanted()), "asked under the newer leave");
        own.step();
        std::uint64_t jump = 0;
        own.in_clock = [&] { if (jump && !own.empty()) { *own.now = jump; jump = 0; } };
        if (what == "no look") {
            *own.now += 250'000; // To the microsecond. The next look comes with the same leave, which still holds.
            own.see();
            own.step();
        } else {
            const std::uint64_t age = what == "renewed" ? 480'000 : what == "old" ? 500'000 : 470'000;
            while (*own.now < began + age) { *own.now += 10'000; if ((*own.now - began) % 100'000 == 0 || *own.now == began + age) renew(); else own.step(); }
            if (what == "old while it is copied") jump = began + 500'000;
            if (what == "no leave while it is copied") { // The last word of the Agent was shorter than the time that is left.
                own.agent.send(own.permission(true, 5'000));
                own.step();
                jump = *own.now + 5'000;
            }
        }
        own.stage->hangs = false;
        SetEvent(own.stage->release);
        std::optional<staff_peer::CaptureAnswer> answer;
        for (const auto real = GetTickCount64() + (what == "renewed" ? 300 : 50); !answer && GetTickCount64() < real;) { own.step(); answer = own.peer->finished(); SwitchToThread(); }
        check(!jump, "the time went on in the middle of copying");
        if (what == "renewed") check(shows(answer, 1) && answer->until > static_cast<double>(first_end) / 1'000 && answer->until <= static_cast<double>(began + 500'000) / 1'000 && answer->until > static_cast<double>(began + 470'000) / 1'000, "newer leave carries it on, with its own end");
        // The next one can follow at once, and it ends half a second after now. No earlier one does.
        const bool next = answer && answer->picture && answer->until >= static_cast<double>(*own.now + 500'000) / 1'000;
        if (what != "renewed") check(next || ((!answer || !answer->picture) && own.empty()), "it is not given out: " + what);
        if (what == "old") check(own.count(AgentOp::page) > pages && own.last(AgentOp::page)->comparison == PageComparison::same && own.pages().substr(1).find('I') == std::string::npos, "but the page was watched all the while");
        if (what == "old" || what == "no look") { // The same leave goes on, so the next one comes by itself.
            own.permitting = own.looking = true;
            check((next || own.until([&] { answer = own.peer->finished(); return answer.has_value(); }, 60)) && shows(answer, 1), "the next one is: " + what + ", pages " + own.pages());
        }
    }
    { // Leave runs out without a word. What the page was compared with goes as well.
        World own;
        own.open().run(400'000);
        const auto before = own.last(AgentOp::page)->page_revision;
        own.permitting = false;
        own.run(400'000);
        const auto pages = own.count(AgentOp::page);
        own.run(300'000);
        check(own.count(AgentOp::page) == pages && !own.count(AgentOp::account), "nothing is compared any more, and nobody asked for an account");
        own.permitting = true;
        own.run(200'000);
        check(own.pages().substr(1).find('I') != std::string::npos && own.last(AgentOp::page)->page_revision > before, "then the page begins with a new first picture: " + own.pages());
    }
    { // Leave ran out while newer leave was still in the pipe. That is a break, and the page begins again.
        World gap;
        gap.open().run(400'000);
        gap.permitting = gap.looking = false;
        gap.see();
        gap.step();
        gap.agent.send(gap.permission(true, 100'000));
        gap.step();
        *gap.now += 60'000;
        gap.see();
        gap.helper->step();
        gap.listen();
        const auto next = gap.permission(true, 250'000); // Given in time, but it stays in the pipe for too long.
        *gap.now += 40'000;
        gap.agent.send(next);
        const auto initial = [&] { const auto all = gap.pages(); return std::count(all.begin(), all.end(), 'I'); };
        const auto before = initial();
        check(gap.until([&] { return initial() == before + 1; }, 30), "a break that nobody looked at still needs a new first picture: " + gap.pages());
    }
    { // A comparison is finished but not collected yet, when its leave ends and newer leave arrives with the name of that page.
        World uncollected;
        uncollected.viewing = false;
        uncollected.open().run(400'000);
        uncollected.permitting = uncollected.looking = false;
        const auto revision = uncollected.last(AgentOp::page)->page_revision;
        uncollected.see();
        uncollected.step();
        uncollected.agent.send(uncollected.permission(false, 130'000));
        const auto copies = uncollected.stage->copies.load();
        for (int at = 0; at < 12 && uncollected.stage->copies == copies; ++at) { *uncollected.now += 10'000; uncollected.helper->step(); Sleep(1); }
        check(uncollected.stage->copies == copies + 1, "a comparison has begun");
        Sleep(30); // It is finished now, and nobody has collected it.
        uncollected.see();
        auto named = uncollected.permission(true, 250'000);
        named.page_revision = revision;
        *uncollected.now += 130'000;
        uncollected.see();
        uncollected.agent.send(named);
        const auto known = uncollected.pages().size();
        check(uncollected.peer->begin(uncollected.wanted()), "asked");
        std::optional<staff_peer::CaptureAnswer> answer;
        uncollected.until([&] { if (!answer) answer = uncollected.peer->finished(); return answer.has_value(); }, 70);
        check(answer && !answer->picture, "the page of before the break is never shown under its old name");
        const auto since = uncollected.pages().substr(known);
        check(since.empty() || since[0] == 'I', "and what was compared before says nothing any more: " + since);
    }
    { // The same, and nobody says anything. The time alone ends it, before the comparison is collected.
        World silent;
        silent.viewing = false;
        silent.open().run(400'000);
        silent.permitting = silent.looking = false;
        silent.see();
        silent.step();
        silent.agent.send(silent.permission(false, 130'000));
        const auto copies = silent.stage->copies.load();
        for (int at = 0; at < 12 && silent.stage->copies == copies; ++at) { *silent.now += 10'000; silent.helper->step(); Sleep(1); }
        check(silent.stage->copies == copies + 1, "a comparison has begun");
        Sleep(30);
        silent.listen();
        const auto known = silent.pages().size();
        *silent.now += 130'000;
        for (int at = 0; at < 10; ++at) { silent.helper->step(); Sleep(1); }
        silent.listen();
        check(silent.pages().size() == known, "a comparison that nobody had leave for any more is not told: " + silent.pages());
    }
    { // Windows would not say what is in front, and the Agent has hung. Nothing of the page stays here.
        World blind;
        blind.open().run(400'000);
        blind.permitting = blind.looking = false;
        blind.helper->looked(std::nullopt, *blind.now);
        blind.run(60'000);
        blind.see();
        blind.step();
        blind.agent.send(blind.permission(true));
        const auto count = blind.count(AgentOp::page);
        check(blind.until([&] { return blind.count(AgentOp::page) > count; }, 30) && blind.last(AgentOp::page)->comparison == PageComparison::initial, "it was forgotten, although nobody asked for an account");
    }
    { // A picture that ends while it is being copied into the memory. Nobody ever hears of it.
        World slow;
        slow.open().run(300'000);
        slow.permitting = slow.looking = false;
        std::uint64_t jump = 0;
        slow.in_clock = [&] { if (jump && slow.empty() == false) { *slow.now = jump; jump = 0; } };
        slow.see();
        slow.step();
        slow.agent.send(slow.permission(true, 200'000));
        jump = *slow.now + 200'000;
        check(slow.peer->begin(slow.wanted()), "asked");
        std::optional<staff_peer::CaptureAnswer> answer;
        check(slow.until([&] { answer = slow.peer->finished(); return answer.has_value(); }, 90) && !jump, "the time ran out in the middle of copying");
        check(!answer->picture && slow.empty(), "so there is no picture, and the memory is empty");
        slow.revoke();
        slow.run(50'000);
        check(slow.last(AgentOp::account)->publication == 0, "and it does not count as one");
    }
    { // Without anything to do, nothing is done.
        World lazy;
        lazy.stage->winlogon = false;
        lazy.context = 0;
        lazy.open().run(400'000);
        for (int at = 0; at < 30; ++at) { lazy.turn(); check(lazy.helper->next_wake() >= *lazy.now + 5'000, "a lock screen that nobody asks for lets the helper rest"); }
    }
    { // To the microsecond: the permission, and the last look.
        for (const bool by_look : {false, true}) {
            World edge;
            edge.open().run(300'000);
            edge.permitting = edge.looking = false;
            edge.see();
            edge.step();
            auto last = edge.permission(true, by_look ? 900'000 : 200'000);
            edge.agent.send(last);
            edge.step();
            const auto end = edge.last_look + (by_look ? 250'000 : 200'000);
            *edge.now = end - 1;
            const auto copies = edge.stage->copies.load();
            edge.step();
            Sleep(5);
            edge.step();
            check(edge.stage->copies > copies, by_look ? "a look counts for a quarter of a second" : "leave lasts until its end");
            *edge.now = end;
            const auto after = edge.stage->copies.load();
            for (int at = 0; at < 20; ++at) { edge.step(); Sleep(1); *edge.now += 20'000; }
            check(edge.stage->copies == after, "and not longer");
        }
    }
    { // Leave that rests on something else than what Windows shows now.
        World old;
        old.open().run(300'000);
        old.permitting = false;
        const auto stale = old.permission();
        old.width = 65; // Another display.
        old.see();
        old.step();
        old.agent.send(stale);
        const auto copies = old.stage->copies.load();
        old.run(200'000);
        check(old.stage->copies == copies, "leave for the display before is worth nothing");
        auto unknown = old.permission();
        unknown.look += 5;
        old.agent.send(unknown);
        old.run(200'000);
        check(old.stage->copies == copies, "nor for a look that nobody took");
        auto again = old.permission();
        again.revision = 1;
        old.agent.send(again);
        old.run(200'000);
        check(old.stage->copies == copies, "nor an older one");
    }
}

// A withdrawal at every kind of moment. The account is complete and true, and nothing of before is given out afterwards.
void withdrawals() {
    for (const auto* moment : {"idle", "asked", "copying", "published", "copied"})
        for (const bool away : {false, true}) {
            World it;
            const std::string_view when(moment);
            it.open().run(300'000);
            it.permitting = false;
            std::atomic<bool> inside{false};
            if (when == "copying") { it.stage->in_copy = [&] { inside = true; Sleep(20); }; }
            if (when != "idle") check(it.peer->begin(it.wanted()), "asked");
            if (when == "copying") check(it.until([&] { return inside.load(); }, 60), "in the middle of a picture");
            if (when == "published" || when == "copied") check(it.until([&] { return !it.empty(); }, 60), "a picture lies in the memory");
            if (when == "copied") it.peer->given_back(); // It has its own copy now, and the memory is on its way back.
            if (away) it.see(), it.helper->looked(std::nullopt, *it.now); // Windows would not say, in the same moment.
            it.revoke();
            it.step();
            it.stage->in_copy = [] {};
            const auto before = it.heard.size();
            check(it.until([&] { it.peer->given_back(); return it.last(AgentOp::account) && it.last(AgentOp::account)->revision == it.revision; }, 200), std::string("an account follows: ") + moment);
            const auto& account = *it.last(AgentOp::account);
            check(account.work_settled && account.inputs_released && account.private_wiped && account.shared_returned && account.stamp == it.stamp, std::string("everything came back: ") + moment);
            check(it.empty() && it.count(AgentOp::account) == 1, "and the memory is empty");
            std::optional<staff_peer::CaptureAnswer> answer;
            if (when != "idle") check(it.until([&] { answer = it.peer->finished(); return answer.has_value(); }, 60), "the peer gets an answer"); // For one that came just after, half a second later.
            if (when == "asked" || when == "copying") check(answer && !answer->picture, "what was not finished by then is no picture");
            const auto copies = it.stage->copies.load();
            it.run(400'000);
            check(it.stage->copies == copies && it.count(AgentOp::account) == 1, "nothing is looked at without new leave");
            for (auto at = before; at < it.heard.size(); ++at) check(it.heard[at].op != AgentOp::page || it.heard[at].comparison != PageComparison::initial, "and nothing compared");
            it.permitting = true;
            const auto again = it.picture();
            check(again && !again->picture, "leave with the name of before shows nothing");
            ++it.context;
            ++it.stamp.generation;
            ++it.stamp.mapping;
            check(shows(it.picture(), 1) && it.last(AgentOp::page)->comparison != PageComparison::indeterminate, "then it goes on, with a new first picture of the page");
        }

    { // The peer keeps the memory. The account says so, at its own limit and not before.
        World it;
        it.open().run(300'000);
        check(it.peer->begin(it.wanted()) && it.until([&] { return !it.empty(); }, 60), "a picture lies in the memory");
        it.permitting = false;
        it.revoke();
        it.step();
        const auto began = it.now->load();
        check(it.until([&] { return it.last(AgentOp::account) != nullptr; }), "an account follows anyway");
        check(*it.now - began >= 2'390'000 && *it.now - began <= 2'430'000 && it.last(AgentOp::account)->private_wiped && !it.last(AgentOp::account)->shared_returned, "and names what is missing");
        check(!it.empty(), "the memory is not used again behind the peer's back");
        it.permitting = true;
        it.run(200'000);
        it.peer->given_back();
        it.run(50'000);
        check(it.empty(), "it is wiped once the peer gives it back");
    }
    { // Windows hangs in the middle of a picture.
        World it;
        it.open().run(300'000);
        it.stage->hangs = true;
        const auto copies = it.stage->copies.load();
        it.until([&] { return it.stage->copies > copies; });
        it.permitting = false;
        it.revoke();
        const auto real = GetTickCount64();
        it.step();
        check(GetTickCount64() - real < 100, "a withdrawal waits for nobody");
        check(it.until([&] { return it.last(AgentOp::account) != nullptr; }) && !it.last(AgentOp::account)->work_settled && !it.last(AgentOp::account)->private_wiped, "work that hangs is never called settled");
    }
    { // Two withdrawals close together. The last one is answered.
        World it;
        it.open().run(300'000);
        it.permitting = false;
        it.revoke();
        it.revoke();
        it.run(100'000);
        check(it.count(AgentOp::account) == 1 && it.last(AgentOp::account)->revision == it.revision, "one account answers the last withdrawal");
    }
}

// The one event that wakes a display, and keeping it on.
void displays() {
    const auto wake = [](World& it, std::uint64_t lasts = 250'000) {
        auto made = it.permission(false, lasts);
        made.op = AgentOp::wake;
        made.session = 2;
        made.prelogon = true;
        it.agent.send(made);
        it.step();
        return made.revision;
    };
    const auto keep = [](World& it, bool on) { auto made = World::message(AgentOp::keep); made.revision = ++it.revision; made.on = on; made.at = *it.now + 1'000'000; it.agent.send(made); it.step(); };
    {
        World it;
        it.permitting = false;
        it.open().run(100'000);
        const auto revision = wake(it);
        check(it.display->wakes == 1 && it.display->screen.desktop == Desktop::winlogon && it.display->screen.session == 2 && it.display->screen.prelogon && it.display->still() && !it.last(AgentOp::display), "a wake goes to the desktop that the Agent has seen");
        it.display->waking = false;
        it.display->result = agent_link::Wake::sent;
        it.step();
        check(it.last(AgentOp::display)->woken == agent_link::Wake::sent && it.last(AgentOp::display)->revision == revision && !it.last(AgentOp::display)->on && !it.stage->copies, "the Agent hears what became of it, and nothing was looked at for it");
        keep(it, true);
        check(it.display->kept == 1 && it.last(AgentOp::display)->on && it.last(AgentOp::display)->revision == it.revision, "then the display is kept on");
        it.revoke();
        it.run(50'000);
        check(it.display->on, "which a change of the page does not end");
        keep(it, false);
        check(!it.display->on && !it.last(AgentOp::display)->on, "but the Agent does");
        keep(it, true);
        it.looking = false;
        it.agent.send(World::message(AgentOp::finish));
        check(it.until([&] { it.peer->given_back(); return it.helper->over(); }, 60) && it.heard.back().op == AgentOp::finished && !it.display->on && it.display->given == 2, "and so does the end");
    }
    for (const auto* reason : {"late", "old look", "another display", "older number", "another session"}) {
        const std::string_view why(reason);
        World it;
        it.permitting = false;
        it.open().run(100'000);
        auto made = it.permission(false, why == "late" ? 1 : 250'000);
        made.op = AgentOp::wake;
        made.session = why == "another session" ? 3 : 2;
        if (why == "late") *it.now += 10;
        if (why == "old look") made.look += 9;
        if (why == "another display") { it.width = 65; it.see(); it.step(); }
        if (why == "older number") { keep(it, false); made.revision = 1; }
        it.agent.send(made);
        it.step();
        check(!it.display->wakes && it.last(AgentOp::display) && it.last(AgentOp::display)->woken != agent_link::Wake::sent && it.last(AgentOp::display)->woken != agent_link::Wake::none, std::string("refused and said: ") + reason);
    }
    for (const auto* reason : {"revoke", "finish", "another screen", "Windows would not say", "time", "the look", "the signal"}) { // It is allowed, and then not any more, right before the event.
        const std::string_view why(reason);
        World it;
        it.permitting = it.looking = false;
        it.open();
        it.see();
        it.step();
        wake(it, why == "the look" ? 900'000 : 200'000);
        check(it.display->wakes == 1 && it.display->still(), "about to wake it");
        if (why == "revoke") it.revoke();
        if (why == "the signal") { // Before any message, and before the helper's own thread has done anything.
            *it.cancelled = true;
            check(!it.display->still(), "the signal counts by itself");
        }
        if (why == "finish") it.agent.send(World::message(AgentOp::finish));
        if (why == "another screen") { it.stage->winlogon = false; it.see(); }
        if (why == "Windows would not say") it.helper->looked(std::nullopt, *it.now);
        if (why == "time") *it.now += 200'000;
        if (why == "the look") *it.now += 250'000;
        it.step();
        check(!it.display->still(), std::string("not after ") + reason);
    }
    { // Keeping it on ends by itself, unless it is asked for again and again.
        World it;
        it.permitting = false;
        it.open().run(100'000);
        keep(it, true);
        it.run(900'000);
        keep(it, true);
        it.run(900'000);
        check(it.display->on && it.display->kept == 1, "asked for again, it goes on");
        it.run(120'000);
        check(!it.display->on && it.display->given == 1 && !it.last(AgentOp::display)->on && it.last(AgentOp::display)->revision == it.revision, "not asked for, it ends, and the Agent hears that");
        auto old = World::message(AgentOp::keep);
        old.revision = ++it.revision;
        old.on = true;
        old.at = *it.now;
        it.agent.send(old);
        it.step();
        check(!it.display->on && it.display->kept == 1, "one that is too late does nothing");
    }
    { // No account is complete while a wake is still going on.
        World it;
        it.permitting = false;
        it.open().run(100'000);
        wake(it);
        it.revoke();
        it.run(200'000);
        check(!it.last(AgentOp::account) && !it.display->still(), "a withdrawal takes the wake back and waits for it");
        it.display->waking = false;
        it.display->result = agent_link::Wake::late;
        it.run(50'000);
        check(it.last(AgentOp::account) && it.last(AgentOp::account)->work_settled && it.last(AgentOp::display)->woken == agent_link::Wake::late, "then both are answered");
    }
    { // Something about it hangs, or Windows does not let go. That is never called finished.
        for (const bool hangs : {true, false}) {
            World it;
            it.permitting = false;
            it.open().run(100'000);
            if (hangs) wake(it); else { keep(it, true); it.display->stuck = true; }
            it.agent.send(World::message(AgentOp::finish));
            const auto began = it.now->load();
            check(it.until([&] { it.peer->given_back(); return it.helper->over(); }) && *it.now - began >= 2'390'000 && !it.last(AgentOp::finished), "the helper ends without that word");
        }
    }
}

void endings() {
    { // A request that crosses the helper's end.
        World it;
        it.open().run(300'000);
        it.permitting = it.looking = false;
        it.agent.send(World::message(AgentOp::finish));
        it.step();
        check(it.peer->begin(it.wanted()), "the peer cannot know yet");
        std::optional<staff_peer::CaptureAnswer> answer;
        check(it.until([&] { if (auto got = it.peer->finished()) answer = std::move(got); return it.helper->over(); }, 60) && answer && !answer->picture && it.peer->given_back() && it.heard.back().op == AgentOp::finished, "gets no picture, and both end clean");
        check(!it.peer->begin(it.wanted()), "and nothing more is asked");
    }
    { // A Stop while the peer holds its own copy, before the helper has said that the memory is empty.
        World it;
        it.open().run(300'000);
        check(it.peer->begin(it.wanted()) && it.until([&] { return !it.empty(); }, 60), "a picture lies in the memory");
        check(!it.peer->given_back(), "the peer has its copy, and that counts as held");
        it.step();
        check(it.empty() && !it.peer->given_back(), "also once the memory is empty");
        it.peer->stop();
        check(it.peer->given_back(), "until it has wiped that too");
        const auto answer = it.peer->finished();
        check(answer && !answer->picture, "nothing of it is given out");
    }
    for (const bool asked : {false, true}) {
        World it;
        it.open().run(300'000);
        if (asked) check(it.peer->begin(it.wanted()) && it.until([&] { return !it.empty(); }, 60), "a picture lies in the memory");
        it.permitting = it.looking = false;
        it.agent.send(World::message(AgentOp::finish));
        it.step();
        it.run(50'000);
        check(!it.helper->over(), "the helper waits for the peer");
        it.peer->stop();
        check(it.until([&] { it.peer->given_back(); return it.helper->over(); }, 100) && it.heard.back().op == AgentOp::finished && it.empty(), "then it is finished and has left nothing");
        const auto said = it.heard.size();
        it.step();
        check(it.heard.size() == said, "and says nothing more");
    }
    { // The peer is gone with a picture still out.
        World it;
        it.open().run(300'000);
        check(it.peer->begin(it.wanted()) && it.until([&] { return !it.empty(); }, 60), "a picture lies in the memory");
        it.slot_wire->cut = true;
        it.permitting = it.looking = false;
        it.agent.send(World::message(AgentOp::finish));
        check(it.until([&] { return it.helper->over(); }, 100) && it.empty() && !it.last(AgentOp::finished), "it wipes the memory, and does not call that finished");
    }
    { // The Agent is gone.
        World it;
        it.open().run(300'000);
        it.agent_wire->cut = true;
        const auto real = GetTickCount64();
        it.permitting = it.looking = false;
        while (!it.helper->over() && GetTickCount64() - real < 3'000) { *it.now += 10'000; it.helper->step(); it.peer->given_back(); Sleep(1); }
        const auto copies = it.stage->copies.load();
        check(it.helper->over() && it.empty(), "without the Agent the helper ends by itself");
        Sleep(20);
        check(it.stage->copies == copies, "and looks at nothing");
    }
    { // Something about the memory or the pipe is wrong.
        World it;
        it.attaches = false;
        it.open();
        it.run(50'000);
        check(it.helper->over() && !it.last(AgentOp::ready), "a helper without its memory is never ready");
    }
    { // A peer that meets something else than it asked for.
        World it;
        it.open().run(300'000);
        check(it.peer->begin(it.wanted()) && it.until([&] { return !it.empty(); }, 60), "a picture lies in the memory");
        it.memory[offsetof(SlotHeader, number)] ^= 1;
        std::optional<staff_peer::CaptureAnswer> answer;
        check(it.until([&] { answer = it.peer->finished(); return answer.has_value(); }, 60) && !answer->picture && !it.peer->begin(it.wanted()), "takes nothing and asks for nothing more");
    }
}

// Everything at random. Whatever arrives was allowed, is of its own screen, and the memory never keeps anything.
void chaos() {
    int got = 0, none = 0, accounts = 0;
    for (unsigned seed = 1; seed <= 24; ++seed) {
        std::mt19937 random(seed);
        const auto roll = [&](unsigned sides) { return random() % sides; };
        World it;
        it.open().run(200'000);
        std::uint64_t pending = 0;
        int front_of_ask = 0;
        bool busy = false;
        for (int turn = 0; turn < 400; ++turn) {
            if (!roll(25)) { // Windows goes somewhere else, and the Agent follows properly.
                it.stage->front = static_cast<int>(1 + roll(10));
                ++it.stage->switches;
                if (roll(2)) it.stage->winlogon = !it.stage->winlogon;
                it.see();
                it.permitting = false;
                it.revoke();
                pending = it.revision;
                ++it.context;
                ++it.stamp.generation;
                ++it.stamp.mapping;
            }
            if (pending && it.last(AgentOp::account) && it.last(AgentOp::account)->revision >= pending) { ++accounts; pending = 0; it.permitting = true; }
            if (!roll(60)) { ++it.stage->switches; } // There and back, and nobody but Windows knows.
            if (!busy && it.peer->begin(it.wanted())) { busy = true; front_of_ask = it.stage->front; }
            it.turn(5'000 + roll(20'000));
            if (auto answer = it.peer->finished()) {
                busy = false;
                if (answer->picture) { check(shows(answer, front_of_ask), "a picture is of the screen that it was asked for"); ++got; } else ++none;
            }
        }
        it.peer->stop();
        it.permitting = it.looking = false;
        it.agent.send(World::message(AgentOp::finish));
        check(it.until([&] { it.peer->given_back(); return it.helper->over(); }, 100) && it.empty(), "it always ends clean");
    }
    check(got > 300 && none > 50 && accounts > 150, "everything happened often: " + std::to_string(got) + ", " + std::to_string(none) + ", " + std::to_string(accounts));
}

// The helper's real end of its link with the Agent hears everything that an Agent may say, and nothing else.
void real_agent_end() {
    for (const bool wrong : {false, true}) {
        const auto name = L"\\\\.\\pipe\\8West.Frontera.HelperTests.Agent." + std::to_wstring(GetCurrentProcessId()) + (wrong ? L".a" : L".b");
        const HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS, 1, 4'096, 4'096, 0, nullptr);
        const HANDLE client = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        check(server != INVALID_HANDLE_VALUE && client != INVALID_HANDLE_VALUE, "a pipe");
        {
            AgentEnd helper(client, agent_id);
            records::RecordPipe agent(server, {'F', 'H', 'C', '1'}, link_header_bytes, link_max_bytes);
            std::uint32_t said = 0;
            const auto say = [&](AgentOp op) {
                auto made = World::message(op);
                made.helper = made.section_bytes = 1;
                made.peer_link = peer_id;
                made.section = made.revision = made.look = made.at = made.sequence = 1;
                made.session = 1;
                made.channel = 2;
                made.cancel = 3;
                made.role = agent_link::Role::secure;
                made.input_cancel = 4;
                auto record = agent_link::encode(made, agent_id, ++said);
                check(record.has_value(), "a record that may be written: " + std::to_string(static_cast<int>(op)));
                agent.send(std::move(*record));
            };
            const auto heard = [&](AgentOp op) { return WaitForSingleObject(helper.ready(), 2'000) == WAIT_OBJECT_0 && helper.next().value_or(World::message({})).op == op; };
            say(AgentOp::open);
            check(heard(AgentOp::open) && helper.send(World::message(AgentOp::ready)), "the link opens");
            for (const auto op : {AgentOp::permit, AgentOp::wake, AgentOp::keep, AgentOp::revoke}) { say(op); check(heard(op) && !helper.failed(), "the helper hears " + std::to_string(static_cast<int>(op))); }
            say(wrong ? AgentOp::page : AgentOp::finish);
            check(heard(AgentOp::finish) != wrong && helper.failed() == wrong, wrong ? "only a helper speaks of pages" : "and the last word");
        }
        CloseHandle(client);
        CloseHandle(server);
    }
}

// The real pipe and the real memory, as two processes would have them.
void real_ends() {
    const auto name = L"\\\\.\\pipe\\8West.Frontera.HelperTests." + std::to_wstring(GetCurrentProcessId());
    const HANDLE server = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS, 1, 4'096, 4'096, 0, nullptr);
    const HANDLE client = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    const std::size_t size = slot_header_bytes + 1920 * 1080 * 4;
    const HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, static_cast<DWORD>(size), nullptr);
    HANDLE look_only = nullptr;
    DuplicateHandle(GetCurrentProcess(), section, GetCurrentProcess(), &look_only, SECTION_MAP_READ, FALSE, 0);
    auto* memory = static_cast<std::uint8_t*>(MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, size));
    check(server != INVALID_HANDLE_VALUE && client != INVALID_HANDLE_VALUE && memory && look_only && !MapViewOfFile(look_only, FILE_MAP_WRITE, 0, 0, size), "the peer's handle cannot write");
    {
        PeerEnd helper(server, peer_id, true);
        staff_peer::control::Message given;
        given.op = staff_peer::control::Op::helper;
        given.section = reinterpret_cast<std::uintptr_t>(look_only);
        given.channel = reinterpret_cast<std::uintptr_t>(client);
        given.size = static_cast<std::uint32_t>(size);
        given.link = peer_id;
        auto peer = staff_peer::open_shared_helper(given);
        check(peer != nullptr, "the peer takes over its two handles");
        std::uint64_t slowest = 0;
        for (std::uint32_t number = 1; number <= 60; ++number) {
            const CaptureAsk ask{{1, 1}, number, 1, 1, 1920, 1080, Desktop::winlogon, true};
            LARGE_INTEGER began{}, ended{}, frequency{};
            QueryPerformanceFrequency(&frequency);
            check(peer->begin(ask), "asked");
            check(WaitForSingleObject(helper.ready(), 2'000) == WAIT_OBJECT_0, "the question arrives");
            const auto got = helper.next();
            check(got && got->ask == ask, "as it was said");
            std::memset(memory + slot_header_bytes, static_cast<int>(number), size - slot_header_bytes);
            QueryPerformanceCounter(&began);
            const SlotHeader header{slot_magic, number, number, 1920, 1080};
            std::memcpy(memory, &header, sizeof(header));
            SlotMessage reply;
            reply.op = SlotOp::answer;
            reply.ask = ask;
            reply.publication = number;
            reply.until = 5'000'000;
            reply.nonce.fill(static_cast<std::uint8_t>(number));
            check(helper.send(reply), "answered");
            std::optional<staff_peer::CaptureAnswer> answer;
            for (const auto until = GetTickCount64() + 5'000; !answer && GetTickCount64() < until;) {
                answer = peer->finished();
                if (const auto back = helper.next()) {
                    check(back->op == SlotOp::give_back && back->publication == number, "given back");
                    reply.op = SlotOp::wiped;
                    helper.send(reply);
                }
            }
            QueryPerformanceCounter(&ended);
            slowest = std::max<std::uint64_t>(slowest, (ended.QuadPart - began.QuadPart) * 1'000'000 / frequency.QuadPart);
            check(answer && answer->nonce == reply.nonce, "with the number that only the helper could know");
            check(answer && answer->until == 5'000 && answer->picture && answer->picture.pixels()[0] == number && answer->picture.pixels().back() == number, "the whole picture arrives");
        }
        std::cout << "shared memory: 60 whole pictures of 1920x1080, slowest " << slowest << " us from one process end to the other\n";
        SlotMessage wrong;
        wrong.op = SlotOp::ask;
        wrong.ask = {{1, 1}, 99, 1, 1, 64, 48, Desktop::winlogon, true};
        check(!helper.send(wrong), "the helper cannot speak for the peer");
        peer.reset();
        for (const auto until = GetTickCount64() + 2'000; !helper.failed() && GetTickCount64() < until;) Sleep(1);
        check(helper.failed(), "and hears when the peer is gone");
    }
    UnmapViewOfFile(memory);
    CloseHandle(section);
    CloseHandle(server);
}

} // namespace

int main(int count, char** values) {
    try {
        if (count != 2) throw std::runtime_error("Give the shared cases");
        shared(values[1]);
        slot_order();
        pictures();
        permissions();
        withdrawals();
        displays();
        endings();
        chaos();
        real_agent_end();
        real_ends();
        std::cout << "Frontera helper (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera helper (native) failed: " << error.what() << '\n';
        return 1;
    }
}
