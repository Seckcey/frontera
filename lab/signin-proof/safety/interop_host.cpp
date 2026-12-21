// TEST ONLY. The Windows host of the browser test: the real attempt, connection, sockets and encryption, the real link to a helper
// and the real part of the helper that types, with the real check of signatures. The Agent is played, and so is Windows: it shows
// plain colors and has a keyboard that only notes what arrives. Nothing here ever types. A key from the browser has to pass every
// check that there is. server/internal/tunnel/console_browser_test.go starts this and speaks to it in lines.
// Usage: interop_host <SHA-256 of the relay's certificate>

#include "../../../native/staff_console_attempt.hpp"
#include "../../../native/staff_peer_sockets.hpp"
#include "../../../native/staff_shared_helper.hpp"
#include "line_desktop.hpp"
#include "line_sockets.hpp"

#include <algorithm>
#include <atomic>
#include <deque>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <thread>

using namespace frontera;
using namespace frontera::staff_peer;
using control::Op;

// Test-only observations, on the attempt thread. No picture content, keys or
// identifiers leave the host. A sharpening tile changes the sharpness map,
// whereas a resting tile refreshes an unchanged picture at unchanged detail.
namespace frontera::staff_peer {
struct LinePictures {
    staff_console::FrameId last{};
    std::uint32_t tiles = 0, count = 0;
    bool outstanding = false;

    void observe(const ConsoleAttempt& peer) {
        if (outstanding && peer.shown_.id == last) {
            std::cout << "receipt " << count << ' ' << line_desktop::now() << std::endl;
            outstanding = false;
        }
        if (!peer.pending_ || peer.pending_->frame.id == last) return;
        const auto& before = peer.shown_.shown;
        const auto& after = peer.pending_->after;
        const auto sent = peer.counts_.tiles - tiles;
        const bool resting = sent == 1 && before && after && before->digests == after->digests && before->sharp == after->sharp;
        last = peer.pending_->frame.id;
        tiles = peer.counts_.tiles;
        outstanding = true;
        // Preserve the size-rule column for comparison with the earlier line logs. Only recovery limits remain.
        std::cout << "sample " << ++count << ' ' << line_desktop::now() << ' ' << peer.encoding_room_ << ' ' << peer.counts_.last_bytes
                  << " 0 " << peer.line_.recovering() << ' ' << resting << ' ' << sent << std::endl;
    }
};
}

namespace {

constexpr std::uint32_t width = 640, height = 400;

[[noreturn]] void quit(const std::string& why) { std::cout << "failed " << why << std::endl; ExitProcess(1); }

std::uint8_t color_of(std::uint32_t screen, int channel) { return static_cast<std::uint8_t>(30 + (screen * (37 + 48 * channel)) % 200); } // Blue, green, red.

struct Agent final : control::Port {
    std::deque<control::Message> waiting, heard;
    control::Order order;
    std::optional<control::Id> known;

    void say(control::Message message) { if (!order.next(message.op)) quit("Agent command out of order " + std::to_string(static_cast<int>(message.op))); waiting.push_back(std::move(message)); }
    std::optional<control::Message> next() override {
        if (waiting.empty()) return std::nullopt;
        auto message = std::move(waiting.front());
        waiting.pop_front();
        if (message.op == Op::open) known = control::Id{9, 8, 7};
        return message;
    }
    bool send(const control::Message& message) override { if (!order.next(message.op)) quit("the peer said something that it may not"); heard.push_back(message); return true; }
    bool failed() const override { return false; }
    const std::optional<control::Id>& attempt() const override { return known; }
};

std::uint64_t shared_now() { // The one clock that all programs of an attempt share.
    static const LONGLONG frequency = [] { LARGE_INTEGER value{}; QueryPerformanceFrequency(&value); return value.QuadPart; }();
    LARGE_INTEGER ticks{};
    QueryPerformanceCounter(&ticks);
    return static_cast<std::uint64_t>(ticks.QuadPart / frequency * 1'000'000 + ticks.QuadPart % frequency * 1'000'000 / frequency);
}

// What the played keyboard has heard, on which screen.
std::atomic<std::uint32_t> front{1};
std::mutex noting;
std::map<std::uint32_t, std::string> noted;

// Line runs exercise the ordinary desktop. Observe the synthetic key at the last
// boundary, after the real input checks. Do not count a dispatch as a delivery.
bool line_run = false;
std::int64_t start_ms = 0;
unsigned cycle_ms = 0;
struct Witness { std::uint64_t dispatched; bool stale; };
std::map<unsigned, Witness> keys;
std::deque<std::string> deliveries;
std::map<secure_console::LinkId, std::uint64_t> captures;
staff_console::FrameId painted{};
std::uint64_t captured = 0;

void observe(const secure_console::peer_link::Message& message, std::uint64_t now, staff_console::Stamp current) {
    using Kind = secure_console::peer_link::Op;
    if (message.op != Kind::paint && message.op != Kind::dispatch) return;
    const auto proof = staff_console::read_proof(message.proof);
    if (!proof) quit("test proof");
    const auto& m = proof->message;
    if (message.op == Kind::paint) {
        painted = m.frame;
        secure_console::LinkId nonce{};
        std::copy_n(painted.begin() + 8, nonce.size(), nonce.begin());
        captured = captures.at(nonce);
        captures.erase(nonce);
        return;
    }
    const auto action = staff_console::read_action(m.body);
    if (!action || !action->down || !action->character) return;
    const auto id = static_cast<unsigned>(action->character) - line_desktop::first_key;
    const bool stale = !captured || m.frame != painted || current != staff_console::Stamp{m.generation, m.mapping} ||
        now - captured >= 1'000'000 + std::uint64_t{proof->painted_ms} * 1'000;
    const std::scoped_lock held(noting);
    keys[id] = {now, stale};
}

struct Keys final : secure_console::Keyboard { // American, as far as the test needs it. The place of a key is its number here.
    std::optional<Place> find(wchar_t character) const override {
        if (character >= L'a' && character <= L'z') return Place{static_cast<std::uint16_t>(character - 32), false, false};
        if (character >= L'A' && character <= L'Z') return Place{static_cast<std::uint16_t>(character), true, false};
        if (character >= L'0' && character <= L'9') return Place{static_cast<std::uint16_t>(character), false, false};
        if (character == L'!') return Place{49, true, false};
        return std::nullopt;
    }
    std::uint16_t scan(std::uint16_t key) const override { return key; }
    std::optional<wchar_t> gives(std::uint16_t key, std::uint16_t, bool shift) const override {
        if (key >= 65 && key <= 90) return static_cast<wchar_t>(shift ? key : key + 32);
        if (key == 49 && shift) return L'!';
        return key >= 48 && key <= 57 && !shift ? std::optional(static_cast<wchar_t>(key)) : std::nullopt;
    }
};
const secure_console::FocusShape password_box{7, {42}, 50'004, true, true, {200, 150, 440, 180}};

struct Desk final : secure_console::InputDesk {
    secure_console::Pixel at;
    bool enter(secure_console::Desktop) override { return true; }
    bool settled(const secure_console::InputPermit& permit) override { return permit.context == front; }
    std::unique_ptr<secure_console::Keyboard> keyboard() override { return std::make_unique<Keys>(); }
    bool reachable(bool) override { return true; }
    bool modifiers_down(bool) override { return false; }
    bool is_down(const secure_console::Stroke&) override { return false; }
    std::optional<secure_console::Pixel> cursor() override { return at; }
    std::size_t send(std::span<const secure_console::Stroke> strokes) override {
        const std::scoped_lock held(noting);
        if (line_run) {
            for (const auto& stroke : strokes) {
                if (stroke.up || stroke.kind != secure_console::Stroke::Kind::unicode) continue;
                const auto id = static_cast<unsigned>(stroke.code) - line_desktop::first_key;
                const auto found = keys.find(id);
                const bool stale = found == keys.end() || found->second.stale || shared_now() - found->second.dispatched >= 250'000;
                deliveries.push_back("key " + std::to_string(id) + " " + std::to_string(line_desktop::now()) + (stale ? " 1" : " 0"));
            }
            return strokes.size();
        }
        auto& all = noted[front];
        for (const auto& stroke : strokes) {
            using Kind = secure_console::Stroke::Kind;
            if (stroke.kind == Kind::move) { at = {stroke.x, stroke.y}; all += "m"; continue; }
            all += (stroke.up ? "-" : "+") + std::string(stroke.kind == Kind::button ? "b" : "") + std::to_string(stroke.code);
        }
        return strokes.size();
    }
};

struct Focus final : secure_console::FocusSource {
    std::optional<secure_console::FocusShape> read(secure_console::Desktop, const secure_console::LayoutIdentity&) override { return password_box; }
    secure_console::FocusReading after(secure_console::Desktop, const secure_console::LayoutIdentity&) override { return {password_box, true, false}; }
};

// Both ends of the real link, in one process. Each end holds the other one to the order, and every record is really written and read.
using SlotMessage = secure_console::peer_link::Message;
using SlotOp = secure_console::peer_link::Op;
struct Wire { std::deque<records::Buffer> to_helper, to_peer; };
struct End final : secure_console::PeerPort {
    std::shared_ptr<Wire> wire;
    bool helper;
    secure_console::peer_link::Order order;
    std::uint32_t sent = 0, received = 0;
    const secure_console::LinkId link{3};
    End(std::shared_ptr<Wire> on, bool is_helper) : wire(std::move(on)), helper(is_helper) {}
    std::optional<SlotMessage> next() override {
        auto& from = helper ? wire->to_helper : wire->to_peer;
        if (from.empty()) return std::nullopt;
        auto message = secure_console::peer_link::decode(from.front(), link, ++received);
        from.pop_front();
        if (!message || !order.next(*message)) quit("something arrived between peer and helper that does not follow");
        return message;
    }
    bool send(const SlotMessage& message) override {
        auto record = secure_console::peer_link::encode(message, link, sent + 1);
        if (!record || !order.next(message)) return false;
        ++sent;
        (helper ? wire->to_peer : wire->to_helper).push_back(std::move(*record));
        return true;
    }
    bool failed() const override { return false; }
};

// The helper's side. The Agent's leave comes to it directly, and never over the peer.
struct Helper {
    std::shared_ptr<Wire> wire = std::make_shared<Wire>();
    std::vector<std::uint8_t> memory = std::vector<std::uint8_t>(secure_console::slot_header_bytes + std::size_t{width} * height * 4);
    End link{wire, true};
    secure_console::InputLane input{secure_console::console_input([] { return std::make_unique<Desk>(); }, [] { return std::make_unique<Focus>(); }, shared_now, secure_console::signed_by), [this](const SlotMessage& news) { return !closed && link.send(news); }};
    std::optional<CaptureAsk> ask;
    secure_console::InputPermit leave;
    std::uint64_t asked_at = 0;
    std::uint32_t publication = 0, out = 0;
    bool stopping = false, closed = false;

    static secure_console::LayoutIdentity display() { return {1, 0, 1, L"played", 0, 0, width, height, 1, 96}; }
    void permit(const staff_console::Stamp& stamp, std::uint32_t context, const staff_console::Key32& manifest, const staff_console::Key32& viewer) {
        leave = {stamp, staff_console::ScreenKind::sign_in, false, true, 2, 5, context, context, secure_console::Desktop::winlogon, display(), shared_now() + 250'000, manifest, viewer, [] { return false; }, nullptr};
        if (line_run) {
            leave.kind = staff_console::ScreenKind::ordinary;
            leave.desktop = secure_console::Desktop::standard;
            leave.page_revision = 0;
            leave.panel_proof = [] { return std::optional<std::uint64_t>(0); };
            leave.interruptions = [] { return std::uint64_t{0}; };
        }
        input.permit(leave);
    }
    void step() {
        const auto now = shared_now();
        while (const auto message = link.next()) {
            if (line_run) observe(*message, now, leave.stamp);
            if (input.heard(*message, now)) continue;
            if (message->op == SlotOp::ask) { ask = message->ask; asked_at = now; }
            if (message->op == SlotOp::give_back) {
                std::fill(memory.begin(), memory.end(), std::uint8_t{0});
                out = 0;
                SlotMessage news;
                news.op = SlotOp::wiped;
                news.publication = message->publication;
                link.send(news);
            }
        }
        // Like the real one, it shows a screen only with leave for that very screen, which is also what opens it for input. Nobody waits for that for ever.
        const bool may = ask && leave.stamp == ask->stamp && now < leave.until;
        if (ask && (stopping || now - asked_at >= (may ? 20'000u : 500'000u))) {
            SlotMessage news;
            news.op = SlotOp::answer;
            news.ask = *std::exchange(ask, std::nullopt);
            if (!stopping && may && news.ask.context == front) {
                const secure_console::SlotHeader header{secure_console::slot_magic, ++publication, news.ask.number, width, height};
                std::memcpy(memory.data(), &header, sizeof(header));
                if (line_run) line_desktop::draw(memory.data() + secure_console::slot_header_bytes, line_desktop::tick(start_ms, cycle_ms));
                else for (std::size_t at = 0; at < std::size_t{width} * height * 4; ++at) memory[secure_console::slot_header_bytes + at] = at % 4 == 3 ? 255 : color_of(front, static_cast<int>(at % 4));
                news.publication = out = publication;
                news.until = now + 200'000;
                crypto::random(news.nonce);
                secure_console::InputPicture picture;
                picture.ref = {{}, 2, 5, secure_console::Desktop::winlogon, news.ask.stamp, news.ask.context, display(), news.ask.number, 0, news.until};
                picture.nonce = news.nonce;
                picture.began_at = asked_at;
                picture.page_revision = news.ask.context;
                picture.focus = password_box;
                if (line_run) {
                    picture.ref.desktop = secure_console::Desktop::standard;
                    picture.page_revision = 0;
                    picture.focus.reset();
                    captures[news.nonce] = asked_at;
                }
                picture.unbroken = [was = front.load()] { return front == was; };
                input.published(picture);
            }
            link.send(news);
        }
        input.step(now);
        if (stopping && !closed && !ask && !out && input.settled()) {
            SlotMessage last;
            last.op = SlotOp::closing;
            closed = link.send(last);
        }
    }
    void finish() { if (!std::exchange(stopping, true)) input.stop(shared_now()); }
};

std::mutex reading;
std::deque<std::string> lines;

} // namespace

int main(int count, char** values) {
    const bool bridged = count == 3 && std::string_view(values[2]) == "line-pipe";
    line_run = bridged || (count == 3 && std::string_view(values[2]) == "line");
    std::array<std::uint8_t, 32> certificate{};
    if ((count != 2 && !line_run) || std::strlen(values[1]) != 64 || !crypto::ready()) quit("start");
    for (std::size_t at = 0; at < 32; ++at) certificate[at] = static_cast<std::uint8_t>(std::stoi(std::string(values[1] + 2 * at, 2), nullptr, 16));
    SocketOptions options;
    options.use_proxy = false;
    options.test_certificate = certificate;
    LineSockets pipes;
    pipes.monotonic = [] { return static_cast<double>(shared_now()) / 1'000; };
    auto win = bridged ? nullptr : std::make_unique<PeerSockets>(options);
    TransportPort& sockets = win ? static_cast<TransportPort&>(*win) : static_cast<TransportPort&>(pipes);
    Agent agent;
    Helper helper;
    auto attempt = std::make_unique<ConsoleAttempt>(agent, sockets, [&](const control::Message&) { return std::make_unique<SharedHelper>(std::make_unique<End>(helper.wire, false), helper.memory); });

    std::thread([] { for (std::string line; std::getline(std::cin, line);) { const std::scoped_lock held(reading); lines.push_back(line); } ExitProcess(3); }).detach();

    const auto made = [](Op op) { control::Message message; message.op = op; return message; };
    auto open = made(Op::open);
    open.enrollment = 4;
    open.connection.fill(6);
    agent.say(open);

    std::uint64_t version = 0;
    LinePictures pictures;
    double last_permit = -1e9, last_gap = 0, longest_gap = 0;
    bool active = false, stopping = false, suspended = false;
    bool accounted = false, ended = false;
    crypto::Key authority{};
    staff_console::Key32 manifest{}, viewer{}; // As the Agent finds them in what the relay's authority has signed.
    staff_console::Stamp screen;
    std::uint32_t screen_shows = 0, told = 0;
    while (true) {
        while (win && attempt->transport() && win->deliver(*attempt->transport())) {}
        const auto now = sockets.now().monotonic;
        if (active && !stopping && now - last_permit >= 80) {
            if (last_permit >= 0) {
                last_gap = now - last_permit;
                longest_gap = std::max(longest_gap, last_gap);
            }
            auto permit = made(Op::permit);
            permit.permit = {++version, static_cast<std::uint64_t>(now * 1'000), static_cast<std::uint64_t>((now + 400) * 1'000), true, true,
                             {true, 2, staff_console::Lock::locked, 1, false, staff_console::Desktop::winlogon, false, front, 5, 3, width, height, staff_console::Coverage::milepost_only}};
            if (line_run) {
                permit.permit.seen.lock = staff_console::Lock::unlocked;
                permit.permit.seen.desktop = staff_console::Desktop::standard;
                permit.permit.seen.coverage = staff_console::Coverage::local_verified;
            }
            agent.say(permit);
            last_permit = now;
            if (screen.mapping && screen_shows == front) helper.permit(screen, screen_shows, manifest, viewer);
            else helper.input.withdraw(shared_now());
        }
        attempt->step();
        if (line_run) pictures.observe(*attempt);
        helper.step();
        if (line_run && suspended != attempt->suspended()) {
            suspended = attempt->suspended();
            std::cout << "pause " << line_desktop::now() << ' ' << suspended << std::endl;
        }
        { // P, a, 7, !, Backspace and Enter after a click, with the Shift that each one needs. Everything else is wrong.
            const std::scoped_lock held(noting);
            while (!deliveries.empty()) {
                std::cout << deliveries.front() << std::endl;
                deliveries.pop_front();
            }
            const std::string right = "m+b0-b0m" "+16+80-80-16" "+65-65" "+55-55" "+16+49-49-16" "+8-8" "+13-13";
            for (const auto& [on, all] : noted) if (on > told && (all.size() >= right.size() || !right.starts_with(all))) {
                std::cout << "typed " << on << (all == right ? " right" : " wrong " + all) << std::endl;
                told = on;
            }
        }
        for (; !agent.heard.empty(); agent.heard.pop_front()) {
            const auto& news = agent.heard.front();
            if (news.op == Op::evidence && news.kind == 1) {
                const auto envelope = open_envelope(news.envelope, authority);
                const auto key = envelope && envelope->fields.text("viewerSign") ? key_from(*envelope->fields.text("viewerSign")) : std::nullopt;
                if (!key) quit("manifest");
                manifest = crypto::sha256(envelope->body);
                viewer = *key;
            }
            if (news.op == Op::screen) { screen = {news.generation, news.mapping}; screen_shows = news.mapping ? front.load() : 0; helper.input.withdraw(shared_now()); }
            if (news.op == Op::keys) std::cout << "keys " << attempt->transport()->exchange_key() << ' ' << attempt->transport()->signing_key() << std::endl;
            if (news.op == Op::begun) {
                auto given = made(Op::helper);
                given.helper = 5;
                given.process = given.size = 1;
                given.section = 1;
                given.channel = 2;
                given.link.fill(3);
                agent.say(given);
                active = true;
            }
            if (news.op == Op::screen && news.mapping) std::cout << "screen " << news.generation << ' ' << +color_of(front, 2) << ' ' << +color_of(front, 1) << ' ' << +color_of(front, 0) << std::endl;
            if (news.op == Op::closing) {
                stopping = true;
                helper.finish();
                // A signed Stop says how cleanup ended. Preserve what started it
                // independently, including scheduling gaps in this synthetic Agent.
                if (line_run) {
                    const auto age = last_permit < 0 ? 0.0 : static_cast<double>(news.until) / 1'000 - last_permit;
                    // The previous permit is checked before the next one is accepted.
                    std::cout << "closing " << news.trigger << ' ' << static_cast<std::int64_t>(std::max(last_gap, age))
                              << ' ' << static_cast<std::int64_t>(std::max(longest_gap, age)) << std::endl;
                }
            }
            if (news.op == Op::account) {
                auto release = made(Op::release);
                release.generation = news.generation;
                const auto account = helper.input.account(); // The helper's own word, and not the peer's.
                release.complete = news.complete && account.work_settled && account.inputs_released && !account.delivery_doubted && account.started == account.finished;
                agent.say(release);
                accounted = true;
                std::cout << "account " << (release.complete ? "complete" : "incomplete") << std::endl;
            }
            if (news.op == Op::ended) {
                std::cout << "ended " << (news.is_signed ? "signed " : "unsigned ") << (news.confirmed ? "confirmed " : "unconfirmed ") << news.why << std::endl;
                ended = true;
            }
            // An abrupt lane failure can report the end before the helper has
            // settled. The test Agent must not finish ahead of its account.
            if ((news.op == Op::ended || news.op == Op::account) && ended && accounted) agent.say(made(Op::finish));
            if (news.op == Op::finished) std::cout << "finished" << std::endl;
        }
        if (attempt->over()) break;
        std::optional<std::string> line;
        { const std::scoped_lock held(reading); if (!lines.empty()) { line = lines.front(); lines.pop_front(); } }
        if (line) {
            std::istringstream words(*line);
            std::string word;
            words >> word;
            if (word == "begin") {
                auto begin = made(Op::begin);
                begin.run.fill(1);
                begin.begin.fill(2);
                words >> begin.session >> begin.binding >> begin.authority >> begin.hard_expiry >> begin.viewer_origin >> begin.socket_target >> begin.control_ticket >> begin.media_ticket;
                // This loopback fixture and its relay run on the same test computer.
                begin.sampled_us = shared_now();
                begin.relay_ms = static_cast<std::uint64_t>(sockets.now().wall);
                const auto key = key_from(begin.authority);
                if (!words || !key) quit("begin");
                authority = *key;
                agent.say(begin);
            } else if (word == "socket" && bridged) {
                if (attempt->transport() && !pipes.receive(*attempt->transport(), words)) quit("line pipe");
            } else if (word == "line" && line_run) {
                words >> start_ms >> cycle_ms;
            } else if (word == "show") {
                std::uint32_t next = 0;
                words >> next;
                front = next;
            } else if (word == "stop" && !stopping) {
                stopping = true;
                helper.finish();
                auto stop = made(Op::stop);
                stop.reason = 1;
                agent.say(stop);
            }
        }
        if (win) WaitForSingleObject(win->ready(), 2);
        else if (!line) Sleep(1);
    }
    if (win) win->flushed(1'000);
    attempt.reset();
    std::cout.flush();
    ExitProcess(0); // The reading thread still waits for a line.
}
