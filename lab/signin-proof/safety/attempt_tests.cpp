// Tests for one whole attempt inside the media peer: the real order of things, connection, encoder and Agent messages, with a
// played Agent, helper, relay and viewer. Time is made up, so every limit is exact. Drawn pictures only.

#include "../../../native/staff_console_attempt.hpp"
#include "fake_viewer.hpp"

#include <deque>
#include <iostream>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <sstream>

using namespace frontera;
using namespace frontera::staff_peer;
using control::Op;
using staff_console::Coverage;
using staff_console::Desktop;
using staff_console::Lock;
using staff_console::Observation;
using testing::token;
using TestPort = testing::Port;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

const LaunchId launch{1, 2, 3};
const control::Id attempt_id{9, 8, 7};

// The Agent's end. Everything goes through the real records, so nothing can be said here that could not be sent.
struct FakeAgent final : control::Port {
    std::deque<control::Message> waiting;
    std::vector<control::Message> heard;
    control::Order order;
    std::uint32_t sent = 0, received = 0;
    std::optional<control::Id> known;
    bool gone = false;

    void say(const control::Message& message) {
        const auto bytes = control::encode(message, launch, attempt_id, ++sent);
        check(bytes && order.next(message.op), "the Agent says only what it may");
        waiting.push_back(*control::decode(*bytes, launch, attempt_id, sent));
    }
    std::optional<control::Message> next() override {
        if (waiting.empty()) return std::nullopt;
        auto message = std::move(waiting.front());
        waiting.pop_front();
        if (message.op == Op::open) known = attempt_id;
        return message;
    }
    bool send(const control::Message& message) override {
        if (gone) return false;
        const auto bytes = control::encode(message, launch, attempt_id, received + 1);
        check(bytes.has_value() && order.next(message.op), "the peer says only what it may: " + std::to_string(static_cast<int>(message.op)));
        ++received;
        heard.push_back(*control::decode(*bytes, launch, attempt_id, received));
        return true;
    }
    bool failed() const override { return gone; }
    const std::optional<control::Id>& attempt() const override { return known; }
    std::optional<control::Message> last(Op op) const {
        for (auto it = heard.rbegin(); it != heard.rend(); ++it) if (it->op == op) return *it;
        return std::nullopt;
    }
    int count(Op op) const { return static_cast<int>(std::count_if(heard.begin(), heard.end(), [&](const auto& it) { return it.op == op; })); }
};

using Content = std::vector<std::uint8_t>; // One color for each tile of a screen, or one for all of it.

// What Windows shows. The helper sees it at once, the Agent a little later.
struct Stage {
    int front = 1, shade = 0; // The shade makes another picture of the same screen.
    std::map<std::uint32_t, std::uint8_t> patches; // Other tiles of it.
    bool hangs = false, refuses = false, wrong = false, ordinary = false;
    double takes_ms = 20, lasts_ms = 1e9; // How long a picture is good, from when it was asked for.
    int asked = 0, given = 0, live = 0;
    struct Taken { Content content; double begun = 0; };
    std::map<std::uint8_t, Taken> taken; // By the first byte of the helper's own number for it.

    // What the helper does with the technician's keys.
    struct Key { staff_console::Stamp stamp; std::uint32_t number = 0; std::uint64_t until = 0; std::string text; std::uint32_t painted_ms = 0; };
    std::vector<Key> keys, typed; // Every event that came, and those that Windows has got.
    std::vector<staff_console::Stamp> paints;
    std::deque<staff_console::Delivery> outcomes; // For the next ones. Delivered when it is empty.
    std::deque<secure_console::InputPlacement> placements;
    std::set<std::uint32_t> down; // What is held.
    double types_ms = 5, settles_ms = 0, lets_go_ms = 5;
    bool types = true, settles = true, loses = false, shuts = false, lets_go = true;
    int left = 0, suspends = 0, gaps = 0;

    Content content(std::uint32_t width, std::uint32_t height) const {
        Content all(std::max(1u, staff_console::tile_count(width, height)), static_cast<std::uint8_t>(front % 12 * 20 + 10 + shade));
        for (const auto& [tile, color] : patches) if (tile < all.size()) all[tile] = color;
        return all;
    }
};

// Looks only at the screen that it was asked for, and gives nothing when Windows has moved on. With the keys it follows the rules of
// the real one: it counts every event, it types only on the picture that was painted last, and after a silence only on a new one.
struct FakeHelper final : HelperPort {
    Stage& stage;
    TestPort& clock;
    std::optional<CaptureAsk> work;
    double ready = 0, until = 0, begun = 0;
    bool stopped = false;

    FakeHelper(Stage& on, TestPort& time) : stage(on), clock(time) { ++stage.live; }
    ~FakeHelper() override { --stage.live; }
    bool begin(const CaptureAsk& ask) override {
        check(!work && !stopped, "one picture at a time");
        ++stage.asked;
        if (stage.refuses) return false;
        work = ask;
        begun = clock.time.monotonic;
        ready = begun + stage.takes_ms;
        until = begun + stage.lasts_ms;
        return true;
    }
    std::optional<CaptureAnswer> finished() override {
        if (!work || stage.hangs || (!stopped && clock.time.monotonic < ready)) return std::nullopt;
        CaptureAnswer answer{*std::exchange(work, std::nullopt), {}, until, {}};
        answer.nonce.fill(static_cast<std::uint8_t>(stage.asked % 255 + 1));
        if (static_cast<int>(answer.ask.context) == stage.front && !stopped) {
            const auto width = answer.ask.width, height = answer.ask.height;
            answer.picture.reserve(width, height);
            const auto pixels = answer.picture.pixels();
            const auto content = stage.content(width, height);
            std::fill(pixels.begin(), pixels.end(), static_cast<std::uint8_t>(stage.front % 12 * 20 + 10 + stage.shade));
            for (std::uint32_t at = 0; at < content.size(); ++at)
                if (const auto place = staff_console::tile_rect(width, height, at); place && stage.patches.contains(at))
                    for (auto row = place->top; row < place->top + place->height; ++row) std::fill_n(pixels.begin() + (std::size_t{row} * width + place->left) * 4, place->width * 4, content[at]);
            stage.taken[answer.nonce[0]] = {content, begun};
            ++stage.given;
        }
        if (stage.wrong) answer.ask.number += 1;
        return answer;
    }
    void stop() override { stopped = true; leave_input(); }
    bool given_back() override { return !work || (stopped && !stage.hangs); }

    struct Event { std::uint32_t number = 0; double ready = 0; bool counts = false; std::optional<staff_console::InputAction> action; Stage::Key key; };
    std::optional<staff_console::Stamp> screen;
    std::optional<std::pair<staff_console::FrameId, double>> acknowledged; // And when that picture was begun.
    std::deque<Event> under_way;
    std::uint32_t sequence = 0;
    bool left = false;
    double left_at = 0, silent_at = -1;
    std::optional<double> letting_go;
    bool painted(staff_console::Stamp stamp, View proof) override {
        const auto read = staff_console::read_proof(proof);
        check(read && read->message.op == staff_console::Op::ack && read->message.generation == stamp.generation, "the helper gets exactly what the viewer signed");
        check(input_settled() || screen == stamp, "no other screen before the last one is settled");
        if (stopped || left) return false;
        if (screen != stamp) { sequence = 0; silent_at = -1; acknowledged.reset(); }
        screen = stamp;
        const auto& picture = stage.taken.at(read->message.frame[8]);
        if (picture.begun > silent_at) acknowledged = {read->message.frame, picture.begun};
        stage.paints.push_back(stamp);
        return true;
    }
    bool dispatch(staff_console::Stamp stamp, std::uint32_t number, std::uint64_t until_us, View proof) override {
        if (stopped || screen != stamp || left || stage.shuts) return false;
        const auto read = staff_console::read_proof(proof);
        check(read && read->message.op == staff_console::Op::input, "every event comes with what the viewer signed");
        check(static_cast<double>(until_us) <= (clock.time.monotonic + 250) * 1'000 && (stage.keys.empty() || number == stage.keys.back().number + 1), "each with its own number and an end");
        check(static_cast<double>(until_us) > clock.time.monotonic * 1'000, "and nothing is sent without leave");
        if (read->message.input_sequence != ++sequence) { ++stage.gaps; stage.shuts = true; }
        Event event{number, clock.time.monotonic + stage.types_ms, false, staff_console::read_action(read->message.body), {stamp, number, until_us, std::string(read->message.body.begin(), read->message.body.end()), read->painted_ms}};
        const bool fits = acknowledged && read->message.frame == acknowledged->first;
        event.counts = fits && !letting_go && !stage.shuts && event.action && clock.time.monotonic - acknowledged->second - read->painted_ms < 1'000;
        if (!event.counts) {
            event.ready = clock.time.monotonic;
            if (!stage.ordinary && !(event.action && event.action->kind == staff_console::InputAction::Kind::move)) stage.shuts = true; // Nobody goes on with half a password.
        }
        stage.keys.push_back(event.key);
        under_way.push_back(std::move(event));
        return true;
    }
    std::optional<InputAnswer> answered() override {
        if (under_way.empty() || (under_way.front().counts && (!stage.types || clock.time.monotonic < under_way.front().ready))) return std::nullopt;
        const auto event = std::move(under_way.front());
        under_way.pop_front();
        InputAnswer answer{*screen, event.number, event.counts ? staff_console::Delivery::delivered : staff_console::Delivery::refused, {}};
        if (!event.counts) return answer;
        if (!stage.outcomes.empty()) { answer.delivery = stage.outcomes.front(); stage.outcomes.pop_front(); }
        if (answer.delivery != staff_console::Delivery::delivered) return answer;
        if (!stage.placements.empty()) { answer.placement = stage.placements.front(); stage.placements.pop_front(); }
        stage.typed.push_back(event.key);
        using Kind = staff_console::InputAction::Kind;
        if (event.action->kind == Kind::release) stage.down.clear();
        if ((event.action->kind == Kind::key || event.action->kind == Kind::button) && !event.action->tap(stage.ordinary)) {
            if (event.action->down) stage.down.insert(event.action->slot()); else stage.down.erase(event.action->slot());
        }
        if (answer.placement != secure_console::InputPlacement::same) { stage.down.clear(); stage.shuts = true; }
        return answer;
    }
    bool suspend() override {
        if (stopped || !screen || left || stage.shuts || letting_go) return false;
        ++stage.suspends;
        letting_go = clock.time.monotonic + stage.lets_go_ms;
        silent_at = clock.time.monotonic;
        acknowledged.reset();
        for (auto& event : under_way) event.counts = false;
        return true;
    }
    bool let_go() override {
        if (!letting_go || !stage.lets_go || !under_way.empty() || clock.time.monotonic < *letting_go) return false;
        letting_go.reset();
        stage.down.clear();
        return true;
    }
    void leave_input() override { if (screen && !std::exchange(left, true)) { left_at = clock.time.monotonic; ++stage.left; } }
    bool input_closed() override { if (screen && stage.shuts) leave_input(); return screen && stage.shuts; }
    bool input_settled() override {
        if (screen && left && under_way.empty() && stage.settles && clock.time.monotonic >= left_at + stage.settles_ms) { screen.reset(); left = stage.shuts = false; letting_go.reset(); stage.down.clear(); }
        return !screen;
    }
    bool input_lost() override { return stage.loses; }
};

// An encoder that reads the color of every tile and writes it down. It follows the real one's interface: whole pictures, tiles over what
// the viewer shows, and every other outcome on demand.
struct Script {
    std::mutex lock;
    std::deque<Encoding> next; // Instead of what would come.
    std::size_t whole_bytes = 2'000, tile_bytes = 500, most_tiles = 4;
    int asked = 0;
    std::size_t last_room = 0;
    bool last_due = false, last_tiles = false;
};
Encode fake_encoder(std::shared_ptr<Script> script) {
    return [script](const EncodeTask& task, const std::function<bool()>& wanted) {
        const std::scoped_lock held(script->lock);
        ++script->asked;
        script->last_room = task.room;
        script->last_due = task.due;
        script->last_tiles = task.tiles;
        EncodedPicture made;
        if (!wanted()) { made.outcome = Encoding::cancelled; return made; }
        if (!script->next.empty()) {
            made.outcome = script->next.front();
            script->next.pop_front();
            return made;
        }
        const auto width = task.picture.width(), height = task.picture.height();
        const auto tiles = task.tiles ? staff_console::tile_count(width, height) : 0;
        auto after = std::make_shared<Shown>();
        after->width = width;
        after->height = height;
        for (std::uint32_t at = 0; at < std::max(1u, tiles); ++at) {
            const auto place = tiles ? *staff_console::tile_rect(width, height, at) : staff_console::TileRect{0, 0, width, height};
            TileDigest digest{};
            digest[0] = task.picture.pixels()[(std::size_t{place.top} * width + place.left) * 4];
            after->digests.push_back(digest);
        }
        after->sharp.assign(after->digests.size(), 0);
        const bool over = task.shown && task.shown->width == width && task.shown->height == height && task.shown->digests.size() == after->digests.size();
        std::vector<std::uint16_t> chosen;
        if (over) {
            after->sharp = task.shown->sharp;
            for (std::uint16_t at = 0; at < after->digests.size(); ++at) if (after->digests[at] != task.shown->digests[at]) chosen.push_back(at);
        }
        if (over && chosen.empty() && !task.due && (!tiles || task.shown->all_sharp())) { made.outcome = Encoding::unchanged; return made; }
        if (tiles && over && chosen.size() <= script->most_tiles) {
            for (std::uint16_t at = 0; at < tiles && chosen.size() < script->most_tiles; ++at) if (!after->sharp[at] && std::find(chosen.begin(), chosen.end(), at) == chosen.end()) chosen.push_back(at);
            if (chosen.empty()) chosen.push_back(0);
            std::sort(chosen.begin(), chosen.end());
            for (const auto at : chosen) {
                std::vector<std::uint8_t> data(script->tile_bytes, 1);
                data[0] = after->digests[at][0];
                made.tiles.push_back({at, staff_console::TileFormat::png, std::move(data)});
                after->sharp[at] = 1;
            }
            made.outcome = Encoding::tiles;
        } else {
            std::fill(after->sharp.begin(), after->sharp.end(), std::uint8_t{0});
            made.jpeg = Jpeg(std::max(script->whole_bytes, after->digests.size()));
            for (std::size_t at = 0; at < after->digests.size(); ++at) made.jpeg.raw()[at] = after->digests[at][0];
            made.outcome = Encoding::whole;
            made.width = width;
            made.height = height;
        }
        made.after = std::move(after);
        return made;
    };
}

// The lanes between the host, the relay and the viewer. Everything arrives in its order and after its time, and nothing while its lane is
// silent. Then all of it comes at once.
enum Side { viewer_side, host_side };
struct Lines {
    TestPort& clock;
    std::deque<std::pair<double, std::function<void()>>> ways[2][2][2]; // The side, the lane, and to the relay or from it.
    bool silent[2][2] = {};
    double delay[2] = {};
    bool moving = false;

    explicit Lines(TestPort& time) : clock(time) {}
    void send(Side side, Lane lane, bool from_relay, std::function<void()> act) {
        ways[side][static_cast<int>(lane)][from_relay].emplace_back(clock.time.monotonic + delay[side], std::move(act));
        move();
    }
    void move() {
        if (moving) return;
        moving = true;
        for (bool some = true; std::exchange(some, false);)
            for (int side = 0; side < 2; ++side) for (int lane = 0; lane < 2; ++lane) for (auto& way : ways[side][lane])
                while (!silent[side][lane] && !way.empty() && way.front().first <= clock.time.monotonic) {
                    const auto act = std::move(way.front().second);
                    way.pop_front();
                    act();
                    some = true;
                }
        moving = false;
    }
    void hush(Side side, bool quiet, bool control = true, bool media = true) {
        if (control) silent[side][0] = quiet;
        if (media) silent[side][1] = quiet;
        move();
    }
};

struct World {
    TestPort port;
    testing::Relay relay{port};
    Lines lines{port};
    FakeAgent agent;
    Stage stage;
    std::shared_ptr<Script> script = std::make_shared<Script>();
    std::unique_ptr<ConsoleAttempt> attempt;
    int believed = 1;             // The screen that the Agent has noticed.
    std::uint64_t version = 0;
    std::uint32_t helper = 5;
    bool talking = true, renewing = true, reading = true, painting = true, clearing = true, controls = true;
    std::uint32_t typed = 0; // The viewer's own count on this screen.
    std::optional<std::uint32_t> elapsed; // Instead of the usual time of an event.
    double painted_at = 0;
    double last_permit = -1e9, renew_ms = 1'000;
    std::int64_t valid = 20'000;
    std::map<std::uint64_t, int> permits;        // What each version said is in front.
    std::map<std::uint32_t, int> screens;        // What each generation showed, from the Agent's own list.
    std::uint32_t viewer_generation = 0, viewer_mapping = 0;
    std::optional<staff_console::FrameRef> received, acknowledged; // The last picture, and the last one that the viewer has painted and answered.
    int shown = 0, pictures = 0;
    bool stop_asked = false, joined = false, helpers_clean = true, releases = true, released = false;
    std::size_t heard = 0;

    const bool real; // Windows' own encoder.
    explicit World(bool real_encoder = false) : real(real_encoder) {
        attempt = std::make_unique<ConsoleAttempt>(agent, port, [this](const control::Message&) { return std::make_unique<FakeHelper>(stage, port); }, real ? windows_encoder() : fake_encoder(script));
        relay.by_media = [this](std::function<void()> act) { lines.send(viewer_side, Lane::media, false, [this, act = std::move(act)] { lines.send(host_side, Lane::media, true, act); }); };
    }
    World(const World&) = delete;
    World& operator=(const World&) = delete;
    static control::Message message(Op op) { control::Message made; made.op = op; return made; }

    std::optional<Observation> sees; // Instead of the usual one.
    Observation seen() const {
        if (sees) return *sees;
        Observation made{true, 2, Lock::locked, 1, false, Desktop::winlogon, false, static_cast<std::uint32_t>(believed), helper, 3, 64, 48, Coverage::milepost_only};
        return made;
    }
    void permit(double age = 0, bool view = true) {
        auto made = message(Op::permit);
        made.permit = {++version, static_cast<std::uint64_t>((port.time.monotonic - age) * 1'000), static_cast<std::uint64_t>((port.time.monotonic + static_cast<double>(valid)) * 1'000), view, view && controls, seen()};
        permits[version] = believed;
        last_permit = port.time.monotonic;
        agent.say(made);
    }
    void open() {
        auto made = message(Op::open);
        made.enrollment = 4;
        made.connection.fill(6);
        agent.say(made);
        attempt->step();
        check(agent.last(Op::keys) && attempt->transport(), "the peer answers with its keys");
    }
    void begin() {
        auto made = message(Op::begin);
        made.run.fill(1);
        made.begin.fill(2);
        made.session = relay.scope.session;
        made.binding = relay.scope.binding;
        made.authority = relay.scope.authority_key;
        made.hard_expiry = static_cast<std::uint64_t>(relay.scope.hard_expiry);
        made.viewer_origin = relay.scope.viewer_origin;
        made.socket_target = relay.scope.socket_target;
        made.control_ticket = token(3);
        made.media_ticket = token(4);
        agent.say(made);
        attempt->step();
        check(agent.last(Op::begun)->begin == made.begin, "and takes the bootstrap");
    }
    void give_helper(std::uint32_t number) {
        helper = number;
        auto made = message(Op::helper);
        made.helper = number;
        made.process = 1;
        made.section = 1;
        made.size = 1;
        made.channel = 2;
        made.link.fill(3);
        agent.say(made);
    }
    World& start() {
        open();
        begin();
        give_helper(5);
        permit();
        relay.join(*attempt->transport());
        host_asked = viewer_asked = port.time.monotonic;
        noticed = visible = port.media.size();
        joined = true;
        attempt->step();
        check(agent.last(Op::evidence)->kind == 1 && agent.count(Op::granted) == 1, "the Agent gets the manifest and the first grant");
        return *this;
    }
    bool active() const { return attempt->transport() && attempt->transport()->phase() == TransportPhase::active; }

    // Each side gets its lease from the relay: a question, the answer, and the lease, one after another over its own control lane. The
    // viewer then shows its one to the host.
    double host_asked = 0, viewer_asked = 0;
    bool host_asks = false, viewer_asks = false;
    void renew() {
        const auto due = [&](bool asks, double last) { return !asks && port.time.monotonic - last >= renew_ms; };
        if (due(host_asks, host_asked)) {
            host_asks = true;
            lines.send(host_side, Lane::control, true, [this] {
                host_asked = port.time.monotonic;
                const auto nonce = relay.nonce();
                relay.host->text(Lane::control, "{\"type\":\"challenge\",\"nonce\":\"" + nonce + "\"}");
                lines.send(host_side, Lane::control, false, [this, nonce] {
                    lines.send(host_side, Lane::control, true, [this, lease = relay.lease("host", ++relay.host_lease, nonce)] {
                        host_asks = false;
                        if (relay.joining_or_active()) relay.host->text(Lane::control, lease);
                    });
                });
            });
        }
        if (due(viewer_asks, viewer_asked)) {
            viewer_asks = true;
            lines.send(viewer_side, Lane::control, true, [this] {
                viewer_asked = port.time.monotonic;
                lines.send(viewer_side, Lane::control, false, [this] {
                    lines.send(viewer_side, Lane::control, true, [this, lease = relay.lease("viewer", relay.viewer_lease + 1, relay.nonce())] {
                        viewer_asks = false;
                        ++relay.viewer_lease;
                        if (relay.joining_or_active()) relay.record(RecordKind::lease, testing::view_of(lease));
                    });
                });
            });
        }
    }
    // What the host has given to the network travels on from there. Until then it counts as waiting, when the test wants that.
    std::size_t noticed = 0, visible = 0;
    bool tight = false;
    void collect() {
        for (; noticed < port.media.size(); ++noticed)
            lines.send(host_side, Lane::media, false, [this, at = noticed + 1] { lines.send(viewer_side, Lane::media, true, [this, at] { visible = at; }); });
        lines.move();
        port.waiting = tight ? lines.ways[host_side][1][0].size() : 0;
    }

    // Ten milliseconds for everybody.
    void turn(double ms = 10) {
        port.pass(ms);
        if (renewing && active()) renew();
        if (talking && port.time.monotonic - last_permit >= 100 && !agent.gone && !stop_asked) permit();
        work();
        if (reading && joined) view();
        work();
        for (; heard < agent.heard.size(); ++heard) {
            const auto& news = agent.heard[heard];
            if (news.op == Op::screen && news.mapping) screens[news.generation] = permits.at(news.version);
        }
    }
    void work(DWORD pause = 0) { // Every look at the attempt reads the clock. With a pause, waiting for the encoder hardly does.
        attempt->step();
        for (const auto until = GetTickCount64() + 5'000; attempt->encoding() && GetTickCount64() < until;) { Sleep(pause); attempt->step(); }
    }
    void run(double ms) { for (double at = 0; at < ms; at += 10) turn(); }
    // The viewer follows the rules of web/src/staff-console-view.ts, and checks what it is shown. With `minds` it also watches the line by
    // itself, as the notes next to staff_console::timing say.
    bool minds = false, viewer_waits = false, asked_again = false;
    double seen_paint = 0;                 // The last picture that it has painted, or the announcement.
    std::optional<double> answered_at;     // When it has sent the last acknowledgment.
    int waits = 0, wholes = 0, tiles = 0;
    bool told_control = false, protected_screen = false;
    Content shows;
    staff_console::Message screen;
    void watch_the_line() {
        if (!minds || !viewer_mapping || viewer_waits || port.time.monotonic - seen_paint < staff_console::timing::slow_ms) return;
        viewer_waits = true;
        ++waits;
        if (protected_screen && received && !std::exchange(asked_again, true)) answer(staff_console::Op::resync, *received);
    }
    void view() {
        collect();
        if (attempt->transport()->phase() != TransportPhase::active) return;
        watch_the_line();
        for (const auto& got : relay.messages(visible)) {
            if (attempt->transport()->phase() != TransportPhase::active) return;
            const staff_console::Stamp stamp{got.generation, got.mapping};
            if (got.op == staff_console::Op::screen_switch) {
                check(got.generation > viewer_generation, "screens count up");
                viewer_generation = got.generation;
                viewer_mapping = 0;
                const auto left = std::exchange(received, std::nullopt);
                acknowledged.reset();
                if (left && clearing) answer(staff_console::Op::cleared, *left);
            } else if (got.op == staff_console::Op::screen) {
                check(got.generation == viewer_generation && !viewer_mapping, "a screen follows its switch");
                viewer_mapping = got.mapping;
                typed = 0;
                screen = got;
                told_control = got.control;
                protected_screen = got.kind != staff_console::ScreenKind::ordinary;
                viewer_waits = asked_again = false;
                seen_paint = port.time.monotonic;
                answered_at.reset();
            } else {
                check(stamp == staff_console::Stamp{viewer_generation, viewer_mapping}, "a picture only ever belongs to the screen that was announced last");
                auto next = shows;
                if (got.op == staff_console::Op::frame) {
                    if (real) next.assign(1, testing::decode_jpeg(got.body).bgr[0]);
                    else next.assign(got.body.begin(), got.body.begin() + std::max(1u, staff_console::tile_count(screen.width, screen.height)));
                    ++wholes;
                } else {
                    check(acknowledged && staff_console::tiles_fit(got, screen, acknowledged->id), "tiles only ever go over the picture that was painted last");
                    for (const auto& tile : got.tiles) next.at(tile.index) = tile.data[0];
                    tiles += static_cast<int>(got.tiles.size());
                }
                colors.emplace_back(got.generation, next[0]);
                ++pictures;
                received = staff_console::FrameRef{stamp, got.frame};
                if (!painting) continue;
                shows = std::move(next);
                if (!real) check(shows == stage.taken.at(got.frame[8]).content, "what the viewer shows is exactly what was on the screen");
                answer(staff_console::Op::ack, *received);
                acknowledged = received;
                if (viewer_waits && !asked_again && answered_at && port.time.monotonic - *answered_at < staff_console::timing::recovery_ms) viewer_waits = false;
                painted_at = seen_paint = port.time.monotonic;
                answered_at = painted_at;
                ++shown;
            }
        }
    }
    std::vector<std::pair<std::uint32_t, int>> colors;
    void answer(staff_console::Op op, const staff_console::FrameRef& frame) {
        staff_console::Message made;
        made.op = op;
        made.generation = frame.stamp.generation;
        made.mapping = frame.stamp.mapping;
        made.frame = frame.id;
        relay.answer(made);
    }
    bool may_type() const { return acknowledged && acknowledged->stamp == staff_console::Stamp{viewer_generation, viewer_mapping} && !viewer_waits; }
    void say(const std::string& text, std::uint32_t skip = 0) { // For the picture that the viewer has painted last.
        check(may_type(), "the viewer has a picture to type on");
        staff_console::Message made;
        made.op = staff_console::Op::input;
        made.generation = acknowledged->stamp.generation;
        made.mapping = acknowledged->stamp.mapping;
        made.frame = acknowledged->id;
        made.input_sequence = typed += 1 + skip;
        made.elapsed_ms = elapsed.value_or(made.input_sequence);
        made.body.assign(text.begin(), text.end());
        relay.painted_ms = static_cast<std::uint32_t>(port.time.monotonic - painted_at);
        relay.answer(made);
    }
    static std::string key(const std::string& name, int code, bool down = true) { return "{\"type\":\"key\",\"key\":\"" + name + "\",\"vk\":" + std::to_string(code) + ",\"down\":" + (down ? "true}" : "false}"); }
    static std::string move(int x) { return "{\"type\":\"move\",\"x\":" + std::to_string(x) + ",\"y\":2}"; }
    void desktop(std::uint32_t width = 64, std::uint32_t height = 48) {
        sees = Observation{true, 2, Lock::unlocked, 1, false, Desktop::standard, false, 0, helper, 3, width, height, Coverage::local_verified};
        stage.front = 0;
        stage.ordinary = true;
        believed = 0;
    }
    // Until something is so, and not a moment longer.
    bool until(const std::function<bool()>& so, double ms = 2'000) {
        for (double at = 0; at < ms && !so(); at += 10) turn();
        return so();
    }
    bool types(const std::string& text) { // Whether it reaches Windows.
        const auto before = stage.typed.size();
        say(text);
        until([&] { return stage.typed.size() > before; }, 200);
        return stage.typed.size() > before && stage.typed.back().text == text;
    }
    std::string ending() const { const auto closing = agent.last(Op::closing); return closing ? closing->trigger : std::string("none"); }
    std::string number(const std::string& name) const { // One of the numbers that the Agent gets about the end.
        const auto closing = agent.last(Op::closing);
        std::istringstream pairs(closing ? closing->summary : "");
        for (std::string pair; std::getline(pairs, pair, ' ');) if (pair.starts_with(name + "=")) return pair.substr(name.size() + 1);
        return "missing";
    }
    // Every picture showed exactly what its screen was announced as.
    void right_pictures() {
        for (const auto& [generation, color] : colors) check(screens.contains(generation) && std::abs(color - (screens[generation] % 12 * 20 + 10)) < 6, "a picture shows the screen it was announced for");
        colors.clear();
    }
    void stop(std::uint8_t reason = 1) {
        auto made = message(Op::stop);
        made.reason = reason;
        agent.say(made);
        stop_asked = true;
    }
    // Ending the encoder's thread takes a moment of real time.
    bool wait_for(const std::function<bool()>& done, int ms = 2'000) {
        for (const auto until = GetTickCount64() + ms; !done() && GetTickCount64() < until; Sleep(0)) attempt->step();
        return done();
    }
    // The Agent's answer to the peer's account.
    void release() {
        const auto account = agent.last(Op::account);
        if (!releases || released || !account || agent.gone) return;
        released = true;
        auto made = message(Op::release);
        made.generation = account->generation;
        made.complete = account->complete && helpers_clean;
        agent.say(made);
    }
    // The relay's part of a Stop. False when the peer never confirmed that it had cleaned up.
    bool relay_stops(bool confirms = true) {
        wait_for([&] { return attempt->accounted(); }, 300);
        relay.host->text(Lane::control, relay.stop_notice());
        work();
        check(!relay.stopped_signed(), "nothing is signed before the Agent has heard from the helpers itself");
        release();
        work();
        const bool confirmed = relay.stopped_signed();
        relay.host->text(Lane::control, relay.ended_notice(confirmed && confirms ? "stop_confirmed" : "stop_unconfirmed", confirmed && confirms));
        work();
        return confirmed;
    }
    void finish() {
        agent.say(message(Op::finish));
        stop_asked = true;
        wait_for([&] { return attempt->over(); }, 50);
        for (int at = 0; at < 1'000 && !attempt->over(); ++at) turn(); // Without the relay's answer it listens for its whole time.
        check(wait_for([&] { return attempt->over(); }) && agent.heard.back().op == Op::finished, "Finished is the last word");
        const auto said = agent.heard.size();
        attempt->step();
        check(agent.heard.size() == said, "and nothing follows it");
        attempt.reset();
        check(!stage.live, "nothing is left");
    }
};

void whole() {
    World it;
    it.start().run(400);
    check(it.shown >= 1 && it.stage.given >= 3, "the first screen is shown and watched");
    const auto still = it.pictures;
    it.run(400);
    check(it.pictures == still && it.stage.given > 5, "a screen that shows the same is watched but not sent again");
    it.run(1'000);
    check(it.pictures == still + 1, "until a second has passed");
    it.right_pictures();

    // Windows goes to another page. The helper gives nothing, the Agent notices, and only then is there a new screen.
    for (int screen = 2; screen < 12; ++screen) {
        it.stage.front = screen;
        it.run(50);
        const auto before = it.viewer_generation;
        it.believed = screen;
        it.permit();
        it.run(300);
        check(it.viewer_generation == before + 1 && it.received && it.received->stamp.generation == before + 1, "a new page is a new screen with its own picture");
        check(it.screens[it.viewer_generation] == screen, "the Agent knows which permit it came from");
    }
    it.right_pictures();
    check(it.agent.count(Op::granted) >= 4 && it.agent.last(Op::granted)->envelope != it.agent.last(Op::granted)->other, "every grant comes with both signed leases");

    it.stop();
    it.turn();
    check(it.port.last_text == "{\"type\":\"stop\"}", "a Stop goes to the relay");
    check(it.relay_stops(), "the peer signs that it has cleaned up");
    check(it.agent.last(Op::account)->complete && it.agent.last(Op::account)->generation == it.viewer_generation && it.agent.count(Op::closing) == 1, "after it gave the Agent its whole account");
    const auto ended = it.agent.last(Op::ended);
    check(ended && ended->is_signed && ended->confirmed && !ended->expired && ended->why == "stop_confirmed" && it.agent.last(Op::evidence)->kind == 3, "the Agent hears the signed end with its evidence");
    it.finish();
}

void permissions() {
    { // Exactly 250 ms after Windows was last looked at, everything closes. Saying it again makes nothing younger.
        World it;
        it.start().run(300);
        it.talking = false;
        it.permit();
        it.attempt->step();
        const auto generation = it.viewer_generation;
        it.port.pass(249);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation, "facts count for a quarter of a second");
        it.port.pass(1);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 1 && !it.viewer_mapping, "and then the viewer's screen is cleared");
        const auto asked = it.stage.asked;
        it.run(500);
        check(it.stage.asked == asked && !it.viewer_mapping, "nothing is looked at meanwhile");
        it.permit(250);
        it.run(100);
        check(!it.viewer_mapping, "an old look that is sent again allows nothing");
        it.permit(200);
        it.port.pass(49);
        it.attempt->step();
        it.view();
        check(it.viewer_mapping, "one that is a little old counts for the rest of its time");
        it.talking = true;
        it.permit();
        it.run(300);
        check(it.received && it.received->stamp.generation == it.viewer_generation, "and the connection goes on");
        it.right_pictures();
    }
    { // Withdrawn while a picture is being taken.
        World it;
        it.start().run(300);
        it.talking = false;
        while (it.stage.asked == it.stage.given) it.turn(1);
        auto revoke = World::message(Op::revoke);
        revoke.version = it.version;
        it.agent.say(revoke);
        const auto sent = it.port.media.size();
        const auto pictures = it.pictures;
        it.attempt->step();
        check(it.port.media.size() == sent + 1, "only the switch leaves");
        it.run(200);
        check(it.pictures == pictures && !it.viewer_mapping, "a withdrawn permit ends everything at once");
        it.permit();
        it.talking = true;
        it.run(300);
        check(it.viewer_mapping && it.pictures > pictures, "until there is a new one");
    }
    { // Looking is allowed, then not.
        World it;
        it.start().run(300);
        it.talking = false;
        it.permit(0, false);
        it.run(100);
        check(!it.viewer_mapping, "no leave to look, no screen");
    }
    { // A long time without anything to look at. The attempt goes on as long as its own authority is renewed.
        World it;
        it.start().run(300);
        it.talking = false;
        it.valid = 400;
        const auto asked = it.stage.asked;
        for (int at = 0; at < 60; ++at) { it.permit(0, false); it.run(200); }
        check(it.attempt->transport()->phase() == TransportPhase::active && !it.viewer_mapping && it.stage.asked <= asked + 1, "twelve seconds without a screen end nothing and show nothing");
        it.talking = true;
        it.run(400);
        check(it.viewer_mapping && it.received, "then it goes on");
        it.talking = false;
        it.permit(0, false);
        it.run(390);
        check(it.attempt->transport()->phase() == TransportPhase::active, "until the authority ends");
        it.run(30);
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "which ends the attempt as well");
    }
    for (const std::string what : {"renewed", "a gap", "old"}) { // A picture lives for half a second, as long as there is leave all the while.
        World it;
        it.start().run(300);
        it.talking = false;
        it.port.pass(100);
        it.stage.front = it.believed = 2;
        it.stage.takes_ms = what == "renewed" ? 440 : what == "old" ? 480 : 160; // It needs thirty of them when it is offered.
        it.permit(150); // 100 ms are left of it.
        it.work();
        it.view();
        const auto asked = it.stage.asked;
        it.work();
        check(it.stage.asked == asked + 1, "a picture begins");
        const auto before = it.pictures, given = it.stage.given;
        const auto generation = it.viewer_generation;
        for (double at = 0; at < it.stage.takes_ms; at += 10) {
            it.port.pass(10);
            if (what == "a gap" ? at == 100 : static_cast<int>(at) % 50 == 40) it.permit(); // The first leave ended after 100 ms.
            it.work();
            it.view();
        }
        check(it.stage.given == given + 1 && it.attempt->transport()->phase() == TransportPhase::active, "the helper gave it: " + what);
        check(it.pictures == before + (what == "renewed"), what == "renewed" ? "newer leave carries it on" : "it is not sent: " + what);
        check((it.viewer_generation != generation) == (what == "a gap"), "only a gap ends the screen");
        it.talking = true;
        it.stage.takes_ms = 20;
        it.run(what == "old" ? 600 : 300); // The next one was already asked for, and is as slow.
        check(it.pictures > before && it.received, "the next one is fine");
    }
    { // The helper says how long its picture is good. That can be shorter than anything that is known here.
        World it;
        it.stage.lasts_ms = 15;
        it.start().run(400);
        check(it.viewer_mapping && it.stage.given > 2 && !it.pictures, "a picture that has ended in the helper is never sent");
        it.stage.lasts_ms = 200;
        it.run(300);
        check(it.pictures == 1, "one that has not is: " + std::to_string(it.pictures) + " of " + std::to_string(it.stage.given) + ", asked for " + std::to_string(it.script->asked));
    }
    { // Nobody has signed in yet. Then somebody does, which is told while nothing may be seen, and locks the PC again.
        for (const bool told : {true, false}) {
            World it;
            const auto page = [&](std::uint32_t logon, Lock lock, Desktop desktop, std::uint32_t context, std::uint32_t helper, Coverage coverage) {
                return Observation{true, 2, lock, logon, logon == 0, desktop, false, context, helper, 3, 64, 48, coverage};
            };
            it.sees = page(0, Lock::locked, Desktop::winlogon, 1, 5, Coverage::milepost_only);
            it.start().run(300);
            check(it.received && it.pictures == 1, "the page before anybody has signed in");
            it.talking = false;
            it.sees = page(1, Lock::unlocked, Desktop::other, 0, 0, Coverage::none);
            it.permit(0, false);
            it.run(60);
            auto gone = World::message(Op::helper_gone);
            gone.helper = 5;
            it.agent.say(gone);
            it.give_helper(6);
            it.sees = page(1, Lock::unlocked, Desktop::standard, 0, 6, Coverage::none);
            if (told) it.permit(0, false);
            it.run(60);
            check(!it.viewer_mapping && it.attempt->transport()->phase() == TransportPhase::active, "an open desktop is not shown");
            it.sees = page(1, Lock::locked, Desktop::standard, 0, 6, Coverage::milepost_only);
            it.stage.front = 0;
            it.talking = true;
            it.run(400);
            check((it.viewer_mapping != 0) == told, told ? "the lock screen of the one who signed in is shown" : "without having heard who it is, nothing is");
            if (!told) continue;
            check(it.received && it.received->stamp.generation == it.viewer_generation, "with its own picture");
            it.sees = page(2, Lock::locked, Desktop::standard, 0, 6, Coverage::milepost_only);
            it.talking = false;
            it.permit(0, false);
            it.run(20);
            check(it.attempt->transport()->phase() == TransportPhase::stopping, "somebody else ends the attempt, also while nothing may be seen");
        }
    }
    { // The time of the authority itself.
        World it;
        it.start().run(300);
        it.valid = 120;
        it.permit();
        it.talking = false;
        it.attempt->step();
        it.port.pass(119);
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::active, "authority lasts until its end");
        it.port.pass(1);
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "and not longer");
    }
    { // A permit that waited on its way has lost that time, and one that arrives after the one before ran out bridges nothing.
        World it;
        it.start().run(300);
        it.talking = false;
        it.permit();
        it.attempt->step();
        const auto generation = it.viewer_generation;
        it.port.pass(150);
        it.permit();               // Looked at now, but it stays in the pipe.
        auto late = std::move(it.agent.waiting.back());
        it.agent.waiting.pop_back();
        it.port.pass(100);         // The first one has run out. Nobody has looked at the clock since.
        it.agent.waiting.push_back(std::move(late));
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 1 && it.viewer_mapping, "a gap ends the screen, also when the next permit is already there");
        it.port.pass(149);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 1, "the late one counts from when Windows was looked at");
        it.port.pass(1);
        it.attempt->step();
        it.view();
        check(it.viewer_generation == generation + 2, "and not from when it arrived");
        it.permit(-5);
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "a look from the future ends the attempt");
    }
    { // The permit runs out at every single point of sending a picture. Then nothing leaves, or it left in time.
        int late = 0, sent = 0;
        for (int at = 1; at < 400; ++at) {
            World it;
            it.start().run(300);
            it.talking = false;
            it.port.pass(100); // So that the next picture may begin at once.
            it.stage.front = it.believed = 2;
            it.permit();
            it.work();
            it.view();
            it.work();
            it.port.pass(21); // The picture is taken. Now it is encoded and sent, and all of that asks the clock.
            const auto end = it.last_permit + 250;
            const auto before = it.port.media.size();
            it.port.jump_at = at;
            it.port.jump_to = end;
            it.work(2);
            const bool unused = it.port.jump_at > 0;
            it.port.jump_at = 0;
            std::size_t pictures = 0;
            for (auto packet = before; packet < it.port.media.size(); ++packet) pictures += it.port.media[packet].size() > 400;
            for (std::size_t packet = before; packet < it.port.media.size(); ++packet) if (it.port.media[packet].size() > 400) check(it.port.sent_at[packet] < end, "no picture leaves after its permit has run out");
            (pictures ? sent : late) += 1;
            if (unused) break;
        }
        check(late > 10 && sent > 0, "every point was tried: " + std::to_string(late) + ", " + std::to_string(sent));
    }
    for (const bool same : {true, false}) { // Versions only go up.
        World it;
        it.start().run(200);
        it.talking = false;
        if (same) --it.version; else it.version -= 2;
        it.permit();
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "an older permit ends the attempt");
    }
}

void helpers() {
    { // It never answers. The connection lives for the 2.5 seconds that the old screen may take, and not longer.
        World it;
        it.start().run(300);
        while (it.stage.asked == it.stage.given) it.turn(1);
        it.stage.hangs = true;
        it.believed = it.stage.front = 2;
        it.permit();
        it.turn(0);
        const auto began = it.port.time.monotonic;
        while (it.attempt->transport()->phase() == TransportPhase::active && it.port.time.monotonic - began < 4'000) it.turn();
        check(it.port.time.monotonic - began >= 2'490 && it.port.time.monotonic - began <= 2'520, "a helper that hangs is waited for, then the attempt ends");
        check(!it.relay_stops(), "which is never confirmed while the picture is still out");
        check(!it.agent.last(Op::ended)->confirmed, "and the Agent is told so");
    }
    { // It ends in the middle of a picture, and another one takes its place.
        World it;
        it.start().run(300);
        while (it.stage.asked == it.stage.given) it.turn(1);
        it.talking = false;
        auto gone = World::message(Op::helper_gone);
        gone.helper = 5;
        it.agent.say(gone);
        it.run(100);
        check(!it.stage.live && !it.viewer_mapping && it.attempt->transport()->phase() == TransportPhase::active, "its screen closes and the connection stays");
        it.give_helper(6);
        it.permit();
        it.talking = true;
        it.run(400);
        check(it.viewer_mapping && it.received, "the next helper shows its own screen");
        it.right_pictures();
        it.stop();
        it.turn();
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and it ends cleanly");
        it.finish();
    }
    for (const auto* fault : {"two at once", "another picture"}) {
        World it;
        it.start().run(300);
        if (std::string_view(fault) == "two at once") it.give_helper(7); else it.stage.wrong = true;
        it.run(200);
        check(it.attempt->transport()->phase() == TransportPhase::stopping, std::string("a fault ends the attempt: ") + fault);
    }
    { // It does not want to. Nothing is shown, and the first-picture limit ends it.
        World it;
        it.stage.refuses = true;
        it.start();
        it.run(11'900);
        check(it.attempt->transport()->phase() == TransportPhase::active && !it.pictures, "a helper that refuses shows nothing");
        it.run(200);
        check(it.ending() == "first_frame_timeout", "which has its own word");
        check(it.attempt->transport()->phase() == TransportPhase::stopping, "and after twelve seconds it is over: phase " + std::to_string(static_cast<int>(it.attempt->transport()->phase())) + ", screen " + std::to_string(it.viewer_generation) + "." + std::to_string(it.viewer_mapping) + ", asked " + std::to_string(it.stage.asked));
    }
}

// Stop at every kind of moment. It is confirmed exactly when everything came back.
void stops() {
    for (const auto* moment : {"before any picture", "while one is taken", "with one on its way", "while it is watched", "between screens"})
        for (const std::uint8_t reason : {std::uint8_t{1}, std::uint8_t{2}}) {
            World it;
            const std::string_view when(moment);
            if (when == "before any picture") it.stage.takes_ms = 1e9;
            if (when == "with one on its way") it.painting = false;
            it.start().run(300);
            if (when == "while one is taken") while (it.stage.asked == it.stage.given) it.turn(1);
            if (when == "between screens") { it.talking = false; it.run(400); check(!it.viewer_mapping, "between screens"); }
            const auto asked = it.stage.asked;
            const auto sent = it.port.media.size();
            it.stop(reason);
            it.attempt->step();
            check(it.attempt->transport()->phase() == TransportPhase::stopping && it.port.media.size() == sent, std::string("a Stop closes media at once: ") + moment);
            check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, std::string("and is confirmed: ") + moment);
            it.run(300);
            check(it.stage.asked == asked, "nothing is looked at afterwards");
            it.finish();
        }
    { // The screen changed while a picture was on its way, and the viewer's receipt never came.
        World it;
        it.start().run(300);
        it.clearing = it.painting = false;
        it.stage.front = it.believed = 2; // A new picture, not answered.
        it.permit();
        it.run(200);
        it.clearing = true;
        check(it.received.has_value(), "a picture is on its way");
        it.clearing = false;
        it.stage.front = it.believed = 3;
        it.permit();
        it.run(100);
        check(!it.viewer_mapping && !(it.agent.last(Op::settled)->kinds & 8), "the next screen waits for the receipt");
        it.stop();
        it.turn();
        check(!it.relay_stops() && !it.agent.last(Op::account)->complete && it.agent.last(Op::ended)->is_signed && !it.agent.last(Op::ended)->confirmed, "a lost receipt is never called a clean Stop");
        it.finish();
    }
    { // The viewer never answers after a switch at all.
        World it;
        it.start().run(300);
        it.painting = false;
        it.stage.front = it.believed = 2;
        it.permit();
        it.run(200);
        it.reading = false;
        it.stage.front = it.believed = 3;
        it.permit();
        it.run(11'900);
        check(it.attempt->transport()->phase() == TransportPhase::active, "its receipt has twelve seconds");
        it.run(200);
        check(it.attempt->transport()->phase() == TransportPhase::stopping && it.ending() == "viewer_unsettled", "and not more");
    }
    for (const bool answers : {true, false}) { // The peer is fine, but a helper kept something or never answered. The relay must not hear "clean".
        World it;
        it.start().run(300);
        it.helpers_clean = false;
        it.releases = answers;
        it.stop();
        it.turn();
        check(!it.relay_stops() && it.agent.last(Op::account)->complete, "the relay never hears about a clean Stop that the helpers did not agree to");
        check(it.agent.last(Op::ended)->is_signed && !it.agent.last(Op::ended)->confirmed, "and the technician is told that it is unconfirmed");
        it.finish();
    }
    { // It names another screen than the peer's account.
        World it;
        it.start().run(300);
        it.stop();
        it.turn();
        it.wait_for([&] { return it.attempt->accounted(); });
        auto made = World::message(Op::release);
        made.generation = it.agent.last(Op::account)->generation + 1;
        made.complete = true;
        it.agent.say(made);
        it.releases = false;
        check(!it.relay_stops(), "an answer about another screen releases nothing");
    }
    { // The relay says something else than we signed.
        World it;
        it.start().run(300);
        it.stop();
        it.turn();
        it.relay_stops(false);
        check(!it.agent.last(Op::ended)->confirmed, "only the relay's own confirmation counts");
    }
    { // The Agent is gone. The peer stops by itself and holds nothing.
        World it;
        it.start().run(300);
        it.agent.gone = true;
        it.attempt->step();
        it.releases = false;
        check(it.attempt->transport()->phase() == TransportPhase::stopping && it.port.last_text == "{\"type\":\"stop\"}", "without the Agent it stops at once");
        it.relay_stops();
        it.run(50);
        check(it.attempt->over(), "and is over after the signed end");
    }
    { // Nobody answers a Stop.
        World it;
        it.start().run(300);
        it.stop();
        it.run(7'900);
        check(!it.agent.last(Op::ended), "the signed end may take eight seconds");
        it.run(200);
        check(it.agent.last(Op::ended) && !it.agent.last(Op::ended)->is_signed && !it.agent.last(Op::ended)->confirmed, "then it is over without one");
        it.finish();
    }
    { World it; it.open(); it.finish(); check(!it.agent.last(Op::ended), "an attempt that never began has no end"); }
    { // A bootstrap that does not fit.
        World it;
        it.open();
        it.relay.scope.socket_target = "wss://";
        it.begin();
        check(it.wait_for([&] { return it.agent.last(Op::ended).has_value(); }) && it.agent.last(Op::ended)->why == "bootstrap", "a wrong bootstrap is told");
        it.finish();
    }
}

// What the technician types goes to the helper, one event after another, and every screen is settled before the next one opens.
void typing() {
    using staff_console::Delivery;
    const auto screens_of = [](World& it) { return it.agent.last(Op::screen)->generation; };
    {
        World it;
        it.start().run(300);
        check(!it.stage.paints.empty() && it.stage.paints[0] == it.received->stamp, "the helper hears that the picture was painted");
        for (const auto& [name, code] : {std::pair<const char*, int>{"a", 65}, {"b", 66}, {"c", 67}}) it.say(World::key(name, code));
        it.run(50);
        check(it.stage.keys.size() == 3 && it.stage.keys[0].text == World::key("a", 65) && it.stage.keys[2].text == World::key("c", 67), "three keys, in order and as they were signed");
        check(it.stage.keys[2].until <= static_cast<std::uint64_t>((it.last_permit + 250) * 1'000), "none of them lasts longer than the leave that it was sent under");
        it.run(4'000);
        check(it.attempt->transport()->phase() == TransportPhase::active && screens_of(it) == it.received->stamp.generation, "and the screen goes on");
        it.say(World::key("a", 65, false));
        it.say(World::key("b", 66, false));
        it.say(World::key("c", 67, false));
        it.run(50);
        it.stop();
        it.turn();
        check(it.relay_stops() && it.agent.last(Op::account)->complete && it.agent.last(Op::ended)->confirmed, "a session with typing ends clean");
        check(it.stage.left == 1, "after the last screen was left");
        it.finish();
    }
    { // One key is one key, and letting go of everything waits for everything.
        World it;
        it.desktop();
        it.start().run(300);
        it.stage.types = false;
        it.say(World::key("Shift", 16));
        it.say(World::key("Enter", 13));
        it.say(World::key("Shift", 16, false));
        it.say(World::key("Home", 36));
        it.run(30);
        check(it.stage.keys.size() == 2, "the end of a key waits for its beginning, and everything behind it waits as well");
        it.stage.types = true;
        it.run(50);
        check(it.stage.keys.size() == 4, "then both go on");
        it.stage.types = false;
        it.say("{\"type\":\"release\"}");
        it.run(30);
        check(it.stage.keys.size() == 5, "with nothing under way it goes at once");
        it.say(World::key("End", 35));
        it.run(30);
        check(it.stage.keys.size() == 5, "and what comes after it waits for it");
        it.stage.types = true;
        it.run(50);
        check(it.stage.keys.size() == 6 && it.stage.keys[4].text == "{\"type\":\"release\"}", "in order");
    }
    { // Only looking.
        World it;
        it.controls = false;
        it.start().run(300);
        it.say(World::key("a", 65));
        it.run(300);
        check(it.stage.keys.empty() && it.stage.paints.empty() && it.attempt->transport()->phase() == TransportPhase::active, "a technician who may only look reaches no keyboard");
    }
    for (const bool desk : {false, true}) { // A key that could not be typed.
        World it;
        if (desk) it.desktop();
        it.start().run(300);
        const auto before = it.viewer_generation;
        it.stage.outcomes = {Delivery::delivered, Delivery::refused};
        it.stage.types_ms = 20;
        for (const int code : {65, 66, 67, 68}) it.say(World::key(std::string(1, static_cast<char>(code + 32)), code));
        it.run(40);
        if (desk) {
            it.run(200);
            check(it.stage.keys.size() == 4 && it.viewer_generation == before, "on a desktop the other keys go on");
            continue;
        }
        it.run(400);
        check(it.viewer_generation == before + 1 && it.may_type(), "on a sign-in page a new screen begins, which the technician has to look at first");
        const auto typed = it.stage.keys.size();
        it.say(World::key("e", 69));
        it.run(50);
        check(it.stage.keys.size() == typed + 1 && it.stage.keys.back().stamp.generation == before + 1, "and typing works there again");
        check(it.attempt->transport()->phase() == TransportPhase::active, "without a new connection");
    }
    for (const int way : {0, 1, 2, 3}) { // The end of a key, or the word for everything, is refused or never leaves this process.
        World it;
        it.desktop();
        it.start().run(300);
        const auto before = it.viewer_generation;
        it.say(World::key("Shift", 16));
        it.run(50);
        check(it.stage.keys.size() == 1 && !it.stage.left, "a key is down");
        if (way < 2) it.stage.outcomes = {Delivery::refused}; else it.elapsed = 0;
        it.say(way % 2 ? "{\"type\":\"release\"}" : World::key("Shift", 16, false));
        it.turn();
        it.elapsed.reset();
        check(it.stage.left == 1 || it.stage.keys.size() == 2, "the helper hears of it at once, or of the end of the screen");
        it.run(20);
        check(it.stage.left == 1, "then the screen is left at once, also on a desktop, and the helper lets go");
        it.run(400);
        check(it.viewer_generation == before + 1 && it.may_type() && it.attempt->transport()->phase() == TransportPhase::active, "and another one begins over the same connection");
    }
    { // But when the beginning was refused as well, nothing is down.
        World it;
        it.desktop();
        it.start().run(300);
        const auto before = it.viewer_generation;
        it.stage.outcomes = {Delivery::refused, Delivery::refused, Delivery::delivered, Delivery::refused};
        for (const bool down : {true, false}) { it.say(World::key("Enter", 13, down)); it.run(30); }
        it.say(World::key("Shift", 16));
        it.run(30);
        it.say(World::key("Enter", 13, false));
        it.run(300);
        check(it.stage.keys.size() == 4 && it.viewer_generation == before && !it.stage.left, "and the desktop goes on");
    }
    { // A new picture is painted while the end of a click still waits for its beginning.
        World it;
        it.desktop();
        it.start().run(300);
        const auto before = it.viewer_generation;
        it.stage.types = false;
        it.say(World::key("Shift", 16));
        it.say(World::key("Shift", 16, false));
        it.turn();
        const auto paints = it.stage.paints.size();
        const auto shown = it.shown;
        it.stage.shade = 40;
        it.run(120);
        check(it.shown == shown + 1 && it.stage.keys.size() == 1 && it.stage.paints.size() == paints, "the word about it waits for its turn");
        it.say(World::key("a", 65));
        it.stage.types = true;
        it.run(40);
        check(it.stage.keys.size() == 3 && it.stage.paints.size() == paints + 1, "then everything goes on, in order");
        check(it.stage.keys[1].until > static_cast<std::uint64_t>(it.port.time.monotonic * 1'000) && it.stage.keys[1].painted_ms == it.stage.keys[0].painted_ms, "under the leave of now, and with its age as the viewer has signed it");
        it.run(300);
        check(it.viewer_generation == before && !it.stage.left, "so the screen goes on");
    }
    for (const bool gap : {false, true}) { // Leave runs out while a key waits, and new leave is there before anybody has looked at the clock.
        World it;
        it.desktop();
        it.start().run(300);
        const auto before = it.viewer_generation;
        it.stage.types = false;
        it.say(World::key("Shift", 16));
        it.say(World::key("Shift", 16, false));
        it.turn();
        check(it.stage.keys.size() == 1, "the end of a key waits");
        it.port.pass(gap ? 250 : 100);
        it.permit();
        it.stage.types = true;
        it.run(40);
        check(it.stage.keys.size() == (gap ? 1u : 2u) && it.stage.left == (gap ? 1 : 0), gap ? "it never goes on after a gap, and the screen is left" : "it goes on when there was none");
        it.run(400);
        check(it.viewer_generation == before + (gap ? 1 : 0) && it.may_type(), "and the technician goes on");
    }
    for (const bool lost : {false, true}) { // Nobody knows what became of a key, or a key stayed down.
        World it;
        it.start().run(300);
        if (lost) it.stage.loses = true; else it.stage.outcomes = {Delivery::unknown};
        it.say(World::key("a", 65));
        it.run(50);
        check(it.attempt->transport()->phase() != TransportPhase::active && it.agent.last(Op::closing), "that ends the attempt");
        check(it.wait_for([&] { return it.attempt->accounted(); }) && !it.agent.last(Op::account)->complete, "and the account never calls it clean");
        it.finish();
        check(!it.agent.last(Op::ended) || !it.agent.last(Op::ended)->confirmed, "nor does anybody else");
    }
    { // The screen changes while a key is on its way.
        World it;
        it.start().run(300);
        it.stage.types = it.stage.settles = false;
        it.say(World::key("a", 65));
        it.run(20);
        check(it.stage.keys.size() == 1, "a key is under way");
        const auto before = it.viewer_generation;
        it.stage.front = it.believed = 2;
        it.run(400);
        check(it.viewer_generation == before + 1 && !it.viewer_mapping && it.stage.left == 1, "the viewer hears of the switch at once, and no new screen opens");
        it.stage.types = true;
        it.run(200);
        check(!it.viewer_mapping, "also not when the key has ended");
        it.stage.settles = true;
        it.run(300);
        const auto settled = it.agent.last(Op::settled);
        check(it.viewer_mapping && settled.has_value() && it.attempt->transport()->phase() == TransportPhase::active, "only when the helper has let go of everything");
        bool input = false;
        for (const auto& news : it.agent.heard) if (news.op == Op::settled && (news.kinds & 1) && news.complete) input = true;
        check(input, "and the Agent hears that input came back");
    }
    { // It never comes back.
        World it;
        it.start().run(300);
        it.stage.settles = false;
        it.say(World::key("a", 65));
        it.run(30);
        it.stage.front = it.believed = 2;
        it.run(2'400);
        check(it.attempt->transport()->phase() == TransportPhase::active, "two and a half seconds are allowed");
        it.run(300);
        check(it.attempt->transport()->phase() != TransportPhase::active, "and not more");
        it.stage.settles = true;
        it.turn();
        check(!it.agent.last(Op::account) || !it.agent.last(Op::account)->complete, "what came back too late is not clean");
        it.finish();
    }
    { // The helper closes the screen by itself.
        World it;
        it.start().run(300);
        const auto before = it.viewer_generation;
        it.stage.shuts = true;
        it.run(400);
        check(it.viewer_generation == before + 1 && it.may_type() && it.attempt->transport()->phase() == TransportPhase::active, "then another one opens, and the technician looks again");
        it.say(World::key("a", 65));
        it.run(50);
        check(it.stage.keys.size() == 1, "and types there");
    }
    for (const bool planned : {true, false}) // The desktop's own helper goes, because the PC is being locked, or just like that.
        for (const bool holding : {false, true}) {
            World it;
            it.desktop();
            it.start().run(300);
            if (holding) {
                it.stage.types = false;
                it.say(World::key("Shift", 16));
                it.run(20);
            }
            it.talking = false;
            auto gone = World::message(Op::helper_gone);
            gone.helper = 5;
            gone.planned = planned;
            it.agent.say(gone);
            it.turn();
            const bool alive = it.attempt->transport()->phase() == TransportPhase::active;
            check(alive == (planned && !holding), planned ? "another one follows, unless something was still under way" : "nobody follows, so the attempt ends");
            if (!alive) continue;
            it.sees.reset();
            it.stage.ordinary = false;
            it.stage.front = it.believed = 2;
            it.give_helper(6);
            it.talking = true;
            it.run(400);
            check(it.attempt->transport()->phase() == TransportPhase::active && it.may_type() && it.stage.live == 1, "the lock screen comes over the same connection");
            it.say(World::key("Enter", 13));
            it.run(50);
            check(it.stage.keys.size() == 1 && it.stage.keys[0].stamp == it.received->stamp, "and takes keys through the new helper");
        }
    { // A flood, and a number that is missing.
        World it;
        it.start().run(300);
        it.stage.types_ms = 0;
        const auto before = it.viewer_generation;
        for (int at = 0; at < 24; ++at) it.say(World::move(at));
        it.turn(1);
        check(it.stage.keys.size() >= 16, "a burst goes through");
        it.run(500);
        const auto at_rest = it.stage.keys.size();
        check(at_rest == 24, "all of it");
        const auto began = it.port.time.monotonic;
        for (int at = 0; at < 400 && it.viewer_generation == before; ++at) { for (int each = 0; each < 4; ++each) it.say(World::move(at)); it.turn(); }
        check(it.viewer_generation == before + 1, "three times as much as anybody may send begins a new screen");
        check(static_cast<double>(it.stage.keys.size() - at_rest) <= 24 + 12 + (it.port.time.monotonic - began) * 0.12, "and not more than the limit got through: " + std::to_string(it.stage.keys.size() - at_rest));
        it.run(400);
        const auto now = it.viewer_generation;
        const auto keys = it.stage.keys.size();
        check(it.may_type(), "the new screen is there");
        it.say(World::key("a", 65), 1);
        it.say(World::key("b", 66));
        it.run(400);
        check(it.viewer_generation == now + 1 && it.stage.keys.size() == keys, "after a missing number nothing is typed on this screen");
    }
    { // A Stop while keys are on their way.
        World it;
        it.start().run(300);
        it.stage.types_ms = 100;
        it.stage.settles_ms = 300;
        for (const int code : {65, 66}) it.say(World::key(std::string(1, static_cast<char>(code + 32)), code));
        it.run(10);
        it.stop();
        it.run(100);
        check(it.agent.last(Op::closing) && !it.agent.last(Op::account), "the account waits until the helper has let go");
        it.run(500);
        check(it.wait_for([&] { return it.attempt->accounted(); }) && it.agent.last(Op::account)->complete && it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and then it is clean");
        it.finish();
    }
}

// Screens change, permits come late or not at all, pictures take any time, and the viewer is sometimes slow.
void chaos() {
    using staff_console::Delivery;
    int pictures = 0, switches = 0, confirmed = 0, keys = 0;
    for (unsigned seed = 1; seed <= 60; ++seed) {
        std::mt19937 random(seed);
        const auto roll = [&](unsigned sides) { return random() % sides; };
        World it;
        it.start();
        for (int turn = 0; turn < 800; ++turn) {
            if (!roll(40)) it.stage.front = static_cast<int>(1 + roll(11));
            if (!roll(6)) it.believed = it.stage.front;
            if (!roll(50)) it.talking = !it.talking;
            if (!roll(25)) it.stage.takes_ms = roll(150);
            if (!roll(30)) it.painting = !it.painting;
            if (it.talking && !roll(5)) it.permit(roll(120));
            if (it.may_type() && it.viewer_mapping && !roll(3)) { it.say(roll(2) ? World::move(static_cast<int>(roll(60'000))) : World::key("a", 65, roll(2) == 0)); ++keys; }
            if (!roll(60)) it.stage.shuts = true;
            if (!roll(40)) it.stage.settles_ms = roll(400);
            if (!roll(60)) it.stage.outcomes.push_back(Delivery::refused);
            it.turn(1 + roll(25));
            if (it.attempt->transport()->phase() != TransportPhase::active) break;
        }
        it.right_pictures();
        pictures += it.pictures;
        switches += static_cast<int>(it.viewer_generation);
        const bool alive = it.attempt->transport()->phase() == TransportPhase::active;
        it.stage.settles_ms = it.stage.types_ms = 0;
        if (alive) { it.stop(); it.turn(); }
        if (it.attempt->transport()->phase() == TransportPhase::stopping) confirmed += it.relay_stops() && it.agent.last(Op::ended)->confirmed;
        it.finish();
    }
    check(pictures > 500 && switches > 500 && confirmed > 20 && keys > 600, "everything happened often: " + std::to_string(keys) + ", " + std::to_string(pictures) + ", " + std::to_string(switches) + ", " + std::to_string(confirmed));
}

} // namespace

int main() {
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) || !crypto::ready()) return 1;
    try {
        whole();
        permissions();
        helpers();
        stops();
        typing();
        chaos();
        std::cout << "Frontera console attempt (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera console attempt (native) failed after " << checks << " checks: " << error.what() << '\n';
        return 1;
    }
}
