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
    int movements = 0;
    int front = 1, shade = 0; // The shade makes another picture of the same screen.
    std::map<std::uint32_t, std::uint8_t> patches; // Other tiles of it.
    bool hangs = false, refuses = false, wrong = false, ordinary = false;
    double takes_ms = 20, lasts_ms = 1e9; // How long a picture is good, from when it was asked for.
    bool release_work = false;            // The capture that hangs comes back now.
    int asked = 0, given = 0, live = 0;
    struct Taken { Content content; double begun = 0; int number = 0; };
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
    double deaf_until = 0; // What it says is on its way until then.
    bool dies = true;      // Nothing comes any more after its process has ended.
    double words_at = 1e18; // From then on its words arrive with the very question whether everything is settled.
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
        if (work && std::exchange(stage.release_work, false)) ready = clock.time.monotonic;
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
            stage.taken[answer.nonce[0]] = {content, begun, stage.asked};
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
    std::uint32_t sequence = 0, elapsed = 0;
    bool left = false;
    double left_at = 0;
    int silent_after = 0; // The last picture that was asked for before the line fell silent. The clock here is too coarse to tell.
    std::optional<double> letting_go;
    bool painted(staff_console::Stamp stamp, View proof) override {
        const auto read = staff_console::read_proof(proof);
        check(read && read->message.op == staff_console::Op::ack && read->message.generation == stamp.generation, "the helper gets exactly what the viewer signed");
        check(input_settled() || screen == stamp, "no other screen before the last one is settled");
        if (stopped || left) return false;
        if (screen != stamp) { sequence = elapsed = 0; silent_after = 0; acknowledged.reset(); account.reset(); }
        screen = stamp;
        const auto& picture = stage.taken.at(read->message.frame[8]);
        if (picture.number > silent_after) acknowledged = {read->message.frame, picture.begun};
        stage.paints.push_back(stamp);
        return true;
    }
    void move_tab(staff_console::Stamp stamp, View proof) override {
        const auto read = staff_console::read_proof(proof);
        check(read && read->message.op == staff_console::Op::move_tab && read->message.down && screen == stamp &&
              acknowledged && read->message.frame == acknowledged->first, "only the signed move, on the picture that was painted");
        ++stage.movements;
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
        event.counts = fits && !letting_go && !stage.shuts && event.action && read->message.elapsed_ms >= elapsed && clock.time.monotonic - acknowledged->second - read->painted_ms < 1'000;
        if (event.counts) elapsed = read->message.elapsed_ms;
        else {
            using Kind = staff_console::InputAction::Kind;
            event.ready = clock.time.monotonic;
            if (!stage.ordinary && !(event.action && event.action->kind == Kind::move)) stage.shuts = true; // Nobody goes on with half a password.
            const bool ends_one = event.action && !event.action->down && (event.action->kind == Kind::key || event.action->kind == Kind::button) && stage.down.contains(event.action->slot());
            const bool ends_all = event.action && event.action->kind == Kind::release && !stage.down.empty();
            if (!letting_go && (ends_one || ends_all)) stage.shuts = true; // Nor with a key that would stay down.
        }
        stage.keys.push_back(event.key);
        account.reset(); // It was about the events before this one.
        under_way.push_back(std::move(event));
        return true;
    }
    bool deaf() const { return clock.time.monotonic < stage.deaf_until; }
    bool spent() override { return stage.dies && !deaf(); }
    bool told_closed = false;
    std::optional<bool> account;
    std::optional<bool> input_released() override { return stage.loses ? std::optional(false) : account; }
    std::optional<InputAnswer> answered() override {
        if (deaf() || under_way.empty() || (under_way.front().counts && (!stage.types || clock.time.monotonic < under_way.front().ready))) return std::nullopt;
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
        silent_after = stage.asked;
        acknowledged.reset();
        for (auto& event : under_way) event.counts = false;
        return true;
    }
    bool let_go() override {
        if (deaf() || !letting_go || !stage.lets_go || !under_way.empty() || clock.time.monotonic < *letting_go) return false;
        letting_go.reset();
        stage.down.clear();
        account = true;
        return true;
    }
    void leave_input() override { if (screen && !std::exchange(left, true)) { left_at = clock.time.monotonic; ++stage.left; } }
    std::optional<staff_console::Stamp> closed_screen() override {
        if (deaf() || !screen || !stage.shuts || std::exchange(told_closed, true)) return std::nullopt;
        leave_input();
        return screen;
    }
    bool input_settled() override {
        if (deaf() && clock.time.monotonic >= stage.words_at) { stage.deaf_until = 0; return false; }
        if (!deaf() && screen && left && under_way.empty() && stage.settles && clock.time.monotonic >= left_at + stage.settles_ms) { screen.reset(); left = stage.shuts = told_closed = false; letting_go.reset(); stage.down.clear(); account = true; }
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
    int asked = 0, blanks = 0; // The second one: without any picture that the viewer has acknowledged.
    std::size_t last_room = 0;
    bool last_due = false, last_tiles = false, last_sharp = false;
    staff_console::Quality last_quality = staff_console::Quality::automatic;
    bool offered = false, text_due = false;
    bool fills = false;             // Every whole picture is as large as it may be, like one of a page full of text.
    std::vector<std::size_t> rooms; // Of every picture that was made.
};
Encode fake_encoder(std::shared_ptr<Script> script) {
    return [script](const EncodeTask& task, const std::function<bool()>& wanted) {
        const std::scoped_lock held(script->lock);
        ++script->asked;
        script->blanks += !task.shown;
        script->last_room = task.room;
        script->last_due = task.due;
        script->last_tiles = task.tiles;
        script->last_sharp = task.shown && task.shown->all_sharp();
        script->last_quality = task.quality;
        script->offered |= task.offer_quality;
        script->text_due |= task.due && script->last_sharp && task.quality == staff_console::Quality::text;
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
            made.jpeg = Jpeg(script->fills ? task.room - whole_overhead_bytes : std::max(script->whole_bytes, after->digests.size()));
            for (std::size_t at = 0; at < after->digests.size(); ++at) made.jpeg.raw()[at] = after->digests[at][0];
            made.outcome = Encoding::whole;
            made.width = width;
            made.height = height;
        }
        script->rooms.push_back(task.room);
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
    double rate[2] = {}, busy[2] = {}; // Bytes in a millisecond on the way from the relay to this side, on the media lane. Zero for as many as you like.
    bool moving = false;

    explicit Lines(TestPort& time) : clock(time) {}
    void send(Side side, Lane lane, bool from_relay, std::function<void()> act, std::size_t bytes = 0) {
        auto leaves = clock.time.monotonic;
        if (rate[side] > 0 && lane == Lane::media && from_relay) leaves = busy[side] = std::max(leaves, busy[side]) + static_cast<double>(bytes) / rate[side];
        ways[side][static_cast<int>(lane)][from_relay].emplace_back(leaves + delay[side], std::move(act));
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
        made.sampled_us = static_cast<std::uint64_t>(port.time.monotonic * 1'000);
        made.relay_ms = static_cast<std::uint64_t>(port.time.wall);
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
    World& start(bool with_permit = true) {
        open();
        begin();
        give_helper(5);
        if (with_permit) permit();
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
    bool viewer_renews = true, watches_renewals = false; // The second one: the viewer also waits when it gets no lease itself.
    double viewer_renewed = 0, shows_late = 0;           // When it got its last one. It can take a while to show it to the host.
    std::optional<std::pair<double, std::string>> to_show;
    void show_lease(const std::string& lease) {
        viewer_asks = false;
        ++relay.viewer_lease;
        if (relay.joining_or_active()) relay.record(RecordKind::lease, testing::view_of(lease));
    }
    void renew() {
        if (to_show && port.time.monotonic >= to_show->first) show_lease(std::exchange(to_show, std::nullopt)->second);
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
        if (viewer_renews && due(viewer_asks, viewer_asked)) {
            viewer_asks = true;
            lines.send(viewer_side, Lane::control, true, [this] {
                viewer_asked = port.time.monotonic;
                lines.send(viewer_side, Lane::control, false, [this] {
                    lines.send(viewer_side, Lane::control, true, [this, lease = relay.lease("viewer", relay.viewer_lease + 1, relay.nonce())] {
                        viewer_renewed = port.time.monotonic;
                        if (shows_late > 0) to_show = {viewer_renewed + shows_late, lease}; else show_lease(lease);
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
            lines.send(host_side, Lane::media, false, [this, at = noticed + 1] { lines.send(viewer_side, Lane::media, true, [this, at] { visible = at; }, port.media[at - 1].size()); });
        lines.move();
        port.waiting = tight ? lines.ways[host_side][1][0].size() : 0;
    }

    // Ten milliseconds for everybody.
    bool scrolls = false;
    void turn(double ms = 10) {
        port.pass(ms);
        if (scrolls) for (std::uint32_t at = 0; at < 6; ++at) stage.patches[at] = static_cast<std::uint8_t>(stage.patches[at] + 7);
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
        // Only a turn advances the simulated socket and clock.
        for (const auto until = GetTickCount64() + 5'000; attempt->encoding() && !port.waiting && GetTickCount64() < until;) { Sleep(pause); attempt->step(); }
    }
    void run(double ms) { for (double at = 0; at < ms; at += 10) turn(); }
    // The viewer follows the rules of web/src/staff-console-view.ts, and checks what it is shown. With `minds` it also watches the line by
    // itself, as the notes next to staff_console::timing say.
    bool minds = false, viewer_waits = false, asked_again = false, host_paused = false;
    std::vector<bool> pauses; // What the host has said about it.
    double seen_paint = 0;                 // The last picture that it has painted, or the announcement.
    std::optional<double> answered_at;     // When it has sent the last acknowledgment.
    int waits = 0, wholes = 0, tiles = 0;
    bool told_control = false, protected_screen = false;
    Content shows;
    staff_console::Message screen;
    void watch_the_line() {
        if (!minds || !viewer_mapping || viewer_waits || port.time.monotonic - (watches_renewals ? std::min(seen_paint, viewer_renewed) : seen_paint) < staff_console::timing::slow_ms) return;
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
                viewer_waits = asked_again = host_paused = false;
                seen_paint = port.time.monotonic;
                answered_at.reset();
            } else if (got.op == staff_console::Op::paused) {
                check(staff_console::pause_fits(got, screen) && screen.control && got.paused != host_paused, "the host speaks only of the desktop that is shown and used, and only when something has changed");
                host_paused = got.paused;
                pauses.push_back(got.paused);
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
                check(!answered_at || stage.taken.at(got.frame[8]).begun >= answer_heard, "a picture is never from before the last answer had arrived");
                received = staff_console::FrameRef{stamp, got.frame};
                if (!painting) continue;
                shows = std::move(next);
                if (!real) check(shows == stage.taken.at(got.frame[8]).content, "what the viewer shows is exactly what was on the screen");
                answer(staff_console::Op::ack, *received);
                acknowledged = received;
                if (viewer_waits && !asked_again && answered_at && port.time.monotonic - *answered_at < staff_console::timing::recovery_ms && (!watches_renewals || port.time.monotonic - viewer_renewed < staff_console::timing::slow_ms)) viewer_waits = false;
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
        if (op == staff_console::Op::ack) lines.send(viewer_side, Lane::media, false, [this] { lines.send(host_side, Lane::media, true, [this] { answer_heard = port.time.monotonic; }); });
    }
    double answer_heard = 0; // When the last acknowledgment has reached the host.
    bool may_type() const { return acknowledged && acknowledged->stamp == staff_console::Stamp{viewer_generation, viewer_mapping} && !viewer_waits && !host_paused; }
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

void wrong_clock() {
    TestPort unset;
    check(!unset.bind_clock(5'000'000, 999'999'999'999), "no 1970 or short relay time in BEGIN");
    TestPort port;
    check(port.bind_clock(4'750'000, 1'700'000'000'000) && port.now().wall == 1'700'000'000'250, "BEGIN queue time is spent");
    check(!port.bind_clock(5'000'000, 1'700'000'000'000), "no replay or move to a younger clock");
    port.time.monotonic--;
    const auto fault = port.now();
    check(fault.wall >= renewable_expiry && fault.monotonic == static_cast<double>(renewable_expiry), "QPC regression invalidates every lease");
    port.pass(5);
    check(port.now().wall >= renewable_expiry, "clock fault stays latched");
    for (const auto seconds : {-900, -2, 2, 350, 900}) {
        World it;
        it.port.pc_offset = seconds * 1'000;
        it.start().run(400);
        check(it.shown && it.agent.count(Op::granted), "a skewed PC gets the first grant");
        it.port.pc_offset = 1'800'000;
        it.run(1'000);
        it.port.pc_offset = -1'800'000;
        it.run(1'000);
        check(it.agent.count(Op::granted) >= 2 && !it.agent.count(Op::closing), "neither wall step interrupts renewal");
        it.stop();
        it.turn();
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "signed Stop uses relay time");
        it.finish();
    }
}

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

// ---- a silent line

constexpr std::uint32_t wide = 1'100, high = 70; // Three columns and two rows of tiles.
constexpr std::size_t picture_bytes = 900;       // Every picture is larger in these tests, and every lease is smaller.

// An ordinary desktop with tiles, a technician whose page watches the line by itself, and lanes that take a moment.
struct Desk : World {
    explicit Desk(double one_way = 10, std::int64_t life_ms = 600'000) {
        desktop(wide, high);
        script->tile_bytes = 1'000;
        minds = true;
        renew_ms = 300;
        relay.scope.hard_expiry = port.time.wall + life_ms;
        start();
        lines.delay[viewer_side] = lines.delay[host_side] = one_way;
        check(until([&] { return tiles >= 6 && may_type(); }) && wholes == 1 && told_control, "a desktop is shown, then sharp, and may be used");
    }
    void change(std::uint32_t first, std::uint32_t count = 1) { for (auto at = first; at < first + count; ++at) stage.patches[at % 6] = static_cast<std::uint8_t>(stage.patches[at % 6] + 7); }
    bool picture_travels() const { for (auto at = visible; at < noticed; ++at) if (port.media[at].size() > picture_bytes) return true; return false; }
    bool goes_on() const { return may_type() && !attempt->suspended(); }
    void same_screen(std::uint32_t generation, const std::string& what) const {
        check(active(), "the attempt goes on " + what + ", and has not ended with " + ending());
        check(viewer_generation == generation && !stage.gaps && !stage.left, "on the same screen " + what);
    }
};

const std::vector<std::string> moments{"at rest", "with a picture on its way", "with an answer on its way", "while a picture is taken", "right before a renewal", "right after one", "with many tiles on their way", "while somebody types"};
void wait_for_moment(Desk& it, std::size_t moment) {
    bool there = true;
    if (moment == 1) { it.change(1); there = it.until([&] { return it.picture_travels(); }); }
    if (moment == 2) { it.change(1); const auto shown = it.shown; there = it.until([&] { return it.shown > shown; }); }
    if (moment == 3) there = it.until([&] { return it.stage.asked > it.stage.given; });
    if (moment == 4) there = it.until([&] { return it.port.time.monotonic - it.viewer_asked >= it.renew_ms - 10; });
    if (moment == 5) there = it.until([&] { return it.port.time.monotonic - it.viewer_asked <= 10; });
    if (moment == 6) { it.change(0, 4); there = it.until([&] { return it.picture_travels(); }); }
    if (moment == 7) for (int at = 0; at < 5; ++at) it.say(World::key("a", 65, at % 2 == 0));
    check(there, "the moment comes: " + moments[moment]);
}

// Every length, on either side, on both lanes or on one of them, at every point of the exchange. The screen stays, the picture under the
// tiles stays, nothing that was made in the silence is ever typed, and everything goes on by itself.
void silences() {
    double slowest = 0;
    for (const double ms : {3'000.0, 4'500.0, 6'000.0, 8'000.0})
        for (const int sides : {1, 2, 3}) for (const int lanes : {1, 2, 3}) for (std::size_t moment = 0; moment < moments.size(); ++moment) {
            const std::string what = "after " + std::to_string(static_cast<int>(ms)) + " ms, sides " + std::to_string(sides) + ", lanes " + std::to_string(lanes) + ", " + moments[moment];
            Desk it;
            check(it.types(World::key("Shift", 16)) && it.stage.down.size() == 1, "a key is held");
            const auto generation = it.viewer_generation;
            const auto blanks = it.script->blanks;
            wait_for_moment(it, moment);
            const auto began = it.port.time.monotonic;
            const auto hush = [&](bool quiet) { for (const int side : {0, 1}) if (sides & (1 << side)) it.lines.hush(static_cast<Side>(side), quiet, lanes & 1, lanes & 2); };
            hush(true);
            // Only the host's own questions to the relay are missing then. Pictures, answers and the viewer's renewals all go on.
            const bool unnoticed = sides == 2 && lanes == 1;
            int at = 0;
            std::optional<std::size_t> typed;
            while (it.port.time.monotonic - began < ms) {
                ++at;
                if (it.may_type() && at % 5 == 0 && it.port.time.monotonic - began < ms - 100) it.say(at % 10 ? World::move(at) : World::key("x", 88));
                if (at % 40 == 0) it.change(static_cast<std::uint32_t>(at / 40));
                it.turn();
                it.same_screen(generation, what);
                const auto gone = it.port.time.monotonic - began;
                if (!unnoticed && gone >= 1'560) check(it.attempt->suspended() && (it.stage.down.empty() || gone < 1'580), "nothing is held, and nothing is typed " + what);
                if (it.attempt->suspended() && !typed) typed = it.stage.typed.size();
            }
            check(typed.has_value() != unnoticed && (!typed || it.stage.typed.size() == *typed), "nothing was typed once the line was silent " + what);
            check(it.stage.suspends == (unnoticed ? 0 : 1), "the helper hears of it once " + what);
            hush(false);
            const auto back = it.port.time.monotonic;
            check(it.until([&] { return it.goes_on(); }, 3'000), "everything goes on by itself " + what);
            slowest = std::max(slowest, it.port.time.monotonic - back);
            check(!typed || it.stage.typed.size() == *typed, "nothing from the silence is typed afterwards " + what);
            check(it.types(World::key("y", 89)), "and typing works again " + what);
            it.same_screen(generation, what);
            check(it.script->blanks == blanks, "with the picture that the viewer had, and not from nothing " + what);
            it.run(1'500);
            it.same_screen(generation, what);
            check(it.goes_on() && it.stage.suspends == (unnoticed ? 0 : 1), "and it stays like that " + what);
        }
    std::cout << "After a silence the technician goes on at most " << slowest << " ms after the line is back\n";

    for (const int sides : {1, 2, 3}) for (const int lanes : {1, 2, 3}) { // Longer than any lease. That is a real end, and what comes afterwards changes nothing.
        Desk it;
        it.types(World::key("Shift", 16));
        for (const int side : {0, 1}) if (sides & (1 << side)) it.lines.hush(static_cast<Side>(side), true, lanes & 1, lanes & 2);
        const auto began = it.port.time.monotonic;
        check(it.until([&] { return !it.active(); }, 12'000) && it.ending() == "lease_expired", "twelve seconds are too long: " + it.ending());
        const auto lasted = it.port.time.monotonic - began;
        check(lasted > 9'500 && lasted <= 10'050, "a lease lasts ten seconds, however late somebody hears of it: " + std::to_string(lasted));
        const auto typed = it.stage.typed.size(), sent = it.port.media.size();
        for (const int side : {0, 1}) it.lines.hush(static_cast<Side>(side), false);
        it.run(1'000);
        check(!it.active() && it.stage.typed.size() == typed && it.port.media.size() == sent && it.stage.down.empty(), "and what was late wakes nothing up");
    }
}

// The line is back, and for a while it is so slow that nobody may type over it. Nothing ends, nothing begins anew, and then it goes on.
void slow_recovery() {
    Desk it;
    const auto generation = it.viewer_generation;
    it.lines.hush(viewer_side, true);
    it.run(4'500);
    it.lines.delay[viewer_side] = 1'000;
    it.lines.hush(viewer_side, false);
    for (int at = 0; at < 600; ++at) { it.turn(); check(!it.may_type(), "two seconds for one picture are too long to type over it"); it.same_screen(generation, "while it is slow"); }
    it.lines.delay[viewer_side] = 10;
    check(it.until([&] { return it.goes_on(); }, 5'000) && it.types(World::key("a", 65)), "then it is fast again");
    it.same_screen(generation, "after that");
}

// Everything that was made in a short silence comes at once. It is far more than may be typed in one moment, and still no reason for a
// new screen.
void bursts() {
    for (const double ms : {600.0, 1'000.0, 1'300.0, 1'450.0, 1'600.0})
        for (const double phase : {0.0, 300.0, 700.0}) {
            Desk it;
            it.run(phase);
            const auto generation = it.viewer_generation;
            it.lines.hush(viewer_side, true);
            for (double at = 0; at < ms; at += 10) { if (it.may_type()) it.say(World::move(static_cast<int>(at))); it.turn(); }
            it.lines.hush(viewer_side, false);
            for (int at = 0; at < 200; ++at) { if (it.may_type() && at % 2) it.say(World::move(at)); it.turn(); }
            it.same_screen(generation, "after a burst that waited for " + std::to_string(ms) + " ms");
            const bool on = it.until([&] { return it.goes_on(); });
            const auto said = it.port.time.monotonic;
            const auto keys = it.stage.keys.size(), typed = it.stage.typed.size();
            if (on) it.say(World::key("a", 65));
            const bool done = on && it.until([&] { return it.stage.typed.size() > typed && it.stage.typed.back().text == World::key("a", 65); });
            check(done && it.port.time.monotonic - said <= 200, "and typing goes on: after " + std::to_string(ms) + " ms, phase " + std::to_string(phase) + ", on " + std::to_string(on) + ", done " + std::to_string(done) + " after " +
                std::to_string(it.port.time.monotonic - said) + " ms, events since " + std::to_string(it.stage.keys.size() - keys) + ", typed " + std::to_string(it.stage.typed.size() - typed) + " of " + std::to_string(it.typed) + ", silences " + std::to_string(it.stage.suspends));
        }
}

void desktop_permit_gaps() {
    for (const bool second : {false, true}) {
        Desk it;
        it.valid = 400;
        const auto first = it.viewer_generation;
        if (second) {
            it.talking = false;
            it.permit();
            it.run(280);
            check(it.active() && !it.viewer_mapping, "a stale desktop observation clears the screen before the permit expires");
            it.talking = true;
            check(it.until([&] { return it.viewer_generation == first + 1 && it.goes_on(); }), "a fresh permit opens a second screen");
            it.run(5'000);
            check(it.active() && it.goes_on() && it.viewer_generation == first + 1, "a second announcement does not stop the session");
        }
        check(it.until([&] { return it.attempt->transport()->record_room() && it.goes_on(); }), "the last receipt arrived");
        it.talking = false;
        it.permit();
        it.work();
        it.port.pass(460);
        it.permit(); // A new permit cannot bridge the one that expired while the Agent was delayed.
        it.work();
        check(!it.active() && it.ending() == "authority_expired", "a lapsed permit ends either screen for the same reason");
        check(it.relay_stops() && it.agent.last(Op::ended)->why == "stop_confirmed" && it.ending() == "authority_expired",
              "confirmation of cleanup does not replace the original reason");
    }
}

// A picture is given to the network only when nothing else waits for it. So a lease never waits behind two pictures.
void one_picture_in_the_queue() {
    {
        Desk desktop;
        desktop.change(0);
        const int asked = desktop.stage.asked, encoded = desktop.script->asked;
        check(desktop.until([&] { return desktop.stage.asked > asked; }), "a fresh desktop capture is in progress");
        desktop.port.pass(desktop.stage.takes_ms);
        desktop.port.waiting = 1; // A renewal began after the capture request.
        desktop.attempt->step();
        check(desktop.attempt->encoding(), "an intervening renewal does not discard the capture");
        const auto sent = desktop.port.media.size();
        desktop.port.pass(10);
        desktop.work();
        check(desktop.attempt->encoding() && desktop.port.media.size() == sent, "a ready picture never queues behind the renewal");
        desktop.port.waiting = 0;
        desktop.work();
        const auto pictures = desktop.pictures;
        check(desktop.until([&] { return desktop.pictures > pictures; }, 60) && desktop.script->asked == encoded + 1 &&
              desktop.stage.asked == asked + 1, "the same capture reaches the viewer before the next capture is due");
    }
    for (const double takes : {20.0, 110.0}) {
        Desk blocked;
        blocked.stage.takes_ms = takes;
        const int asked = blocked.stage.asked, encoded = blocked.script->asked;
        blocked.change(0);
        check(blocked.until([&] { return blocked.stage.asked > asked; }), "a desktop capture before a long write");
        blocked.port.pass(blocked.stage.takes_ms);
        blocked.port.waiting = 1;
        blocked.work();
        const auto sent = blocked.port.media.size();
        blocked.port.pass(ConsoleAttempt::pace_ms);
        check(blocked.wait_for([&] { return !blocked.attempt->encoding(); }) && blocked.port.media.size() == sent,
              "a blocked socket does not keep a result past the next capture interval");
        blocked.reading = false; // Keep the write in flight through a mandatory liveness capture.
        blocked.run(1'250);
        check(blocked.active() && blocked.port.waiting && blocked.stage.asked >= asked + 2 && blocked.script->asked == encoded + 1,
              "a busy lane wastes at most one encode even when a capture takes a full interval");
        blocked.port.waiting = 0;
        blocked.reading = true;
        check(blocked.until([&] { return blocked.pictures > 2 && blocked.goes_on() && blocked.script->asked > encoded + 1; }),
              "draining the lane permits a new encode and delivery");
    }
    {
        Desk resting;
        check(resting.until([&] { return resting.picture_travels() && resting.script->last_due && resting.script->last_sharp; }),
              "a resting tile is on the way");
        const auto tiles = resting.tiles;
        resting.change(0, 2);
        check(resting.until([&] { return resting.tiles == tiles + 1; }), "the resting tile arrives first");
        check(resting.until([&] { return resting.tiles == tiles + 3; }, 250), "the changed tiles follow without waiting for another resting interval");
    }
    Desk it;
    it.tight = true;
    it.lines.hush(host_side, true, false, true);
    const auto before = it.port.media.size();
    std::size_t leases = 0;
    for (int at = 0; at < 800; ++at) {
        it.change(static_cast<std::uint32_t>(at));
        it.turn();
        std::size_t pictures = 0;
        leases = 0;
        for (auto packet = before; packet < it.port.media.size(); ++packet) ++(it.port.media[packet].size() > picture_bytes ? pictures : leases);
        check(pictures <= 1, "one picture waits at most");
    }
    check(leases > 15, "while the leases go on: " + std::to_string(leases));
    it.lines.hush(host_side, false);
    it.tight = false;
    check(it.until([&] { return it.goes_on(); }) && it.active(), "and everything arrives in its order");
}

// A Stop in the middle of a silence, with a key held, on every side.
void stops_in_silence() {
    for (const int sides : {1, 2, 3}) for (const double ms : {200.0, 1'495.0, 1'505.0, 2'000.0, 7'000.0}) for (const std::uint8_t reason : {std::uint8_t{1}, std::uint8_t{2}}) {
        Desk it;
        check(it.types(World::key("Shift", 16)), "a key is held");
        it.change(1);
        for (const int side : {0, 1}) if (sides & (1 << side)) it.lines.hush(static_cast<Side>(side), true);
        it.run(ms);
        const auto sent = it.port.media.size();
        const bool silent = it.attempt->suspended();
        it.stop(reason);
        it.attempt->step();
        check(it.attempt->transport()->phase() == TransportPhase::stopping && it.port.last_text == "{\"type\":\"stop\"}" && it.agent.last(Op::closing), "a Stop waits for no line");
        check(it.ending() == (reason == 1 ? "local_stop" : "revoked") && it.number("origin") == "agent" && it.number("silent") == (silent ? "1" : "0") && (silent || ms < 1'560), "and has its own reason");
        it.run(50);
        check(it.stage.down.empty() && it.port.media.size() == sent, "the key is let go of at once, and nothing more leaves");
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and it is confirmed as soon as the relay is heard");
        it.finish();
    }
    for (const bool late : {false, true}) { // The helper is asked to let go, and never does.
        Desk it;
        it.types(World::key("Shift", 16));
        it.stage.lets_go = false;
        it.lines.hush(viewer_side, true);
        check(it.until([&] { return it.stage.suspends == 1; }), "silent");
        it.run(2'400);
        check(it.active(), "it has two and a half seconds for that");
        if (late) it.stage.lets_go = true;
        it.run(200);
        check(it.active() == late && (late || it.ending() == "input_unsettled"), "and then nobody goes on with a key that may be down");
        if (late) { it.lines.hush(viewer_side, false); check(it.until([&] { return it.goes_on(); }), "but it goes on when it was in time"); }
    }
}

// A receipt for a picture of a screen that is gone can take as long as the line does. The next screen waits for it.
void late_receipts() {
    for (const double ms : {3'000.0, 8'000.0}) {
        Desk it;
        it.change(1);
        check(it.until([&] { return it.picture_travels(); }), "a picture is on its way");
        const auto before = it.viewer_generation;
        it.lines.hush(viewer_side, true);
        it.sees->layout = 9; // Another display.
        it.run(ms);
        check(it.active() && it.viewer_generation == before && it.agent.last(Op::screen)->generation == before + 1 && !it.agent.last(Op::screen)->mapping, "the next screen waits for the receipt");
        const auto wholes = it.wholes;
        it.lines.hush(viewer_side, false);
        check(it.until([&] { return it.goes_on() && it.viewer_generation == before + 1; }) && it.wholes == wholes + 1, "then it opens, with a whole picture");
        bool paid = false;
        for (const auto& news : it.agent.heard) paid = paid || (news.op == Op::settled && (news.kinds & 8) && news.generation == before);
        check(paid, "and the Agent hears that the old picture is gone");
    }
    for (int offset = 0; offset < 150; offset += 10) { // A slow capture is under way just when the late answer comes. It shows something new, and still it is not the one that is sent: see view().
        Desk it;
        const auto generation = it.viewer_generation;
        it.change(1);
        check(it.until([&] { return it.picture_travels(); }), "a picture is on its way");
        it.lines.hush(viewer_side, true);
        it.stage.takes_ms = 150;
        it.run(1'700);
        it.change(2, 2);
        check(it.until([&] { return it.stage.asked > it.stage.given; }), "a capture begins all the same");
        it.run(offset);
        const auto under_way = it.stage.asked;
        const bool still = it.stage.asked > it.stage.given;
        it.lines.hush(viewer_side, false);
        check(it.until([&] { return it.goes_on(); }) && (!still || it.stage.asked > under_way), "it goes on with one that was begun after the answer");
        it.same_screen(generation, "after that");
    }
    for (int round = 0; round < 40; ++round) { // The screen changes at every point of a picture's way. An answer that crosses that counts for nothing.
        Desk it(40);
        const auto before = it.viewer_generation;
        it.change(0, 3);
        it.run(round * 10);
        it.sees->layout = 9;
        check(it.until([&] { return it.viewer_generation == before + 1 && it.goes_on(); }) && it.types(World::key("a", 65)), "the next screen opens, whatever was on its way");
        check(it.active() && it.screen.generation == before + 1, "over the same connection");
    }
}

// The viewer asks for a new beginning. On a lock or sign-in screen it does that after every silence.
void new_beginnings() {
    for (const double ms : {3'000.0, 4'500.0, 6'000.0, 8'000.0}) for (const bool keys : {false, true}) {
        World it;
        it.minds = true;
        it.renew_ms = 300;
        it.start();
        it.lines.delay[viewer_side] = it.lines.delay[host_side] = 10;
        check(it.until([&] { return it.may_type(); }) && it.told_control && it.types(World::key("1", 49)), "one digit on a sign-in page");
        const auto before = it.viewer_generation;
        it.lines.hush(viewer_side, true);
        if (keys) it.say(World::key("2", 50));
        it.run(ms);
        const auto typed = it.stage.typed.size();
        check(it.active() && it.viewer_generation == before && it.viewer_waits, "a silence ends no screen by itself");
        const auto wholes = it.wholes;
        it.lines.hush(viewer_side, false);
        check(it.until([&] { return it.viewer_generation > before && it.may_type(); }), "then the page begins anew");
        check(it.wholes > wholes && it.stage.typed.size() == typed && !it.stage.gaps, "with a picture, and nothing from before is typed");
        it.run(2'000);
        check(it.viewer_generation == before + 1 && it.active(), "once, and not again");
        check(it.types(World::key("3", 51)), "and typing works");
        it.stop();
        it.turn();
        check(std::stoi(it.number("silence_count")) >= 1 && it.number("resync_count") == "0" && it.relay_stops() && it.agent.last(Op::ended)->confirmed, "it ends clean");
    }
    for (const bool desk : {true, false}) { // Asked for at any time, also when the picture under the tiles is lost, and with the last picture or the one before.
        for (const bool one_before : {false, true}) {
            World it;
            if (desk) it.desktop(wide, high);
            it.start().run(700);
            const auto old = *it.received;
            it.stage.shade = 3;
            check(it.until([&] { return *it.received != old; }), "another picture");
            const auto before = it.viewer_generation;
            const auto wholes = it.wholes;
            const auto named = one_before ? old : *it.received;
            it.answer(staff_console::Op::resync, named);
            it.answer(staff_console::Op::resync, named);
            it.run(150);
            check(it.viewer_generation == before + 1 && it.may_type() && it.wholes == wholes + 1 && it.active(), "one new screen, which begins with a whole picture");
            it.answer(staff_console::Op::resync, named);
            it.run(200);
            check(it.viewer_generation == before + 1 && it.active(), "a request for a screen that is gone does nothing");
        }
        World wrong;
        if (desk) wrong.desktop(wide, high);
        wrong.start().run(300);
        auto other = *wrong.received;
        other.id[20] ^= 1;
        wrong.answer(staff_console::Op::resync, other);
        wrong.run(20);
        check(!wrong.active() && wrong.ending() == "invalid_console_message", "a picture that was never sent names nothing");
    }
    { // The very first picture of a screen is late for the host and not for the viewer, who begins to type at once.
        World it;
        it.desktop(wide, high);
        it.renew_ms = 300;
        it.stage.hangs = true;
        it.start().run(1'480);
        const auto before = it.viewer_generation;
        it.stage.hangs = false;
        it.lines.delay[viewer_side] = 50;
        check(it.until([&] { return it.may_type(); }), "a first picture");
        for (int at = 0; at < 10; ++at) { it.say(World::key("a", 65, at % 2 == 0)); it.turn(); }
        check(it.until([&] { return it.stage.paints.size() >= 2 && !it.attempt->suspended(); }) && it.stage.suspends == 1, "the host was waiting already");
        it.run(300);
        check(!it.stage.gaps && it.viewer_generation == before && it.active() && it.types(World::key("b", 66)), "and no number is missing afterwards: " + std::to_string(it.stage.gaps) + ", " + std::to_string(it.viewer_generation - before) + " new");
    }
    { // The computer itself was slow for a moment, while its desktop rests. The viewer waits for a fresh picture then, and gets it at once.
        Desk it;
        const auto generation = it.viewer_generation;
        for (int round = 0; round < 5; ++round) {
            const auto shown = it.shown;
            check(it.until([&] { return it.shown > shown; }), "a resting desktop");
            it.stage.takes_ms = 1e9; // One capture that hangs for a while. It is too old when it comes, and the next one is made.
            check(it.until([&] { return it.viewer_waits; }), "no picture for a second and a half");
            it.stage.takes_ms = 20;
            it.stage.release_work = true;
            const auto before = it.shown;
            check(it.until([&] { return it.shown > before; }), "a picture again");
            const auto painted = it.port.time.monotonic;
            check(it.until([&] { return it.goes_on(); }) && it.port.time.monotonic - painted <= 300, "and the one that brings everything back follows at once: " + std::to_string(it.port.time.monotonic - painted));
            it.same_screen(generation, "after a slow moment");
        }
    }
    for (const bool desk : {true, false}) { // Only the host has noticed something, because an answer was late. A desktop goes on by itself. On a sign-in page the technician has to look again.
        World it;
        if (desk) it.desktop(wide, high);
        it.renew_ms = 300;
        it.start().run(300);
        check(it.types(World::key("1", 49)), "somebody types");
        const auto before = it.viewer_generation;
        it.painting = false;
        it.stage.shade = 5;
        const auto wholes = it.wholes;
        check(it.until([&] { return desk ? it.attempt->suspended() : it.viewer_generation > before; }) && it.active(), "no answer for a second and a half");
        it.painting = true;
        if (desk) {
            it.answer(staff_console::Op::ack, *it.received);
            it.acknowledged = it.received;
            it.shows = it.stage.taken.at(it.received->id[8]).content;
            it.attempt->step();
            check(it.attempt->suspended(), "a late answer is not enough");
        }
        check(it.until([&] { return it.may_type() && !it.attempt->suspended(); }) && it.viewer_generation == before + (desk ? 0 : 1), desk ? "the next picture is" : "a new page begins, once");
        check(desk || it.wholes > wholes, "with a whole picture");
        check(it.types(World::key("a", 65)) && it.active(), "and typing works");
    }
    for (const bool control : {true, false}) { // A page whose first picture is late. Nobody could have typed on it, so it stays.
        World it;
        it.renew_ms = 300;
        it.controls = control;
        it.stage.hangs = true;
        it.start().run(1'800);
        it.stage.hangs = false;
        check(it.until([&] { return it.may_type() && !it.attempt->suspended(); }) && it.viewer_generation == 1 && it.active(), "a first picture that was late");
        if (control) check(it.types(World::key("1", 49)) && it.viewer_generation == 1, "and the same page takes the first digit");
    }
}

void quality_choices() {
    const auto request = [](World& it, const staff_console::FrameRef& frame) {
        staff_console::Message move;
        move.op = staff_console::Op::move_tab;
        move.generation = frame.stamp.generation;
        move.mapping = frame.stamp.mapping;
        move.frame = frame.id;
        move.down = true;
        it.relay.answer(move);
    };
    {
        Desk it;
        it.run(100);
        const auto frame = *it.acknowledged;
        request(it, frame);
        request(it, frame);
        it.run(100);
        check(it.stage.movements == 1 && it.stage.keys.empty(), "a single movement request without an input event");
    }
    {
        Desk it;
        it.run(100);
        it.stage.types = false;
        it.say(World::key("Shift", 16));
        it.say(World::key("Shift", 16, false));
        check(it.until([&] { return !it.stage.keys.empty(); }), "input is waiting at the helper");
        request(it, *it.acknowledged);
        it.run(60);
        check(!it.stage.movements && it.stage.typed.empty() && it.stage.keys.size() == 1, "a step cannot overtake a queued key release");
        it.stage.types = true;
        it.run(300);
        check(!it.stage.movements && it.stage.typed.size() == 2 && it.stage.down.empty(), "the move was discarded, the input kept");
    }
    {
        Desk it;
        it.renewing = false;
        check(it.until([&] { return it.attempt->suspended(); }), "no renewals, so the desktop is suspended");
        it.run(100);
        check(it.acknowledged.has_value(), "the paused picture is still on the screen");
        request(it, *it.acknowledged);
        it.run(100);
        check(!it.stage.movements && it.attempt->suspended() && it.active(), "no tab movement during a suspension");
        check(it.until([&] { it.port.waiting = 1; return it.attempt->next_wake() - it.port.time.monotonic >= 20; }, 300),
              "an idle suspended screen with buffered media does not poll every five milliseconds");
    }
    {
        Desk it;
        it.run(100);
        auto wrong = *it.acknowledged;
        wrong.id[20] ^= 1;
        request(it, wrong);
        it.run(80);
        check(!it.stage.movements && it.active(), "the signed frame must be the one shown");
        const auto old = *it.acknowledged;
        it.sees->layout = 9;
        check(it.until([&] { return it.viewer_generation > old.stamp.generation && it.may_type(); }), "a new desktop is shown");
        request(it, old);
        it.run(80);
        check(!it.stage.movements && it.active(), "no late movement on the next desktop");
    }
    {
        World it;
        it.desktop(wide, high);
        it.controls = false;
        it.start().run(500);
        check(it.acknowledged && !it.told_control, "a view-only desktop was painted");
        request(it, *it.acknowledged);
        it.run(80);
        check(!it.stage.movements && it.active(), "no movement without control");
    }
    using staff_console::Quality;
    const auto choose = [](World& it, const staff_console::FrameRef& frame, Quality quality) {
        staff_console::Message choice;
        choice.op = staff_console::Op::quality;
        choice.generation = frame.stamp.generation;
        choice.mapping = frame.stamp.mapping;
        choice.frame = frame.id;
        choice.quality = quality;
        it.relay.answer(choice);
    };
    {
        World it;
        it.desktop(wide, high);
        it.talking = false;
        it.start(false);
        staff_console::FrameRef early{{1, 1}, {}};
        early.id[7] = early.id[8] = 1;
        choose(it, early, Quality::text);
        it.run(100);
        check(it.active() && !it.viewer_mapping && !it.script->asked, "no permit means no painted desktop or choice");
        it.talking = true;
        it.permit();
        check(it.until([&] { return it.may_type(); }) && it.script->offered && it.script->last_quality == Quality::automatic,
              "a premature preference cannot carry into the first screen");
    }
    Desk it;
    it.run(180);
    const auto frame = *it.acknowledged;
    const int before = it.pictures;
    choose(it, frame, Quality::text);
    check(it.until([&] { return it.pictures > before; }, 400) && it.script->text_due && it.script->last_quality == Quality::text,
          "Sharper text makes a still, already sharp desktop due before the ordinary refresh");
    it.run(80);
    request(it, *it.acknowledged);
    it.change(0, 3);
    const auto showing = it.pictures;
    check(it.until([&] { return it.pictures >= showing + 2; }, 600) && it.stage.movements == 1 &&
          it.script->last_quality == Quality::text && it.script->last_room > 16 * 1024,
          "a tab step on a changing desktop keeps Sharper text and the ordinary budget");
    it.run(80);
    choose(it, *it.acknowledged, Quality::faster);
    it.run(200);
    check(it.script->last_quality == Quality::faster && it.script->last_room <= faster_bytes, "a new choice reaches the encoder");
    it.sees->layout = 9;
    check(it.until([&] { return it.viewer_generation > frame.stamp.generation && it.may_type(); }) &&
          it.script->last_quality == Quality::automatic, "the next desktop starts in Automatic");
    choose(it, frame, Quality::text);
    it.run(200);
    check(it.active() && it.script->last_quality == Quality::automatic && it.stage.typed.empty(), "an old choice settles nothing and is never typed");
}

// First only looking, then typing as well. The viewer is told with a new screen, whichever way the Agent says it.
void control_comes_later() {
    for (const bool desk : {false, true}) for (const bool revoked : {false, true}) {
        World it;
        if (desk) it.desktop(wide, high);
        it.controls = false;
        it.start().run(400);
        const auto before = it.viewer_generation;
        check(it.may_type() && !it.told_control && it.stage.paints.empty(), "a screen to look at");
        it.say(World::key("a", 65));
        it.run(300);
        check(it.viewer_generation == before && it.stage.keys.empty() && it.active(), "keys do nothing there");
        it.controls = true;
        if (revoked) { auto made = World::message(Op::revoke); made.version = it.version; it.agent.say(made); }
        it.permit();
        check(it.until([&] { return it.viewer_generation == before + 1 && it.may_type(); }) && it.told_control && it.types(World::key("a", 65)), "then a new one to type on");
        it.run(1'000);
        check(it.viewer_generation == before + 1, "one");
        it.controls = false;
        check(it.until([&] { return it.viewer_generation == before + 2 && it.may_type(); }) && !it.told_control && it.active(), "and the other way round");
    }
    World prompt; // Nobody answers a UAC prompt from here, whatever the Agent allows.
    prompt.sees = Observation{true, 2, Lock::unlocked, 1, false, Desktop::winlogon, true, 1, 5, 3, 64, 48, Coverage::local_verified};
    prompt.start().run(400);
    check(prompt.may_type() && !prompt.told_control && prompt.screen.kind == staff_console::ScreenKind::uac, "a UAC prompt is only for looking");
}

// Where a key has ended up says nothing about whether it is down.
void placements() {
    using secure_console::InputPlacement;
    for (const auto placement : {InputPlacement::closed, InputPlacement::changed, InputPlacement::unanswered, InputPlacement::withdrawn})
        for (const bool holds : {false, true}) {
            World it;
            if (holds) it.desktop();
            it.start().run(300);
            const auto before = it.viewer_generation;
            it.stage.placements = {placement};
            check(it.types(holds ? World::key("Shift", 16) : World::key("4", 52)), "a key");
            check(it.until([&] { return it.viewer_generation == before + 1 && it.may_type(); }) && it.active(), "its screen ends, and the attempt goes on");
            check(it.types(World::key("a", 65)), "on a new one");
            it.stop();
            it.turn();
            check(it.relay_stops() && it.agent.last(Op::account)->complete && it.agent.last(Op::ended)->confirmed, "and nothing is missing at the end");
            it.finish();
        }
    { // A key that Windows has got while its desktop went away. It is up again, so its helper may leave before it has said anything more.
        World it;
        it.desktop();
        it.start().run(300);
        it.stage.placements = {InputPlacement::closed};
        it.stage.settles = false;
        it.say(World::key("Shift", 16));
        check(it.until([&] { return it.stage.typed.size() == 1; }) && it.stage.down.empty(), "nothing is down");
        it.turn();
        it.talking = false;
        auto gone = World::message(Op::helper_gone);
        gone.helper = 5;
        gone.planned = true;
        it.agent.say(gone);
        it.run(50);
        check(it.active(), "and that is no reason to end: " + it.ending());
    }
    { // The end of a key that was one step never holds anything up.
        World it;
        it.start().run(300);
        it.stage.types = false;
        for (const bool down : {true, false, true, false}) it.say(World::key("7", 55, down));
        it.run(30);
        check(it.stage.keys.size() == 4, "both ends of a digit go at once");
        it.stage.types = true;
        it.run(50);
        check(it.stage.typed.size() == 4 && it.stage.down.empty(), "in their order");
    }
    // The last digit of a PIN. Its page closes, its helper leaves, and only a moment later Windows says who has signed in.
    for (const bool planned : {true, false}) for (const double gap : {0.0, 100.0, 900.0}) for (const bool told : {false, true}) {
        World it;
        it.start().run(300);
        it.say(World::key("1", 49));
        it.say(World::key("1", 49, false));
        it.stage.placements = {InputPlacement::same, InputPlacement::same, InputPlacement::closed};
        it.say(World::key("2", 50));
        check(it.until([&] { return it.stage.typed.size() == 3; }), "the last digit");
        it.talking = false;
        it.run(30);
        auto gone = World::message(Op::helper_gone);
        gone.helper = 5;
        gone.planned = planned;
        it.agent.say(gone);
        it.run(20);
        const auto waiting = [&](Lock lock) { it.sees = Observation{true, 2, lock, 1, false, Desktop::other, false, 0, 0, 0, 0, 0, Coverage::none}; it.permit(0, false); };
        for (double at = 0; at < gap; at += 50) { if (told) waiting(at * 2 < gap ? Lock::locked : Lock::unlocked); it.run(50); }
        check(it.active() && !it.viewer_mapping, "nothing is shown meanwhile, and nothing ends: " + it.ending());
        it.give_helper(6);
        it.controls = false;
        it.desktop(wide, high);
        it.sees->coverage = Coverage::none; // Its Stop tab is not there yet.
        if (told) { it.permit(0, false); it.run(50); check(it.active() && !it.viewer_mapping, "nor without a Stop tab"); }
        it.sees->coverage = Coverage::local_verified;
        it.talking = true;
        check(it.until([&] { return it.may_type() && !it.protected_screen; }) && !it.told_control, "then the desktop is there, first to look at");
        it.controls = true;
        check(it.until([&] { return it.told_control && it.may_type(); }) && it.types(World::key("a", 65)) && it.active(), "and then to use");
        it.stop();
        it.turn();
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and it ends clean");
        it.finish();
    }
    { // Something covers the Stop tab for a while. Nobody sees anything, and nothing has ended.
        Desk it;
        const auto before = it.viewer_generation;
        it.talking = false;
        auto revoke = World::message(Op::revoke);
        revoke.version = it.version;
        it.agent.say(revoke);
        it.sees->coverage = Coverage::none;
        for (int at = 0; at < 100; ++at) { it.permit(0, false); it.run(50); check(it.active(), "a covered Stop tab ends nothing here: " + it.ending()); }
        check(it.viewer_generation > before && it.viewer_generation <= before + 2 && !it.viewer_mapping, "but the screen is gone");
        it.sees->coverage = Coverage::local_verified;
        it.talking = true;
        check(it.until([&] { return it.goes_on(); }) && it.types(World::key("a", 65)), "until it can be pressed again");
    }
}

// ---- what becomes of a picture

void outcomes() {
    const std::map<Encoding, std::string> names{{Encoding::none, "invalid_capture_count"}, {Encoding::oversize, "oversize_count"}, {Encoding::cancelled, "cancelled_count"}, {Encoding::expired, "expired_count"},
        {Encoding::invalid_capture, "invalid_capture_count"}, {Encoding::unchanged, "unchanged_count"}, {Encoding::codec_error, "codec_error_count"}};
    for (const auto& [outcome, name] : names) {
        World it;
        it.desktop(wide, high);
        const int many = outcome == Encoding::codec_error ? ConsoleAttempt::codec_tries - 1 : 30;
        it.script->next.assign(static_cast<std::size_t>(many), outcome);
        it.start().run(100);
        check(!it.pictures && it.active(), "no picture comes of that");
        check(it.until([&] { return it.may_type(); }, 5'000) && it.wholes == 1, "until one does");
        it.script->next.assign(static_cast<std::size_t>(many), outcome); // Also later, in the middle of everything.
        it.stage.shade = 9;
        check(it.until([&] { return it.shows[5] == 19; }, 5'000) && it.active(), "a change is shown as soon as it can be");
        it.stop();
        it.turn();
        check(std::stoi(it.number(name)) >= 2 * many, "and every one of them was counted: " + name + " " + it.number(name));
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "nothing is left over");
        it.finish();
    }
    for (const auto between : {Encoding::none, Encoding::oversize, Encoding::cancelled, Encoding::expired, Encoding::invalid_capture, Encoding::unchanged}) { // Errors that are not one after another say nothing about the encoder.
        World it;
        it.desktop(wide, high);
        for (int at = 0; at < 10; ++at) { it.script->next.push_back(Encoding::codec_error); it.script->next.push_back(Encoding::codec_error); it.script->next.push_back(between); }
        it.start();
        check(it.until([&] { return it.may_type(); }, 5'000) && it.active(), "twenty errors, and never three in a row");
        it.stop();
        it.turn();
        check(it.number("codec_error_count") == "20", "all of them counted");
    }
    { // An encoder that never works.
        World it;
        it.script->next.assign(50, Encoding::codec_error);
        it.start();
        check(it.until([&] { return !it.active(); }) && it.ending() == "codec_error" && it.number("codec_error_count") == "3", "is broken, and says so");
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and that is a clean end");
    }
    { // The largest picture there is, and one byte more.
        World it;
        it.script->whole_bytes = 245'687;
        it.start().run(300);
        check(it.pictures >= 1 && it.active(), "the largest picture leaves");
        World over;
        over.script->whole_bytes = 245'688;
        over.start().run(5'000);
        check(!over.pictures && over.active(), "a larger one never does, and ends nothing at once");
        over.run(7'100);
        check(!over.active() && over.ending() == "first_frame_timeout" && std::stoi(over.number("unsent_count")) > 20, "but it was counted, and somebody has to show something");
    }
    { // What the encoder is asked for.
        World it;
        it.desktop(wide, high);
        it.start();
        check(it.until([&] { return it.wholes == 1; }) && it.script->last_tiles && it.script->last_room == 40 * 1'024, "the first picture is whole, and 40 KiB at most");
        const auto tiles = it.tiles;
        const auto at = it.port.time.monotonic;
        check(it.until([&] { return it.tiles == 6; }) && tiles == 0 && it.port.time.monotonic - at <= 400, "tiles follow at once, at their own pace");
        World page;
        page.start().run(400);
        check(!page.script->last_tiles && page.tiles == 0, "a sign-in page has none");
        World large;
        large.desktop(3'841, 64);
        large.start().run(400);
        check(!large.script->last_tiles && large.wholes >= 1 && large.tiles == 0, "nor has a screen that is too wide");
    }
    for (const bool fills : {false, true}) { // A page has no tiles. It gets sharper with another picture, as long as more room makes a better one.
        World it;
        it.script->whole_bytes = fills ? 30'000 : 10'000;
        it.lines.delay[viewer_side] = 0;
        it.start();
        it.lines.delay[viewer_side] = 20;
        check(it.until([&] { return it.pictures == 1; }), "a first picture");
        double last = it.port.time.monotonic;
        int sooner = 0;
        for (int at = 0; at < 75; ++at) { const auto before = it.pictures; it.turn(); if (it.pictures > before) { check(it.port.time.monotonic - last >= 190, "never sooner than after 200 ms"); last = it.port.time.monotonic; ++sooner; } }
        check((sooner > 0) == fills && sooner <= 3, fills ? "a picture that had filled its room is followed by a better one: " + std::to_string(sooner) : "one that had not is as good as it gets: " + std::to_string(sooner));
    }
    { // A computer so slow that the permit of the moment ends while it works. Newer leave carries the picture on.
        World it;
        it.stage.takes_ms = 230;
        it.start();
        check(it.until([&] { return it.pictures == 1; }) && it.viewer_generation == 1, "a slow picture is still a picture");
        double most = 0;
        for (int at = 0; at < 1'000; ++at) { it.turn(); check(it.viewer_generation == 1 && !it.attempt->suspended(), "and slowness begins no new screen"); most = std::max(most, it.port.time.monotonic - it.painted_at); }
        check(most < 1'100, "a resting screen gets a new picture in time: " + std::to_string(most));
    }
}

// ---- how it ends

void reasons() {
    const auto look = [](World& it, const std::function<void(Observation&)>& change) { auto seen = it.seen(); change(seen); it.sees = seen; it.permit(); };
    struct Way { std::string trigger, origin; std::function<void(World&)> act; };
    const std::vector<Way> ways{
        {"local_stop", "agent", [](World& it) { it.stop(1); }},
        {"revoked", "agent", [](World& it) { it.stop(2); }},
        {"shutdown", "agent", [](World& it) { it.agent.say(World::message(Op::finish)); }},
        {"remote_stop", "relay", [](World& it) { it.relay.host->text(Lane::control, it.relay.stop_notice()); }},
        {"progress_timeout", "relay", [](World& it) { it.relay.host->text(Lane::control, it.relay.ended_notice("progress_timeout", false)); }},
        {"lease_expired", "relay", [](World& it) { it.relay.host->text(Lane::control, it.relay.ended_notice("lease_expired", false)); }},
        {"lease_expired", "peer", [](World& it) { it.renewing = false; it.run(10'000); }},
        {"lane_dropped", "peer", [](World& it) { it.relay.host->closed(Lane::media); }},
        {"lane_dropped", "peer", [](World& it) { it.relay.host->closed(Lane::control); }},
        {"hard_expiry", "peer", [](World& it) { it.port.pass(600'000); }},
        {"authority_expired", "agent", [](World& it) { it.talking = false; it.valid = 100; it.permit(); it.run(150); }},
        {"picture_stale", "peer", [](World& it) { it.painting = false; it.stage.shade = 4; it.run(13'000); }},
        {"picture_stale", "peer", [](World& it) { it.script->next.assign(5'000, Encoding::unchanged); it.run(12'500); }},
        {"invalid_frame_ack", "peer", [](World& it) { auto other = *it.received; other.id[20] ^= 1; it.answer(staff_console::Op::ack, other); }},
        {"invalid_frame_ack", "peer", [](World& it) { it.answer(staff_console::Op::cleared, *it.received); }},
        {"invalid_signature", "peer", [](World& it) {
            staff_console::Message made;
            made.op = staff_console::Op::ack;
            made.generation = it.received->stamp.generation;
            made.mapping = it.received->stamp.mapping;
            made.frame = it.received->id;
            auto proof = it.relay.sign(made);
            proof.back() ^= 1;
            it.relay.record(RecordKind::frame_ack, proof);
        }},
        {"protocol_error", "peer", [](World& it) { it.relay.host->text(Lane::control, "{"); }},
        {"protocol_error", "agent", [](World& it) { it.talking = false; --it.version; it.permit(); }},
        {"clock_error", "agent", [](World& it) { it.talking = false; it.permit(-50); }},
        {"helper_lost", "agent", [](World& it) { it.give_helper(7); }},
        {"invalid_picture", "helper", [](World& it) { it.stage.wrong = true; it.run(200); }},
        {"input_unsettled", "peer", [](World& it) { it.stage.outcomes = {staff_console::Delivery::unknown}; it.say(World::key("a", 65)); it.run(50); }},
        {"helper_unsettled", "peer", [](World& it) { while (it.stage.asked == it.stage.given) it.turn(1); it.stage.hangs = true; it.believed = it.stage.front = 2; it.permit(); it.run(2'600); }},
        {"session_replaced", "peer", [&](World& it) { look(it, [](Observation& seen) { seen.session = 3; }); }},
        {"identity_changed", "peer", [&](World& it) { look(it, [](Observation& seen) { seen.logon = 2; }); }},
        {"remote_session", "peer", [&](World& it) { look(it, [](Observation& seen) { seen.console = false; }); }},
        {"signed_out", "peer", [&](World& it) { look(it, [](Observation& seen) { seen.logon = 0; seen.prelogon = true; }); }},
    };
    for (const auto& way : ways) {
        World it;
        if (way.trigger == "picture_stale") it.desktop(); // A lock or sign-in page would begin anew long before that.
        it.start().run(400);
        check(it.may_type(), "a screen");
        way.act(it);
        it.attempt->step();
        const auto closing = it.agent.last(Op::closing);
        check(closing && closing->trigger == way.trigger && it.number("origin") == way.origin, "the reason is " + way.trigger + " from " + way.origin + ", not " + it.ending() + " from " + it.number("origin") + ": " + (closing ? closing->summary : ""));
        check(std::stoi(it.number("code")) > 0, "with its exact number: " + way.trigger);
        // The Agent repeats nothing but numbers and its own words.
        std::istringstream pairs(closing->summary);
        int count = 0;
        for (std::string pair; std::getline(pairs, pair, ' '); ++count) {
            const auto at = pair.find('=');
            const auto value = at == pair.npos ? std::string() : pair.substr(at + 1);
            const bool number = !value.empty() && value.size() < 20 && value.find_first_not_of("0123456789") == value.npos;
            check(at > 0 && at <= 40 && (pair.starts_with("origin=") || pair.starts_with("input_first=") || pair.starts_with("input_kind=") || value == "unavailable" || number), "a number: " + pair);
        }
        check(closing->summary.find("input_unbroken") == std::string::npos, "nobody here has seen whether the desktop was the same all along");
        check(count >= 23 && count <= 32 && closing->summary.size() < 900, "all of them, and no more: " + std::to_string(count));
        check(it.number("input_first") == (way.trigger == "input_unsettled" ? "result_unknown" : "none") && (count == 23) == (way.trigger != "input_unsettled"), "and about input only when there is something to say: " + closing->summary);
        it.relay.host->closed(Lane::control); // Whatever goes wrong afterwards changes nothing about it.
        it.stop_asked = true;
        it.run(100);
        check(it.agent.count(Op::closing) == 1 && it.ending() == way.trigger, "the first reason stays");
    }
    for (const auto& word : end_words) { // Each reason once, with a word that fits into the record.
        check(end_trigger(word.said) == word.trigger && !word.trigger.empty() && word.trigger.size() <= control::max_trigger, "a known word");
        check(std::count_if(std::begin(end_words), std::end(end_words), [&](const auto& other) { return other.said == word.said; }) == 1, "said once: " + std::string(word.said));
    }
    check(end_trigger("something else") == "unknown" && !end_code("something else"), "and nothing that nobody knows");
    World quick; // Before there was anything to count.
    quick.open();
    quick.relay.scope.socket_target = "wss://";
    quick.begin();
    check(quick.ending() == "protocol_error" && quick.number("last_paint_age_ms") == "unavailable", "what never was is not a number");
}

// ---- for a long time

// Twenty-five minutes on one line that falls silent again and again, and ten on the other one, while somebody scrolls, rests and types.
void long_day() {
    int silent = 0, typed = 0;
    for (const auto& [side, minutes] : {std::pair{viewer_side, 25}, std::pair{host_side, 10}}) {
        std::mt19937 random(static_cast<unsigned>(minutes));
        const auto roll = [&](unsigned sides) { return random() % sides; };
        Desk it(10, (minutes + 2) * 60'000);
        const auto generation = it.viewer_generation;
        const double lengths[] = {3'000, 4'500, 6'000, 8'000};
        const auto end = it.port.time.monotonic + minutes * 60'000.0;
        double next = it.port.time.monotonic + 30'000;
        for (int episode = 0; it.port.time.monotonic < end;) {
            const auto kind = static_cast<int>(it.port.time.monotonic / 7'000) % 3; // Scrolling, resting, typing.
            if (kind == 0) it.change(0, 6); else if (kind == 2 && !roll(20)) it.change(roll(6));
            if (it.goes_on() && kind == 2 && !roll(15)) it.say(roll(2) ? World::key("a", 65, roll(2) == 0) : World::key("Shift", 16, roll(2) == 0));
            it.turn();
            if (it.port.time.monotonic >= next) {
                it.lines.hush(side, true);
                it.run(lengths[episode++ % 4]);
                it.lines.hush(side, false);
                check(it.until([&] { return it.goes_on(); }, 3'000), "it goes on after silence " + std::to_string(episode));
                ++silent;
                next = it.port.time.monotonic + 22'000 + roll(34'000);
            }
            it.same_screen(generation, "in minute " + std::to_string(static_cast<int>(it.port.time.monotonic / 60'000)));
        }
        typed += static_cast<int>(it.stage.typed.size());
        it.stop();
        it.turn();
        check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and it ends clean");
    }
    std::cout << "Thirty-five minutes on one screen each, with " << silent << " silences and " << typed << " keys\n";
    check(silent >= 40 && typed > 500, "long enough");
}

// Everything at once, in an order that nobody has thought of, but always the same one.
void storms() {
    using staff_console::Delivery;
    int silent = 0, screens = 0, pictures = 0, typed = 0, resyncs = 0, confirmed = 0;
    constexpr unsigned seeds = 80;
    for (unsigned seed = 1; seed <= seeds; ++seed) {
        std::mt19937 random(seed);
        const auto roll = [&](unsigned sides) { return random() % sides; };
        World it;
        const bool desk = seed % 3 != 0;
        if (desk) it.desktop(wide, high);
        it.script->tile_bytes = 1'000;
        it.minds = true;
        it.renew_ms = 300;
        it.start();
        for (auto& delay : it.lines.delay) delay = roll(60);
        double quiet_until = 0, calm_until = it.port.time.monotonic + 1'000;
        std::uint32_t layout = 3;
        const auto what = [&] { return "seed " + std::to_string(seed) + " at " + std::to_string(it.port.time.monotonic) + ": " + it.ending() + ", code " + it.number("code"); };
        for (int turn = 0; turn < 4'000; ++turn) {
            const auto now = it.port.time.monotonic;
            if (quiet_until > 0 && now >= quiet_until) { for (const auto side : {viewer_side, host_side}) it.lines.hush(side, false); quiet_until = 0; calm_until = now + 3'500; }
            if (quiet_until <= 0 && now >= calm_until && !roll(150)) {
                const auto sides = 1 + roll(3), lanes = 1 + roll(3);
                for (const int side : {0, 1}) if (sides & (1u << side)) it.lines.hush(static_cast<Side>(side), true, (lanes & 1) != 0, (lanes & 2) != 0);
                quiet_until = now + 300 + roll(7'700);
                ++silent;
            }
            if (!roll(6)) it.stage.patches[roll(6)] = static_cast<std::uint8_t>(roll(200));
            if (!roll(70)) it.stage.shade = static_cast<int>(roll(15));
            if (!roll(400)) { if (desk) it.sees->layout = ++layout; else it.stage.front = it.believed = static_cast<int>(1 + roll(11)); }
            if (!roll(60)) it.stage.takes_ms = roll(150);
            if (!roll(90)) it.script->next.push_back(static_cast<Encoding>(static_cast<int>(Encoding::unchanged) + static_cast<int>(roll(4)))); // Everything that is no fault.
            if (!roll(200)) it.stage.placements.push_back(secure_console::InputPlacement::closed);
            if (!roll(300)) it.stage.outcomes.push_back(Delivery::refused);
            if (!roll(250)) it.stage.settles_ms = roll(300);
            if (desk && !roll(500) && it.received && it.received->stamp.generation == it.viewer_generation) { it.answer(staff_console::Op::resync, *it.received); ++resyncs; }
            if (!roll(700)) it.controls = !it.controls;
            if (it.may_type() && !roll(4)) { const auto key = roll(4); it.say(key == 0 ? World::move(static_cast<int>(roll(60'000))) : key == 1 ? World::key("a", 65, roll(2) == 0) : key == 2 ? World::key("Shift", 16, roll(2) == 0) : "{\"type\":\"release\"}"); }
            it.turn(1 + roll(20));
            check(it.active(), "nothing here is a reason to end: " + what());
            check(!it.stage.gaps, "no number is ever missing: " + what());
        }
        for (const auto side : {viewer_side, host_side}) it.lines.hush(side, false);
        it.controls = true;
        it.script->next.clear();
        it.stage.placements.clear();
        it.stage.outcomes.clear();
        check(it.until([&] { return it.told_control && it.may_type() && !it.attempt->suspended(); }, 6'000) && it.active(), "in the end everything works again: " + what());
        it.run(1'500);
        check(!desk || it.shows == it.stage.content(it.screen.width, it.screen.height), "and the technician sees what there is: " + what());
        screens += static_cast<int>(it.viewer_generation);
        pictures += it.pictures;
        typed += static_cast<int>(it.stage.typed.size());
        it.stage.settles_ms = 0;
        it.stop();
        it.turn();
        confirmed += it.relay_stops() && it.agent.last(Op::ended)->confirmed;
        it.finish();
    }
    std::cout << "Everything at once: " << silent << " silences, " << screens << " screens, " << pictures << " pictures, " << typed << " keys, " << resyncs << " requests for a new screen, " << confirmed << " of " << seeds << " ends confirmed\n";
    check(silent > 250 && screens > 600 && pictures > 7'000 && typed > 5'000 && resyncs > 100 && confirmed == seeds, "everything happened often, and every end was clean");
}

// ---- what the helper has left behind

// A helper ends right after it has given everything back. Its account and the word about its end come in the same turn, in either order.
void departures() {
    for (const bool desk : {true, false}) for (const double late : {0.0, 10.0, 100.0, 240.0}) for (const bool next_at_once : {false, true}) for (const bool account : {true, false}) {
        const std::string what = std::string(desk ? "desktop" : "page") + ", words after " + std::to_string(static_cast<int>(late)) + " ms" + (next_at_once ? ", the next helper at once" : "") + (account ? "" : ", no account");
        World it;
        if (desk) it.desktop();
        it.start().run(300);
        it.talking = false;
        it.permit();
        if (desk) { // A key is held.
            it.say(World::key("Shift", 16));
            check(it.until([&] { return it.stage.down.size() == 1; }), "a key is down");
        } else { // The last digit is on its way. Without an account nobody ever hears what became of it.
            it.stage.types = account;
            it.say(World::key("4", 52));
        }
        it.stage.shuts = true; // The page is gone.
        it.stage.settles = account;
        it.stage.deaf_until = it.port.time.monotonic + 10 + late;
        it.port.pass(10);
        auto gone = World::message(Op::helper_gone);
        gone.helper = 5;
        gone.planned = true;
        it.agent.say(gone);
        it.sees.reset();
        it.stage.ordinary = false;
        it.stage.front = it.believed = 2;
        if (next_at_once) it.give_helper(6);
        const auto began = it.port.time.monotonic;
        it.attempt->step();
        it.until([&] { return !it.active(); }, 400);
        if (!account) {
            check(!it.active() && it.ending() == "input_unsettled" && it.number("input_first") == "helper_exit_owed" && it.number("input_helper") == "5" && it.number("input_held") == (desk ? "1" : "0"), "without an account nobody goes on: " + what + ": " + it.ending() + " " + it.number("input_first"));
            check(it.port.time.monotonic - began <= late + 20, "and nobody waits once nothing more can come: " + what);
            continue;
        }
        check(it.active(), "what was given back is given back: " + what + ", " + it.ending() + " " + it.number("input_first"));
        it.talking = true;
        if (!next_at_once) it.give_helper(6); else it.helper = 6;
        check(it.until([&] { return it.may_type(); }) && it.types(World::key("a", 65)), "and the next helper goes on: " + what);
        it.stop();
        it.turn();
        check(it.relay_stops() && it.agent.last(Op::account)->complete && it.agent.last(Op::ended)->confirmed, "with a clean end: " + what);
        it.finish();
    }
    for (const bool in_time : {true, false}) { // They come in the last moment, with the very question whether there are any. After that nobody waits.
        World it;
        it.start().run(300);
        it.talking = false;
        it.stage.deaf_until = 1e18;
        it.say(World::key("4", 52)); // Its result is among them.
        it.stage.shuts = true;
        it.port.pass(10);
        it.stage.words_at = it.port.time.monotonic + ConsoleAttempt::last_words_ms + (in_time ? 0 : 1);
        auto gone = World::message(Op::helper_gone);
        gone.helper = 5;
        gone.planned = true;
        it.agent.say(gone);
        it.attempt->step();
        it.port.pass(ConsoleAttempt::last_words_ms - 1);
        it.attempt->step();
        check(it.active(), "a quarter of a second is not over");
        it.port.pass(1);
        it.attempt->step();
        check(it.active() == in_time, in_time ? "what has just come is heard first" : "and not one millisecond longer");
    }
    for (const bool ends : {false, true}) { // Its words never come, and nobody can say that they never will.
        World it;
        it.desktop();
        it.start().run(300);
        if (ends) { it.say(World::key("Shift", 16)); it.run(30); }
        it.talking = false;
        it.stage.deaf_until = 1e18;
        auto gone = World::message(Op::helper_gone);
        gone.helper = 5;
        gone.planned = true;
        it.agent.say(gone);
        it.run(200);
        check(it.active(), "they may take a moment");
        it.run(100);
        check(it.active() != ends, ends ? "and no more than that" : "with nothing held nothing is missing");
    }
}

// Which step it was after which some input could never be accounted for.
void first_failures() {
    struct Way { std::string first, kind; std::function<void(World&)> act; bool nothing_held = false; };
    const auto other_screen = [](World& it) { it.sees->layout = 9; };
    const std::vector<Way> ways{
        {"result_unknown", "key", [](World& it) { it.stage.outcomes = {staff_console::Delivery::unknown}; it.say(World::key("Home", 36)); it.say(World::move(3)); it.run(50); }},
        {"result_unknown", "wheel", [](World& it) { // After a silence, in which the helper had said that everything was let go of. That is not about this event.
            it.lines.hush(viewer_side, true); it.run(3'000); it.lines.hush(viewer_side, false);
            check(it.until([&] { return it.may_type() && !it.attempt->suspended(); }) && it.types(World::key("Shift", 16)), "it goes on after a silence");
            it.stage.outcomes = {staff_console::Delivery::unknown}; it.say("{\"type\":\"wheel\",\"delta\":120}"); it.run(50); }},
        {"result_unknown", "wheel", [](World& it) { // The same with the very first event after it, whose result comes before anybody looks at the helper again.
            it.lines.hush(viewer_side, true); it.run(3'000); it.lines.hush(viewer_side, false);
            check(it.until([&] { return it.may_type() && !it.attempt->suspended(); }), "it goes on after a silence");
            it.stage.outcomes = {staff_console::Delivery::unknown}; it.say("{\"type\":\"wheel\",\"delta\":120}"); it.run(50); }, true},
        {"result_unknown", "button", [](World& it) { it.stage.outcomes = {staff_console::Delivery::delivered, staff_console::Delivery::unknown}; it.say(World::move(3)); it.say("{\"type\":\"button\",\"button\":0,\"down\":true}"); it.say(World::key("Home", 36)); it.run(50); }},
        {"released_incomplete", "key", [](World& it) { it.say(World::move(3)); it.run(20); it.stage.loses = true; it.run(20); }},
        {"release_timeout", "key", [&](World& it) { it.say(World::key("Shift", 16, false)); it.run(30); it.stage.settles = false; other_screen(it); it.run(2'700); }},
        {"settlement_timeout", "key", [&](World& it) { it.stage.settles = false; other_screen(it); it.run(2'700); }},
        {"suspend_timeout", "key", [](World& it) { it.stage.lets_go = false; it.lines.hush(viewer_side, true); it.run(4'200); }},
        {"helper_exit_owed", "key", [](World& it) { it.talking = false; it.stage.settles = false; auto gone = World::message(Op::helper_gone); gone.helper = 5; gone.planned = true; it.agent.say(gone); it.run(20); }},
    };
    for (const auto& way : ways) {
        World it;
        it.desktop(wide, high);
        it.renew_ms = 300;
        it.start().run(300);
        check(it.types(World::key("Shift", 16)), "a key is held");
        const auto generation = std::to_string(it.viewer_generation), mapping = std::to_string(it.viewer_mapping);
        way.act(it);
        check(!it.active() && it.ending() == "input_unsettled" && it.number("input_first") == way.first, "the first step is " + way.first + ", not " + it.number("input_first") + " with " + it.ending());
        check(it.number("input_kind") == way.kind && it.number("input_helper") == "5" && it.number("input_generation") == generation && it.number("input_mapping") == mapping, "about the event and the screen that it was: " + it.agent.last(Op::closing)->summary);
        check(it.number("input_held") == (way.first == "release_timeout" || way.nothing_held ? "0" : "1"), "with what was down by then: " + way.first + " " + it.number("input_held"));
        const auto started = std::stoi(it.number("input_started")), finished = std::stoi(it.number("input_finished")), dispatch = std::stoi(it.number("input_dispatch"));
        check(started >= 1 && finished <= started && dispatch >= 1 && dispatch <= started && started <= 4, "and how many events there were");
        if (way.first == "result_unknown") check(dispatch == (way.kind == "button" ? 3 : way.kind == "wheel" && !way.nothing_held ? 3 : 2) && it.number("input_released") == "missing", "the very one that nobody knows about, and nothing made up: " + std::to_string(dispatch));
        if (way.first == "released_incomplete") check(it.number("input_released") == "0", "its own word about it");
        check(it.number("input_unbroken") == "missing" && it.agent.last(Op::closing)->summary.size() <= control::max_summary, "what nobody knows is left out");
    }
}

// ---- input that the host refuses while the viewer sees nothing wrong

// Pictures go on, and only the viewer's renewals are missing. The technician is told, and nothing that he types gets lost unseen.
void pauses() {
    for (const double ms : {2'000.0, 3'000.0, 6'000.0, 8'000.0}) {
        Desk it;
        const auto generation = it.viewer_generation;
        check(it.types(World::key("Shift", 16)) && it.pauses.empty(), "nothing to say on a good line");
        it.lines.hush(viewer_side, true, true, false);
        const auto began = it.port.time.monotonic;
        std::optional<double> told;
        std::size_t said = 0;
        while (it.port.time.monotonic - began < ms) {
            it.change(static_cast<std::uint32_t>(it.port.time.monotonic / 10));
            if (it.may_type() && static_cast<int>(it.port.time.monotonic) % 50 == 0) { it.say(World::key("a", 65)); ++said; }
            it.turn();
            check(!it.viewer_waits, "the viewer sees one picture after another");
            if (it.host_paused && !told) told = it.port.time.monotonic - began;
            if (!told) check(!it.attempt->suspended() || it.port.time.monotonic - began < 1'560, "the host does not keep that for itself");
        }
        check(told && *told >= 1'150 && *told <= 1'560, "he is told as soon as nothing is typed any more: " + std::to_string(told.value_or(-1)));
        check(it.stage.keys.size() - it.stage.typed.size() <= 1, "so at most what was on its way is lost: " + std::to_string(it.stage.keys.size() - it.stage.typed.size()) + " of " + std::to_string(said));
        const auto typed = it.stage.typed.size();
        it.lines.hush(viewer_side, false);
        check(it.until([&] { return it.goes_on(); }) && it.pauses == std::vector<bool>{true, false} && it.stage.typed.size() == typed, "and again when it is over, once, and nothing from before is typed");
        check(it.types(World::key("b", 66)), "then typing works");
        it.same_screen(generation, "after a pause");
    }
    for (const int kind : {0, 1, 2}) { // To look only, a sign-in page, and a UAC prompt. There is nothing to pause, or the screen itself says it.
        World it;
        it.renew_ms = 300;
        if (kind == 0) { it.desktop(wide, high); it.controls = false; }
        if (kind == 2) it.sees = Observation{true, 2, Lock::unlocked, 1, false, Desktop::winlogon, true, 1, 5, 3, 64, 48, Coverage::local_verified};
        it.start().run(400);
        it.lines.hush(viewer_side, true, true, false);
        it.run(4'000);
        it.lines.hush(viewer_side, false);
        it.run(1'000);
        check(it.active() && it.pauses.empty(), "nothing is said about another kind of screen");
    }
    { // The desktop changes while it is paused. The new one begins without that.
        Desk it;
        const auto before = it.viewer_generation;
        it.lines.hush(viewer_side, true, true, false);
        check(it.until([&] { return it.host_paused; }), "paused");
        it.lines.hush(viewer_side, false);
        it.sees->layout = 9;
        check(it.until([&] { return it.viewer_generation > before && it.goes_on(); }) && it.types(World::key("a", 65)) && it.active(), "and a new screen is not");
    }
}

// The viewer has waited too long for a lease of its own, and the host got that renewal in time. So only the viewer has stopped, on a line on
// which a picture of the usual size takes more than the second that it may take.
void only_the_viewer_waits() {
    for (const double takes : {20.0, 150.0, 230.0}) { // Allow for another slow capture when approaching the half-second mark.
        Desk it;
        it.stage.takes_ms = takes;
        it.run(3'000);
        const auto pictures = it.pictures;
        for (int at = 0; at < 6'000; ++at) { if (at % 50 == 0) it.lines.delay[viewer_side] = 10 + at / 50 % 4 * 5; it.turn(); }
        const auto count = it.pictures - pictures;
        check(count >= 60'000 / (ConsoleAttempt::desktop_refresh_ms + takes / 2) &&
              count <= 60'000 / (ConsoleAttempt::desktop_refresh_ms - takes / 2) && it.goes_on(),
              "a minute of rest: " + std::to_string(count) + " pictures, each taken in " + std::to_string(takes) + " ms");
    }
    for (const bool scrolls : {true, false}) for (const double offset : {0.0, 150.0, 300.0, 450.0, 600.0, 750.0, 900.0}) {
        Desk it(20);
        it.watches_renewals = true;
        it.script->fills = it.scrolls = scrolls;
        it.lines.rate[viewer_side] = 240 / 8;
        it.run(5'000 + offset);
        const auto generation = it.viewer_generation;
        const auto blanks = it.script->blanks;
        check(it.until([&] { return it.goes_on(); }, 4'000), "somebody works on a slow line");
        it.shows_late = 220; // The last renewal before the gap takes its time to the host, so that the gap is shorter there.
        const auto before = it.viewer_renewed;
        check(it.until([&] { return it.viewer_renewed > before; }), "a renewal");
        it.shows_late = 0;
        it.viewer_renews = false;
        const auto last = it.viewer_renewed;
        while (it.port.time.monotonic < last + 1'490) { it.turn(); check(!it.attempt->suspended(), "the host sees no silence"); }
        it.viewer_renews = true;
        check(it.until([&] { return it.viewer_renewed > last; }) && it.viewer_renewed - last >= 1'540 && it.viewer_renewed - last <= 1'580 && it.viewer_waits && !it.attempt->suspended(), "only the viewer does: " + std::to_string(it.viewer_renewed - last));
        const auto back = it.port.time.monotonic;
        check(it.until([&] { return it.goes_on(); }, 8'000), "and it comes back by itself");
        check(it.port.time.monotonic - back <= 5'000 && !it.stage.suspends && it.script->blanks == blanks, "with the picture that it had, after " + std::to_string(it.port.time.monotonic - back) + " ms");
        check(it.types(World::key("a", 65)), "picture and typing");
        it.same_screen(generation, "when only the viewer had waited");
    }
}

// Pictures that are as large as they may be, while somebody scrolls without a pause, on lines that need a second for one of them.
void slow_lines() {
    {
        Desk it;
        for (int n = 0; n < 5; ++n) {
            const auto at = it.port.time.monotonic;
            const auto tiles = it.tiles;
            check(it.until([&] { return it.tiles > tiles; }, 520) && it.tiles == tiles + 1 &&
                  it.port.time.monotonic - at >= 480 && it.wholes == 1 && it.goes_on(),
                  "one genuine tile per half second on an unchanged desktop");
        }
        check(!it.script->rooms.empty() && it.script->rooms.back() > 16 * 1024, "time at rest does not count as transit");
    }
    struct Case { double kbit; std::size_t most; };
    for (const auto& line : {Case{240, 16 * 1'024}, Case{130, 8 * 1'024}}) {
        Desk it(20);
        it.script->fills = it.scrolls = true;
        it.lines.rate[viewer_side] = line.kbit / 8;
        const auto generation = it.viewer_generation;
        it.run(5'000);
        it.lines.hush(viewer_side, true);
        it.run(4'500);
        it.lines.hush(viewer_side, false);
        const auto back = it.port.time.monotonic;
        const auto first = it.script->rooms.size();
        check(it.until([&] { return it.goes_on(); }, 8'000), "the picture comes back at " + std::to_string(line.kbit) + " kbit/s");
        const auto took = it.port.time.monotonic - back;
        const auto& rooms = it.script->rooms;
        check(std::all_of(rooms.begin() + static_cast<std::ptrdiff_t>(first), rooms.end(), [](auto room) { return room <= 16 * 1'024; }) && *std::min_element(rooms.begin() + static_cast<std::ptrdiff_t>(first), rooms.end()) == line.most, "with small pictures only, and smaller ones after one that was too slow");
        it.same_screen(generation, "on a slow line");
        std::cout << "At " << line.kbit << " kbit/s the technician goes on " << took << " ms after the line is back\n";
        if (line.kbit < 200) continue; // Below what this is made for, it only has to come back.
        it.run(3'000);
        check(*std::max_element(rooms.end() - 3, rooms.end()) >= 32 * 1'024 && it.goes_on(), "and then they are as large as before");
    }
    { // Nothing is made sharper until typing is back, and nothing is taken for sharp that is not.
        Desk it;
        it.change(0, 6); // A whole picture, and nothing of it is sharp yet.
        check(it.until([&] { return it.picture_travels(); }), "a new overview is on its way");
        const auto tiles = it.tiles;
        it.lines.hush(viewer_side, true);
        it.run(3'000);
        it.lines.hush(viewer_side, false);
        check(it.until([&] { return it.goes_on(); }) && it.script->last_sharp && it.tiles <= tiles + 2, "it comes back without more than it needs: " + std::to_string(it.tiles - tiles));
        check(it.until([&] { return it.tiles >= tiles + 6 && !it.script->last_sharp; }) || it.tiles >= tiles + 6, "and only then everything gets sharp");
        it.run(1'000);
        check(it.script->last_sharp && it.tiles >= tiles + 6, "all of it");
    }
}

// With Windows' own encoder in place of the made-up one.
void real_pictures() {
    World it(true);
    it.start().run(400);
    check(it.shown >= 1 && it.wholes == it.pictures, "a real picture");
    it.right_pictures();
    it.stop();
    it.turn();
    check(it.relay_stops() && it.agent.last(Op::ended)->confirmed, "and a clean end");
    it.finish();
}

} // namespace

// Without arguments everything runs. With some, only the groups that they name.
int main(int count, char** values) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) || !crypto::ready()) return 1;
    const std::vector<std::pair<std::string, void (*)()>> groups{{"wrong_clock", wrong_clock}, {"quality_choices", quality_choices}, {"whole", whole}, {"permissions", permissions}, {"helpers", helpers}, {"stops", stops}, {"typing", typing}, {"chaos", chaos}, {"real_pictures", real_pictures}, {"silences", silences},
        {"slow_recovery", slow_recovery}, {"bursts", bursts}, {"desktop_permit_gaps", desktop_permit_gaps}, {"one_picture_in_the_queue", one_picture_in_the_queue}, {"stops_in_silence", stops_in_silence}, {"late_receipts", late_receipts}, {"new_beginnings", new_beginnings},
        {"control_comes_later", control_comes_later}, {"placements", placements}, {"outcomes", outcomes}, {"reasons", reasons}, {"departures", departures}, {"first_failures", first_failures}, {"pauses", pauses}, {"only_the_viewer_waits", only_the_viewer_waits}, {"slow_lines", slow_lines}, {"long_day", long_day}, {"storms", storms}};
    const std::set<std::string> wanted(values + 1, values + count);
    try {
        for (const auto& [name, run] : groups) if (wanted.empty() || wanted.contains(name)) run();
        check(checks > 0, "there is such a group");
        std::cout << "Frontera console attempt (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera console attempt (native) failed after " << checks << " checks: " << error.what() << '\n';
        return 1;
    }
}
