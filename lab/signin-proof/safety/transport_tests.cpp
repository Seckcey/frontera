// Tests for the host's end of one connection: message parsing, then every phase, limit and fault against a scripted relay and
// viewer. No socket and no real time. Runs the same with the real encryption and with fake_crypto.cpp.
// Usage: transport_tests <transport_vectors.txt>

#include "../../../native/staff_peer_transport.hpp"
#include "fake_viewer.hpp"

#include <algorithm>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <tuple>

using namespace frontera::staff_peer;

// The viewer's two directions with this host. Beside each encryption source there is one that plays the viewer.
namespace frontera::staff_peer::crypto { bool viewer_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& host); }

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

View view_of(std::string_view text) { return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}; }
std::string text_of(View bytes) { return {reinterpret_cast<const char*>(bytes.data()), bytes.size()}; }
std::string token(std::uint8_t fill, std::size_t size = 32) { return to_base64url(Bytes(size, fill)); }

// The same file is read by web/tests/staff-peer-transport.spec.ts.
void vectors(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("The shared cases are missing");
    int cases = 0;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream words(line);
        std::string type, name, verdict, hex;
        if (!(words >> type) || type[0] == '#') continue;
        words >> name >> verdict >> hex;
        const auto raw = hex == "-" ? std::optional(Bytes{}) : from_base64url_up_to(hex, 65'536);
        check(raw.has_value(), name + " is readable");
        const auto text = text_of(*raw);
        bool good = false;
        if (type == "json") good = JsonObject::parse(text, max_wire_bytes).has_value();
        else if (type == "control") good = read_server_message(text).kind != ServerMessage::Kind::invalid;
        else if (type == "base64") good = from_base64url_up_to(text, 64).has_value();
        else if (type == "key") good = key_from(text).has_value();
        else if (type == "picture") good = picture_sequence(*raw).has_value();
        else throw std::runtime_error("Unknown case " + type);
        check(good == (verdict == "ok"), name + " should be " + verdict);
        ++cases;
    }
    check(cases == 99, "the shared cases were read");
}

struct Port final : TransportPort {
    struct Out { Lane lane; bool text; Bytes data; };
    Clock time{5'000, 1'700'000'000'000};
    std::vector<Out> sent;
    std::vector<std::string> connected;
    std::size_t waiting[2] = {};
    bool closed[2] = {}, connects = true, sends = true;
    int jump_in = 0;     // The clock jumps while something is being worked out: before this many more looks at it.
    double jump_ms = 0;
    bool jump_wall_only = false;
    std::function<void(const char*)> audit = [](const char*) {}; // Told of everything that takes effect, at that moment.

    Clock sample() override {
        if (jump_in && !--jump_in) { if (jump_wall_only) time.wall += static_cast<std::int64_t>(jump_ms); else pass(jump_ms); }
        return time;
    }
    bool connect(Lane lane, const SocketAddress& address, std::string_view path, std::string_view origin) override {
        connected.push_back((lane == Lane::control ? "control " : "media ") + address.host + ":" + std::to_string(address.port) + " " + std::string(path) + " " + std::string(origin));
        return connects;
    }
    bool send(Lane lane, bool text, Bytes data, double) override {
        check(!closed[static_cast<int>(lane)], "nothing is sent on a closed lane");
        if (!sends) return false;
        if (lane == Lane::media || text_of(data).find("stop") == std::string::npos) audit("a message was sent");
        sent.push_back({lane, text, std::move(data)});
        return true;
    }
    std::size_t buffered(Lane lane) override { return waiting[static_cast<int>(lane)]; }
    void close(Lane lane) override { closed[static_cast<int>(lane)] = true; }
    void pass(double ms) { time.monotonic += ms; time.wall += static_cast<std::int64_t>(ms); }
};

struct Observer final : TransportObserver {
    std::vector<std::pair<Evidence, std::string>> shown;
    std::vector<TransportGrant> grants;
    std::vector<std::int64_t> painted_;
    std::vector<std::string> inputs;
    std::vector<TransportEnd> ends;
    int cleanups = 0;
    std::function<void()> on_cleanup;
    std::optional<Evidence> refuse;
    bool takes = true;
    std::function<void(const char*)> audit = [](const char*) {};

    void live() const { check(ends.empty(), "nothing is reported after the end"); }
    bool evidence(Evidence kind, std::string_view envelope) override { live(); if (kind == Evidence::ended) audit("an end was kept"); shown.emplace_back(kind, envelope); return refuse != kind; }
    bool granted(const TransportGrant& grant) override { live(); audit("a grant was given"); grants.push_back(grant); return takes; }
    bool painted(std::int64_t picture) override { live(); audit("a picture counted as painted"); painted_.push_back(picture); return takes; }
    bool input(View payload) override { live(); audit("input was delivered"); inputs.push_back(text_of(payload)); return takes; }
    void clean_up() override { live(); ++cleanups; if (on_cleanup) on_cleanup(); }
    void ended(const TransportEnd& end) override { live(); ends.push_back(end); }
};

// The relay's authority and a viewer, played by the test.
struct World {
    Port port;
    Observer seen;
    crypto::SigningPair authority;
    crypto::KeyPair viewer;
    crypto::SigningPair viewer_signing;
    std::unique_ptr<PeerTransport> host;
    TransportScope scope;
    std::string digest, manifest;
    RecordSender viewer_sends;
    RecordReceiver viewer_receives;
    std::size_t read_text = 0, read_media = 0;
    std::int64_t viewer_lease = 0, nonces = 0;
    std::optional<std::pair<std::int64_t, std::string>> question; // The host's last signed answer to a challenge.
    std::vector<MediaRecord> received;
    std::int64_t ttl = 3'000;

    explicit World(Payload kind = Payload::pictures) : payload(kind) {
        check(crypto::make(authority) && crypto::make(viewer) && crypto::make(viewer_signing), "the test has keys");
        scope = {token(1, 16), token(2), "https://viewer.example.com", fixed_host_origin, "wss://relay.example.net", to_base64url(authority.open), port.time.wall + 600'000};
        auto keys = HostKeys::make();
        check(keys.has_value(), "the host has keys");
        host = std::make_unique<PeerTransport>(std::move(*keys), port, seen, payload);
        // Holds in every test: once the last grant has run out, nothing more is sent, granted or delivered.
        port.audit = seen.audit = [this](const char* what) {
            if (std::string_view(what) == "an end was kept") return; // Evidence may come after the last grant.
            if (port.time.monotonic >= no_later_than) throw std::runtime_error(std::string(what) + " after its limit");
            if (seen.grants.empty()) return;
            const auto& last = seen.grants.back();
            if (port.time.monotonic >= last.monotonic_cutoff || port.time.wall >= last.wall_cutoff) throw std::runtime_error(std::string(what) + " after the last grant ran out");
        };
    }
    double no_later_than = 1e18;
    TransportBootstrap bootstrap() const { return {scope, token(3), token(4)}; }

    std::string sign(const std::string& body) const { return *sign_envelope(body, authority.secret); }
    std::string nonce() { Bytes bytes(32, 9); for (int at = 0; at < 8; ++at) bytes[at] = static_cast<std::uint8_t>(++nonces >> (8 * at) & 0xFF); return to_base64url(bytes); }
    std::string lease(const char* role, std::int64_t sequence, const std::string& of, std::int64_t life = 0) const {
        const auto ms = life ? life : ttl;
        return sign("{\"type\":\"frontera-lease-v2\",\"digest\":\"" + digest + "\",\"role\":\"" + role + "\",\"seq\":" + std::to_string(sequence) + ",\"nonce\":\"" + of + "\",\"ttlMs\":" +
                    std::to_string(ms) + ",\"expiresMs\":" + std::to_string(std::min(port.time.wall + ms, scope.hard_expiry)) + "}");
    }
    Payload payload;
    std::string manifest_body(const std::function<void(std::map<std::string, std::string>&)>& change = {}) const {
        std::map<std::string, std::string> fields{{"type", "\"frontera-manifest-v2\""}, {"sid", "\"" + scope.session + "\""}, {"binding", "\"" + scope.binding + "\""}, {"purpose", "\"staff\""},
            {"viewerOrigin", "\"" + scope.viewer_origin + "\""}, {"hostOrigin", "\"" + scope.host_origin + "\""}, {"viewerKx", "\"" + to_base64url(viewer.open) + "\""},
            {"hostKx", "\"" + host->exchange_key() + "\""}, {"viewerSign", "\"" + to_base64url(viewer_signing.open) + "\""}, {"hostSign", "\"" + host->signing_key() + "\""},
            {"hardExpiryMs", std::to_string(scope.hard_expiry)}};
        if (payload == Payload::console) fields["payload"] = "\"frontera_console_v2\"";
        if (change) change(fields);
        std::string body = "{";
        for (const auto& [name, value] : fields) body += (body.size() > 1 ? ",\"" : "\"") + name + "\":" + value;
        return body + "}";
    }

    // Reads what the host sent since the last time.
    std::vector<std::string> texts() {
        std::vector<std::string> list;
        for (; read_text < port.sent.size(); ++read_text) {
            const auto& out = port.sent[read_text];
            if (out.lane != Lane::control) continue;
            list.push_back(text_of(out.data));
            crypto::Key key{};
            const auto own = from_base64url(host->signing_key(), 32);
            std::copy(own->begin(), own->end(), key.begin());
            if (const auto envelope = open_envelope(list.back(), key); envelope && envelope->fields.positive("seq")) question = {{*envelope->fields.positive("seq"), *envelope->fields.text("nonce")}};
        }
        return list;
    }
    void media() {
        for (; read_media < port.sent.size(); ++read_media) {
            const auto& out = port.sent[read_media];
            if (out.lane != Lane::media || out.text) continue;
            if (out.data.size() == 24 && !keys_made) {
                crypto::StreamHeader header{};
                std::copy(out.data.begin(), out.data.end(), header.begin());
                check(viewer_receives.start(header, from_host, manifest_digest, StreamDirection::host_to_viewer, max_host_media_bytes), "the viewer opens the host's stream");
                keys_made = true;
                continue;
            }
            auto record = viewer_receives.open(out.data);
            check(record.has_value(), "the viewer reads every record in order");
            received.push_back(std::move(*record));
        }
    }
    bool keys_made = false;
    crypto::Secret<32> from_host, to_host;
    crypto::Digest manifest_digest{};

    void begin() { check(host->start(scope, bootstrap()) && host->phase() == TransportPhase::joining, "a connection starts"); }
    void open_lanes() { host->opened(Lane::control); host->opened(Lane::media); }
    void send_manifest() {
        const auto body = manifest_body();
        manifest = " \n" + sign(body) + "\t "; // The exact bytes must reach the observer.
        manifest_digest = crypto::sha256(view_of(body));
        digest = to_base64url(manifest_digest);
        host->text(Lane::control, manifest);
        shared_keys();
    }
    void shared_keys() {
        crypto::Key key{};
        const auto own = from_base64url(host->exchange_key(), 32);
        std::copy(own->begin(), own->end(), key.begin());
        check(crypto::viewer_keys(from_host, to_host, viewer, key), "the viewer has its keys");
    }
    void challenge() { host->text(Lane::control, "{\"type\":\"challenge\",\"nonce\":\"" + nonce() + "\"}"); }
    void answer(std::int64_t life = 0) { texts(); check(question.has_value(), "the host answered a challenge"); host->text(Lane::control, lease("host", question->first, question->second, life)); question.reset(); }
    void server_ready() { host->text(Lane::control, "{\"type\":\"ready\"}"); }
    void viewer_record(RecordKind kind, View plain) { const auto packet = viewer_sends.seal(kind, viewer_lease, plain); check(packet.has_value(), "the viewer seals"); host->binary(Lane::media, *packet); }
    void viewer_hello() {
        crypto::StreamHeader header{};
        check(viewer_sends.start(header, to_host, manifest_digest, StreamDirection::viewer_to_host, max_viewer_media_bytes), "the viewer starts its stream");
        host->binary(Lane::media, header);
        viewer_renews(RecordKind::ready);
    }
    void viewer_renews(RecordKind kind = RecordKind::lease, std::int64_t life = 0) { ++viewer_lease; viewer_record(kind, view_of(lease("viewer", viewer_lease, nonce(), life))); }

    World& join() {
        begin();
        open_lanes();
        send_manifest();
        challenge();
        answer();
        server_ready();
        viewer_hello();
        media();
        check(host->phase() == TransportPhase::active && seen.grants.size() == 1 && !received.empty() && received[0].kind == RecordKind::ready, "both sides are ready");
        return *this;
    }
    std::int64_t picture(std::size_t size = 4'000) {
        const auto sequence = host->send_picture(Bytes(size, 7));
        check(sequence.has_value(), "a picture is sent");
        media();
        return *sequence;
    }
    void paint() { check(!received.empty() && received.back().kind == RecordKind::frame, "the viewer has a picture"); viewer_record(RecordKind::frame_ack, View(received.back().payload).first(24)); }
    World& show() { join(); picture(); paint(); check(seen.painted_ == std::vector<std::int64_t>{1}, "the first picture is painted"); return *this; }

    void ended(const std::string& reason, bool signed_end = false, bool confirmed = false) {
        check(host->phase() == TransportPhase::ended && seen.ends.size() == 1, "the attempt ended: " + reason);
        const auto& end = seen.ends[0];
        check(end.reason == reason && end.signed_end == signed_end && end.confirmed == confirmed, "for the right reason: " + reason + " (got " + end.reason + ")");
        check(seen.cleanups == 1 && port.closed[0] && port.closed[1], "with one cleanup and both lanes closed");
        const auto before = port.sent.size();
        host->tick();
        host->text(Lane::control, "{\"type\":\"ready\"}");
        host->binary(Lane::media, Bytes(50, 1));
        host->closed(Lane::control);
        host->cleaned_up(true);
        host->stop();
        check(!host->send_picture(Bytes(10, 1)) && !host->next_wake() && port.sent.size() == before && seen.ends.size() == 1, "and nothing happens after it");
    }
    void stopping(const std::string& reason) {
        check(host->phase() == TransportPhase::stopping && port.closed[1] && seen.cleanups == 1 && !host->picture_room(), "media stops at once: " + reason);
        port.pass(stop_confirm_ms);
        host->tick();
        check(host->phase() == TransportPhase::stopping && !port.closed[0], "the host still listens for a signed end");
        const auto wake = host->next_wake();
        check(wake && *wake > port.time.monotonic && *wake <= port.time.monotonic + stop_observe_ms - stop_confirm_ms, "until its own limit");
        port.pass(stop_observe_ms - stop_confirm_ms);
        host->tick();
        ended(reason);
    }
    std::string stop_notice(std::int64_t life = 2'500) { return sign("{\"type\":\"frontera-stop-v2\",\"digest\":\"" + digest + "\",\"challenge\":\"" + token(8) + "\",\"deadlineMs\":" + std::to_string(port.time.wall + life) + "}"); }
    std::string ended_notice(const std::string& reason, bool confirmed) {
        return sign("{\"type\":\"frontera-ended-v2\",\"digest\":\"" + digest + "\",\"reason\":\"" + reason + "\",\"confirmed\":" + (confirmed ? "true" : "false") + ",\"endedMs\":" + std::to_string(port.time.wall) + "}");
    }
    bool stopped_signed() {
        for (const auto& text : texts()) {
            crypto::Key key{};
            const auto own = from_base64url(host->signing_key(), 32);
            std::copy(own->begin(), own->end(), key.begin());
            const auto envelope = open_envelope(text, key);
            if (envelope && envelope->fields.text("type") && *envelope->fields.text("type") == "frontera-stopped-v2")
                return *envelope->fields.text("challenge") == token(8) && *envelope->fields.text("digest") == digest;
        }
        return false;
    }
};

void bootstraps() {
    const World world;
    const auto& scope = world.scope;
    const auto json = [&](const std::function<void(std::map<std::string, std::string>&)>& change = {}) {
        std::map<std::string, std::string> fields{{"role", "\"host\""}, {"sid", "\"" + scope.session + "\""}, {"binding", "\"" + scope.binding + "\""}, {"purpose", "\"staff\""},
            {"viewerOrigin", "\"" + scope.viewer_origin + "\""}, {"hostOrigin", "\"" + scope.host_origin + "\""}, {"sourceOrigin", "\"" + scope.host_origin + "\""},
            {"socketTarget", "\"" + scope.socket_target + "\""}, {"authorityPublicKey", "\"" + scope.authority_key + "\""}, {"hardExpiryMs", std::to_string(scope.hard_expiry)},
            {"tickets", "{\"control\":\"" + token(3) + "\",\"media\":\"" + token(4) + "\"}"}};
        if (change) change(fields);
        std::string text = "{";
        for (const auto& [name, value] : fields) text += (text.size() > 1 ? ",\"" : "\"") + name + "\":" + value;
        return text + "}";
    };
    const auto read = TransportBootstrap::parse(json());
    check(read && read->scope == scope && read->control_ticket == token(3) && read->media_ticket == token(4), "a bootstrap is read");
    const std::vector<std::pair<std::string, std::string>> bad{
        {"role", "\"viewer\""}, {"purpose", "\"guest\""}, {"sid", "\"" + token(0, 16) + "\""}, {"sid", "\"short\""}, {"binding", "\"" + token(0) + "\""}, {"viewerOrigin", "\"http://viewer.example.com\""},
        {"viewerOrigin", "\"https://viewer.example.com/\""}, {"viewerOrigin", "\"https://user@viewer.example.com\""}, {"viewerOrigin", "\"https://frontera-host.invalid\""},
        {"hostOrigin", "\"https://other.example.com\""}, {"sourceOrigin", "\"https://other.example.com\""}, {"socketTarget", "\"ws://relay.example.net\""}, {"socketTarget", "\"wss://relay.example.net/x\""},
        {"socketTarget", "\"wss://relay.example.net:443\""}, {"authorityPublicKey", "\"" + token(0) + "\""}, {"hardExpiryMs", "0"}, {"hardExpiryMs", "1.5"}, {"hardExpiryMs", "\"5\""},
        {"tickets", "{\"control\":\"" + token(3) + "\",\"media\":\"" + token(3) + "\"}"}, {"tickets", "{\"control\":\"" + token(3) + "\"}"}, {"tickets", "null"}, {"extra", "1"}};
    for (const auto& [name, value] : bad) check(!TransportBootstrap::parse(json([&](auto& fields) { fields[name] = value; })), "a wrong " + name + " is refused: " + value);
    for (const auto* name : {"role", "sid", "tickets", "hardExpiryMs"}) check(!TransportBootstrap::parse(json([&](auto& fields) { fields.erase(name); })), "a missing field is refused");

    // The Agent's own scope decides, and a refused start uses up the keys.
    const std::vector<std::function<void(TransportScope&)>> changes{
        [](auto& it) { it.session = token(5, 16); }, [](auto& it) { it.binding = token(5); }, [](auto& it) { it.viewer_origin = "https://other.example.com"; },
        [](auto& it) { it.socket_target = "wss://other.example.net"; }, [](auto& it) { it.authority_key = token(6); }, [](auto& it) { it.hard_expiry += 1; }};
    for (const auto& change : changes) {
        World other;
        auto expected = other.scope;
        change(expected);
        check(!other.host->start(expected, other.bootstrap()) && other.port.connected.empty() && !other.host->start(other.scope, other.bootstrap()), "a scope that differs is refused for good");
    }
    for (const std::int64_t life : {std::int64_t{0}, std::int64_t{-1}, pilot_lifetime_ms + 1}) {
        World other;
        other.scope.hard_expiry = other.port.time.wall + life;
        check(!other.host->start(other.scope, other.bootstrap()) && other.port.connected.empty(), "an attempt that is over or too long is refused");
    }
}

void whole_attempt() {
    World world;
    world.begin();
    check(world.port.connected == std::vector<std::string>{"control relay.example.net:443 /frontera/v2/control https://frontera-host.invalid", "media relay.example.net:443 /frontera/v2/media https://frontera-host.invalid"},
          "both lanes go to the relay under the host's name");
    world.open_lanes();
    check(world.port.sent.size() == 2 && text_of(world.port.sent[0].data) == "{\"sid\":\"" + token(1, 16) + "\",\"ticket\":\"" + token(3) + "\"}" && world.port.sent[1].text, "each lane shows its ticket first");
    world.send_manifest();
    check(world.seen.shown.size() == 1 && world.seen.shown[0].second == world.manifest, "the exact manifest is kept as evidence");
    world.challenge();
    world.answer();
    check(world.seen.grants.empty() && !world.host->picture_room(), "nothing is granted before the viewer is there");
    world.server_ready();
    world.viewer_hello();
    world.media();
    check(world.received.size() == 1 && world.received[0].lease == 1, "the host sends its lease to the viewer");
    check(world.seen.grants.size() == 1 && world.seen.grants[0].monotonic_cutoff <= world.port.time.monotonic + 3'000 && world.seen.grants[0].wall_cutoff <= world.port.time.wall + 3'000, "a first grant lasts as long as the leases");
    world.picture();
    check(world.received.back().kind == RecordKind::frame && world.received.back().payload.size() == 24 + 4'000, "the viewer gets the picture");
    world.paint();

    // Two hundred rounds of renewals, with the two lanes taking turns to be late.
    for (int round = 0; round < 200; ++round) {
        world.port.pass(700);
        world.host->tick();
        const auto grants = world.seen.grants.size();
        const bool viewer_first = round % 2 == 0;
        if (viewer_first) world.viewer_renews();
        world.challenge();
        world.port.pass(150);
        world.host->tick();
        world.answer();
        if (!viewer_first) { check(world.seen.grants.size() == grants, "half a renewal grants nothing"); world.port.pass(round % 7 * 60); world.viewer_renews(); }
        check(world.host->phase() == TransportPhase::active && world.seen.grants.size() == grants + 1, "each pair of renewals is one grant");
        const auto& grant = world.seen.grants.back();
        check(grant.sequence == static_cast<std::int64_t>(grants) + 1 && grant.local_lease > 1 && grant.monotonic_cutoff > world.seen.grants[grants - 1].monotonic_cutoff, "that moves forward");
        if (round % 3 == 0) { world.picture(2'000); world.paint(); }
        if (round % 5 == 0) world.viewer_record(RecordKind::input, view_of("{\"type\":\"move\",\"x\":1,\"y\":2}"));
    }
    check(world.seen.inputs.size() == 40 && world.seen.inputs[0] == "{\"type\":\"move\",\"x\":1,\"y\":2}", "input arrives unchanged");

    // A Stop from the other side, confirmed only after the cleanup.
    world.host->text(Lane::control, world.stop_notice());
    check(world.host->phase() == TransportPhase::stopping && world.seen.cleanups == 1 && world.port.closed[1] && !world.stopped_signed() && world.seen.shown.back().first == Evidence::stop, "a signed Stop ends media first");
    world.host->cleaned_up(true);
    check(world.stopped_signed(), "then the host signs that it stopped");
    world.host->text(Lane::control, world.ended_notice("stop_confirmed", true));
    check(world.seen.shown.back().first == Evidence::ended, "the signed end is evidence");
    world.ended("stop_confirmed", true, true);
}

void early_media() {
    const auto prepare = [](World& world) { world.begin(); world.open_lanes(); world.send_manifest(); world.challenge(); world.answer(); };
    World good;
    prepare(good);
    good.viewer_hello();
    check(good.host->phase() == TransportPhase::joining && good.seen.grants.empty(), "the viewer may be first");
    good.server_ready();
    check(good.host->phase() == TransportPhase::active && good.seen.grants.size() == 1, "and is read when the host is ready");
    for (const auto& sizes : std::vector<std::vector<std::size_t>>{{2'049}, {1, 1, 1, 1, 1}, {2'048, 2'048, 1}}) {
        World world;
        prepare(world);
        for (const auto size : sizes) world.host->binary(Lane::media, Bytes(size, 1));
        world.stopping("pre_ready_buffer_overflow");
    }
    World limit;
    prepare(limit);
    for (const std::size_t size : {1'024, 1'024, 1'024, 1'024}) limit.host->binary(Lane::media, Bytes(size, 1));
    check(limit.host->phase() == TransportPhase::joining, "four early packets of 4096 bytes together are kept");
}

using Act = std::function<void(World&)>;

void wrong_messages() {
    const auto joined = [](World& world) { world.join(); };
    const auto shown = [](World& world) { world.show(); };
    struct Fault { const char* what; Act until, act; const char* reason; };
    const auto say = [](std::string text) { return [text](World& world) { world.host->text(Lane::control, text); }; };
    const auto signed_by_viewer = [](World& world) { world.host->text(Lane::control, *sign_envelope("{\"type\":\"frontera-stop-v2\"}", world.viewer_signing.secret)); };
    const auto manifest_with = [](std::string name, std::string value) {
        return [=](World& world) { world.host->text(Lane::control, world.sign(world.manifest_body([&](auto& fields) { fields[name] = value; }))); };
    };
    const auto opened = [](World& world) { world.begin(); world.open_lanes(); };
    const std::vector<Fault> faults{
        {"broken JSON", joined, say("{"), "invalid_control_message"}, {"an unknown message", joined, say("{\"type\":\"hello\"}"), "invalid_control_message"},
        {"a second ready", joined, say("{\"type\":\"ready\"}"), "invalid_control_ready"}, {"a repeated name", joined, say("{\"type\":\"ready\",\"type\":\"ready\"}"), "invalid_control_message"},
        {"binary on the control lane", joined, [](World& world) { world.host->binary(Lane::control, Bytes(3, 1)); }, "invalid_control_message"},
        {"text on the media lane", joined, [](World& world) { world.host->text(Lane::media, "x"); }, "invalid_media_frame_type"},
        {"another signer", joined, signed_by_viewer, "invalid_authority_signature"}, {"a second manifest", joined, [](World& world) { world.host->text(Lane::control, world.manifest); }, "duplicate_manifest"},
        {"an unknown signed message", joined, [](World& world) { world.host->text(Lane::control, world.sign("{\"type\":\"other\"}")); }, "unknown_control_type"},
        {"a lease nobody asked for", joined, [](World& world) { world.host->text(Lane::control, world.lease("host", 2, world.nonce())); }, "unsolicited_lease"},
        {"a repeated challenge", joined, [](World& world) { world.port.pass(300); world.nonces = 0; world.challenge(); }, "duplicate_challenge_nonce"},
        {"two challenges at once", joined, [](World& world) { world.port.pass(300); world.challenge(); world.challenge(); }, "invalid_challenge_state"},
        {"the wrong lease number", joined, [](World& world) { world.port.pass(300); world.challenge(); world.texts(); world.host->text(Lane::control, world.lease("host", 3, world.question->second)); }, "invalid_lease"},
        {"another lease nonce", joined, [](World& world) { world.port.pass(300); world.challenge(); world.host->text(Lane::control, world.lease("host", 2, token(7))); }, "invalid_lease"},
        {"the viewer's lease", joined, [](World& world) { world.port.pass(300); world.challenge(); world.texts(); world.host->text(Lane::control, world.lease("viewer", 2, world.question->second)); }, "invalid_lease"},
        {"a lease over three seconds", joined, [](World& world) { world.port.pass(300); world.challenge(); world.texts(); world.host->text(Lane::control, world.lease("host", 2, world.question->second, 3'001)); }, "invalid_lease"},
        {"a changed packet", joined, [](World& world) { auto packet = *world.viewer_sends.seal(RecordKind::lease, 2, Bytes(10, 1)); packet.back() ^= 1; world.host->binary(Lane::media, packet); }, "media_decrypt_failed"},
        {"a packet of another lease", shown, [](World& world) { world.viewer_lease = 9; world.viewer_record(RecordKind::input, view_of("{\"type\":\"release\"}")); }, "unauthenticated_peer_epoch"},
        {"a lost packet", joined, [](World& world) { world.viewer_sends.seal(RecordKind::lease, 2, Bytes(10, 1)); world.viewer_renews(); }, "media_decrypt_failed"},
        {"a second hello", joined, [](World& world) { world.viewer_renews(RecordKind::ready); }, "unexpected_media_record"},
        {"a picture from the viewer", joined, [](World& world) { world.viewer_record(RecordKind::frame, Bytes(50, 1)); }, "forbidden_viewer_record"},
        {"an oversized packet", joined, [](World& world) { world.host->binary(Lane::media, Bytes(max_viewer_media_bytes + 1, 1)); }, "invalid_media_size"},
        {"a forged renewal", joined, [](World& world) { world.viewer_lease = 2; world.viewer_record(RecordKind::lease, view_of(*sign_envelope("{}", world.viewer_signing.secret))); }, "invalid_peer_lease_renewal"},
        {"a renewal under another number", joined, [](World& world) { world.viewer_lease = 5; world.viewer_record(RecordKind::lease, view_of(world.lease("viewer", 2, world.nonce()))); }, "invalid_peer_lease_renewal"},
        {"an answer to no picture", joined, [](World& world) { world.viewer_record(RecordKind::frame_ack, make_picture_id(1)); }, "invalid_frame_ack"},
        {"a forged answer", joined, [](World& world) { world.picture(); world.viewer_record(RecordKind::frame_ack, make_picture_id(1)); }, "forged_frame_ack"},
        {"a repeated answer", shown, [](World& world) { world.paint(); }, "invalid_frame_ack"},
        {"input before a picture", joined, [](World& world) { world.viewer_record(RecordKind::input, view_of("{\"type\":\"release\"}")); }, "input_before_first_frame_ack"},
        {"unknown input", shown, [](World& world) { world.viewer_record(RecordKind::input, view_of("{\"type\":\"paste\"}")); }, "invalid_remote_input"},
        {"input that is too long", shown, [](World& world) { world.viewer_record(RecordKind::input, Bytes(193, 'x')); }, "invalid_remote_input"},
        {"a wrong stop", joined, [](World& world) { world.host->text(Lane::control, world.sign("{\"type\":\"frontera-stop-v2\",\"digest\":\"x\"}")); }, "invalid_stop_notice"},
    };
    for (const auto& fault : faults) {
        World world;
        fault.until(world);
        fault.act(world);
        check(world.host->phase() == TransportPhase::stopping, std::string(fault.what) + " stops the attempt");
        const auto texts = world.texts();
        check(std::find(texts.begin(), texts.end(), "{\"type\":\"stop\"}") != texts.end(), "and tells the relay");
        world.stopping(fault.reason);
    }
    // Before there is a manifest, nothing can be confirmed, so it simply ends.
    const std::vector<Fault> first{
        {"a message before the manifest", opened, [](World& world) { world.host->text(Lane::control, world.sign("{\"type\":\"frontera-lease-v2\"}")); }, "message_before_manifest"},
        {"a challenge before the manifest", opened, [](World& world) { world.challenge(); }, "invalid_control_message"}, {"ready before the manifest", opened, say("{\"type\":\"ready\"}"), "invalid_control_ready"},
        {"another session", opened, manifest_with("sid", "\"" + token(9, 16) + "\""), "invalid_manifest"}, {"another binding", opened, manifest_with("binding", "\"" + token(9) + "\""), "invalid_manifest"},
        {"another viewer", opened, manifest_with("viewerOrigin", "\"https://other.example.com\""), "invalid_manifest"}, {"another host key", opened, manifest_with("hostKx", "\"" + token(9) + "\""), "invalid_manifest"},
        {"another host signer", opened, manifest_with("hostSign", "\"" + token(9) + "\""), "invalid_manifest"}, {"an empty viewer key", opened, manifest_with("viewerKx", "\"" + token(0) + "\""), "invalid_manifest"},
        {"another expiry", opened, manifest_with("hardExpiryMs", "1700000000001"), "invalid_manifest"}, {"another purpose", opened, manifest_with("purpose", "\"guest\""), "invalid_manifest"},
        {"an extra field", opened, manifest_with("more", "1"), "invalid_manifest"}, {"the other kind of session", opened, manifest_with("payload", "\"frontera_console_v2\""), "invalid_manifest"},
        {"a key used twice", opened, [](World& world) { const auto key = "\"" + world.host->exchange_key() + "\""; world.host->text(Lane::control, world.sign(world.manifest_body([&](auto& fields) { fields["viewerKx"] = key; }))); }, "invalid_manifest"},
        {"a lost control lane", joined, [](World& world) { world.host->closed(Lane::control); }, "lane_dropped"},
    };
    for (const auto& fault : first) {
        World world;
        fault.until(world);
        fault.act(world);
        world.ended(fault.reason);
    }
}

void limits() {
    struct Edge { const char* what; Act until; double ms; const char* reason; };
    const auto opened = [](World& world) { world.begin(); world.open_lanes(); world.send_manifest(); };
    // Keeps both leases fresh, so that only the limit under test can pass.
    const auto renew = [](World& world, double ms) {
        for (double left = ms; left > 0;) {
            const double step = std::min(left, 1'000.0);
            world.port.pass(step);
            left -= step;
            world.host->tick();
            if (world.host->phase() != TransportPhase::active || left <= 0) return;
            world.challenge();
            world.answer();
            world.viewer_renews();
        }
    };
    const std::vector<Edge> edges{
        {"joining", opened, join_ms, "join_timeout"}, {"a lease", [](World& world) { world.show(); }, 3'000, "lease_expired"},
        {"the first picture", [](World& world) { world.join(); }, first_frame_ms, "first_frame_timeout"},
        {"a picture without an answer", [](World& world) { world.show(); world.picture(); }, outstanding_frame_ms, "progress_timeout"},
        {"a picture nobody replaced", [](World& world) { world.show(); }, visible_frame_ms, "progress_timeout"},
    };
    for (const auto& edge : edges)
        for (const double offset : {-1.0, 0.0, 1.0}) {
            World world;
            edge.until(world);
            const bool leases = std::string_view(edge.reason) == "first_frame_timeout" || std::string_view(edge.reason) == "progress_timeout";
            if (leases) renew(world, edge.ms + offset);
            else { world.port.pass(edge.ms + offset); world.host->tick(); }
            check((world.host->phase() == TransportPhase::active || world.host->phase() == TransportPhase::joining) == (offset < 0), std::string(edge.what) + " is limited to the millisecond");
            if (offset >= 0) world.stopping(edge.reason);
        }

    // The wake comes no later than the limit, so nobody has to poll.
    for (const auto& edge : edges) {
        World world;
        edge.until(world);
        const auto wake = world.host->next_wake();
        check(wake && *wake > world.port.time.monotonic && *wake <= world.port.time.monotonic + edge.ms, "the next wake is in time");
    }

    // Both clocks count. Moving the wall clock back extends nothing, and forward ends it.
    World back;
    back.show();
    back.port.time.wall -= 60'000;
    back.port.time.monotonic += 3'000;
    back.host->tick();
    check(back.host->phase() == TransportPhase::stopping, "a clock set back does not extend a lease");
    World ahead;
    ahead.show();
    ahead.port.time.wall += 3'000;
    ahead.host->tick();
    check(ahead.host->phase() == TransportPhase::stopping, "a clock set ahead ends a lease");

    // A lease counts from the question, however late the answer is.
    World late;
    late.show();
    late.port.pass(300);
    late.challenge();
    late.texts();
    const auto asked = late.port.time.monotonic;
    late.port.pass(2'000);
    late.answer();
    check(late.host->phase() == TransportPhase::active, "a late answer is used");
    late.viewer_renews();
    check(late.seen.grants.back().monotonic_cutoff <= asked + 3'000, "but not for longer");
    World slow;
    slow.show();
    slow.port.pass(300);
    slow.challenge();
    slow.texts();
    const auto signed_then = slow.lease("host", slow.question->first, slow.question->second, 500);
    slow.port.pass(600);
    slow.host->text(Lane::control, signed_then);
    check(slow.host->phase() == TransportPhase::stopping, "an answer that has run out is not used");

    // The hard limit in every phase, also while stopping.
    for (const int phase : {0, 1, 2}) {
        World world;
        world.scope.hard_expiry = world.port.time.wall + 2'000;
        if (phase == 0) opened(world); else world.show();
        if (phase == 2) { world.host->stop(); check(world.host->phase() == TransportPhase::stopping, "stopping"); }
        world.port.pass(2'000);
        world.host->tick();
        if (world.host->phase() == TransportPhase::stopping) world.host->tick();
        world.ended("hard_expiry");
    }

    // Challenges are answered at most every 260 ms.
    World pace;
    pace.join();
    pace.texts();
    pace.challenge();
    check(pace.texts().empty(), "a quick challenge waits");
    const auto wake = pace.host->next_wake();
    check(wake && *wake == pace.port.time.monotonic + challenge_pace_ms, "until its time");
    pace.port.pass(challenge_pace_ms - 1);
    pace.host->tick();
    check(pace.texts().empty(), "and no sooner");
    pace.port.pass(1);
    pace.host->tick();
    check(pace.texts().size() == 1, "then it is answered once");
}

void stops() {
    const std::vector<std::pair<const char*, Act>> phases{
        {"before the manifest", [](World& world) { world.begin(); world.open_lanes(); }}, {"joining", [](World& world) { world.begin(); world.open_lanes(); world.send_manifest(); }},
        {"waiting for a lease", [](World& world) { world.begin(); world.open_lanes(); world.send_manifest(); world.challenge(); }}, {"active", [](World& world) { world.join(); }},
        {"with a picture on its way", [](World& world) { world.show(); world.picture(); }}};
    for (const auto& [what, until] : phases) {
        World world;
        until(world);
        const bool known = !world.digest.empty();
        world.host->stop();
        check(world.seen.cleanups == 1 && world.port.closed[1], std::string("a local Stop works ") + what);
        if (!known) { world.ended("local_stop"); continue; }
        world.host->cleaned_up(true);
        check(!world.stopped_signed(), "the host signs only what it was asked");
        world.host->text(Lane::control, world.stop_notice());
        check(world.stopped_signed(), std::string("and is confirmed ") + what);
        world.host->text(Lane::control, world.ended_notice("stop_confirmed", true));
        world.ended("stop_confirmed", true, true);
    }

    const auto stopped = [](World& world) { world.show(); world.host->stop(); };
    // A cleanup that is late, incomplete or missing is never confirmed.
    { World world; stopped(world); world.host->text(Lane::control, world.stop_notice()); world.host->cleaned_up(false); world.host->cleaned_up(true); check(!world.stopped_signed(), "an incomplete cleanup is not signed"); world.stopping("local_stop"); }
    for (const bool at_once : {true, false}) { // A failed cleanup is final, and the signed Stop is kept whenever the answer comes.
        World world;
        if (at_once) world.seen.on_cleanup = [&] { world.host->cleaned_up(false); };
        world.show();
        world.host->text(Lane::control, world.stop_notice());
        if (!at_once) world.host->cleaned_up(false);
        world.host->cleaned_up(true);
        check(world.seen.shown.back().first == Evidence::stop && !world.stopped_signed() && world.host->phase() == TransportPhase::stopping, "the signed Stop is evidence after a failed cleanup");
        world.host->text(Lane::control, world.ended_notice("stop_unconfirmed", false));
        check(world.seen.shown.back().first == Evidence::ended, "and so is the signed end");
        world.ended("stop_unconfirmed", true);
    }
    { World world; stopped(world); world.host->text(Lane::control, world.stop_notice(500)); world.port.pass(500); world.host->cleaned_up(true); check(!world.stopped_signed(), "a cleanup after the deadline is not signed"); world.stopping("local_stop"); }
    { World world; stopped(world); world.host->text(Lane::control, world.stop_notice()); world.port.pass(stop_confirm_ms); world.host->cleaned_up(true); check(!world.stopped_signed(), "nothing is signed after three seconds"); world.port.pass(stop_observe_ms - stop_confirm_ms); world.host->tick(); world.ended("local_stop"); }
    { World world; stopped(world); world.host->text(Lane::control, world.ended_notice("stop_confirmed", true)); world.ended("invalid_ended_notice"); }
    { World world; stopped(world); world.host->text(Lane::control, world.ended_notice("stop_unconfirmed", false)); world.ended("stop_unconfirmed", true); }
    for (const double late : {3'000.0, 3'250.0, 7'999.0}) { // The relay's own three seconds and the way back.
        World world;
        stopped(world);
        world.host->text(Lane::control, world.stop_notice());
        world.host->cleaned_up(false);
        world.port.pass(late);
        world.host->tick();
        world.host->text(Lane::control, world.ended_notice("stop_unconfirmed", false));
        check(world.seen.shown.back().first == Evidence::ended, "a late signed end is kept");
        world.ended("stop_unconfirmed", true);
    }
    { // A confirmation that comes too late is evidence, and no confirmed Stop.
        World world;
        stopped(world);
        world.host->cleaned_up(true);
        world.host->text(Lane::control, world.stop_notice());
        check(world.stopped_signed(), "signed in time");
        world.port.pass(stop_confirm_ms);
        world.host->text(Lane::control, world.ended_notice("stop_confirmed", true));
        world.ended("stop_confirmed", true, false);
    }
    { // The hard limit cuts the listening short.
        World world;
        world.scope.hard_expiry = world.port.time.wall + 5'000;
        stopped(world);
        world.port.pass(5'000);
        world.host->tick();
        world.ended("hard_expiry");
    }
    { World world; stopped(world); world.host->text(Lane::control, world.ended_notice("stop_unconfirmed", true)); world.ended("invalid_ended_notice"); }
    { World world; stopped(world); world.host->text(Lane::control, world.stop_notice()); world.host->text(Lane::control, world.stop_notice()); world.ended("duplicate_stop_notice"); }
    { World world; stopped(world); world.host->closed(Lane::control); world.ended("local_stop"); }
    { World world; world.show(); world.host->closed(Lane::media); world.stopping("lane_dropped"); }
    { World world; world.show(); world.host->text(Lane::control, world.ended_notice("progress_timeout", false)); world.ended("progress_timeout", true); check(world.seen.ends[0].expired, "a limit is not a Stop"); }
    { // The cleanup may answer at once, and the Stop may be asked for from inside a report.
        World world;
        world.seen.on_cleanup = [&] { world.host->cleaned_up(true); };
        world.show();
        world.host->text(Lane::control, world.stop_notice());
        check(world.stopped_signed(), "a cleanup that answers at once is signed");
    }
    { // An answer that was on its way when we stopped settles that question and renews nothing.
        World world;
        world.show();
        world.port.pass(300);
        world.challenge();
        world.texts();
        const auto grants = world.seen.grants.size();
        const auto answer = world.lease("host", world.question->first, world.question->second);
        world.host->stop();
        world.host->text(Lane::control, answer);
        check(world.host->phase() == TransportPhase::stopping && world.seen.grants.size() == grants, "a late lease is drained");
        world.host->text(Lane::control, answer);
        world.ended("invalid_lease");
    }
    for (const auto kind : {Evidence::manifest, Evidence::stop, Evidence::ended}) {
        World world;
        world.seen.refuse = kind;
        if (kind == Evidence::manifest) { world.begin(); world.open_lanes(); world.send_manifest(); check(world.host->phase() == TransportPhase::ended || world.host->phase() == TransportPhase::stopping, "refused evidence stops it"); }
        else { world.show(); world.host->text(Lane::control, world.stop_notice()); world.host->cleaned_up(true); if (kind == Evidence::ended) world.host->text(Lane::control, world.ended_notice("stop_confirmed", true)); }
        world.port.pass(stop_observe_ms);
        world.host->tick();
        check(world.seen.ends.size() == 1 && !world.seen.ends[0].confirmed, "an attempt whose evidence was refused is never confirmed");
    }
    for (const int which : {0, 1, 2}) {
        World world;
        if (which) world.show();
        else { world.begin(); world.open_lanes(); world.send_manifest(); world.challenge(); world.answer(); world.server_ready(); }
        world.seen.takes = false;
        if (which == 0) world.viewer_hello();
        if (which == 1) { world.picture(); world.paint(); }
        if (which == 2) world.viewer_record(RecordKind::input, view_of("{\"type\":\"release\"}"));
        check(world.host->phase() == TransportPhase::ended || world.host->phase() == TransportPhase::stopping, "an owner that refuses a report ends it");
    }
}

// Time runs out inside an operation: before the first look at the clock, before the second, and so on until none is left.
void crossings() {
    const auto asked = [](World& world) { world.show(); world.port.pass(300); world.challenge(); world.texts(); };
    const auto hello = [](World& world) { world.begin(); world.open_lanes(); world.send_manifest(); world.challenge(); world.answer(); };
    const auto renewed = [](World& world) { // Two seconds later, with leases that last well past the pictures' own limits.
        for (int round = 0; round < 2; ++round) { world.port.pass(1'000); world.challenge(); world.answer(); world.viewer_renews(); }
    };
    struct Operation { const char* what; Act until; double limit; Act act; };
    const std::vector<Operation> operations{
        {"answering a challenge", [](World& world) { world.show(); }, 3'000, [](World& world) { world.challenge(); }},
        {"renewing the host's lease", asked, 2'700, [](World& world) { world.answer(); }},
        {"renewing the viewer's lease", asked, 2'700, [](World& world) { world.viewer_renews(); }},
        {"completing a pair of renewals", [&](World& world) { asked(world); world.answer(); }, 2'700, [](World& world) { world.viewer_renews(); }},
        {"shaking hands", hello, 3'000, [](World& world) { world.server_ready(); }},
        {"reading the viewer's hello", [&](World& world) { hello(world); world.server_ready(); }, 3'000, [](World& world) { world.viewer_hello(); }},
        {"delivering input", [](World& world) { world.show(); }, 3'000, [](World& world) { world.viewer_record(RecordKind::input, view_of("{\"type\":\"release\"}")); }},
        {"taking an answer", [](World& world) { world.show(); world.picture(); }, 3'000, [](World& world) { world.paint(); }},
        {"sending a picture", [](World& world) { world.show(); }, 3'000, [](World& world) { world.host->send_picture(Bytes(100, 1)); }},
        {"taking an answer at the picture's own limit", [&](World& world) { world.show(); world.picture(); renewed(world); }, outstanding_frame_ms - 2'000, [](World& world) { world.paint(); }},
        {"taking an answer when the last one is old", [&](World& world) { world.show(); renewed(world); world.picture(); }, visible_frame_ms - 2'000, [](World& world) { world.paint(); }},
        {"joining", [](World& world) { world.begin(); world.open_lanes(); world.send_manifest(); }, join_ms, [](World& world) { world.challenge(); }},
        {"signing a Stop", [](World& world) { world.show(); world.host->stop(); world.host->text(Lane::control, world.stop_notice(2'500)); }, 2'500, [](World& world) { world.host->cleaned_up(true); }},
    };
    for (const auto& operation : operations) {
        int crossed = 0;
        for (int look = 1; look <= 40; ++look) {
            World world;
            operation.until(world);
            const bool stopping = world.host->phase() == TransportPhase::stopping;
            const auto sent = world.port.sent.size();
            world.no_later_than = world.port.time.monotonic + operation.limit;
            world.port.pass(operation.limit - 1);
            world.port.jump_in = look;
            world.port.jump_ms = 1;
            try { operation.act(world); }
            catch (const std::exception& error) { throw std::runtime_error(std::string(error.what()) + " while " + operation.what + ", at look " + std::to_string(look)); }
            const bool jumped = !world.port.jump_in;
            world.port.jump_in = 0;
            if (!jumped) break; // The operation was over first, and every look has had its turn.
            ++crossed;
            if (stopping) check(world.port.sent.size() == sent || world.port.time.monotonic >= world.no_later_than, "nothing is signed too late");
            world.host->tick();
            check(world.host->phase() != TransportPhase::active && world.host->phase() != TransportPhase::joining, std::string("no time is won while ") + operation.what);
        }
        check(crossed >= 2 && crossed < 40, std::string("every look at the clock was tried while ") + operation.what);
    }

    // The signed end is judged at the moment it counts, however long its signature took to check.
    struct Ending { const char* what; double at; std::int64_t life; bool wall_only, kept, confirmed; };
    for (const auto& ending : std::vector<Ending>{{"the three seconds to confirm", 3'000, 600'000, false, true, false}, {"the eight seconds to listen", 8'000, 600'000, false, false, false},
                                                  {"the hard limit", 2'000, 2'000, false, false, false}, {"the hard limit on the wall clock alone", 2'000, 2'000, true, false, false}}) {
        int crossed = 0;
        for (int look = 1; look <= 20; ++look) {
            World world;
            world.scope.hard_expiry = world.port.time.wall + ending.life;
            world.seen.on_cleanup = [&] { world.host->cleaned_up(true); };
            world.show();
            world.host->text(Lane::control, world.stop_notice(2'000));
            check(world.stopped_signed(), "the host signed in time");
            const auto monotonic = world.port.time.monotonic + ending.at;
            const auto wall = world.port.time.wall + static_cast<std::int64_t>(ending.at);
            const auto notice = world.ended_notice("stop_confirmed", true);
            world.port.pass(ending.at - 1);
            bool late = false;
            world.seen.audit = [&](const char* what) { if (std::string_view(what) == "an end was kept") late = world.port.time.monotonic >= monotonic || world.port.time.wall >= wall; };
            world.port.jump_in = look;
            world.port.jump_ms = 1;
            world.port.jump_wall_only = ending.wall_only;
            world.host->text(Lane::control, notice);
            if (world.port.jump_in) break;
            ++crossed;
            world.port.pass(stop_observe_ms);
            world.host->tick();
            check(world.seen.ends.size() == 1, "it ends");
            const bool kept = world.seen.shown.back().first == Evidence::ended;
            check(!kept || !late || ending.kept, std::string("no end is kept after ") + ending.what);
            check(!world.seen.ends[0].confirmed || !late || ending.confirmed, std::string("no Stop is confirmed after ") + ending.what);
            check(!world.seen.ends[0].signed_end || kept, "and only kept evidence counts as signed");
        }
        check(crossed >= 2 && crossed < 20, std::string("every look at the clock was tried for ") + ending.what);
    }

    // Each lease may be live while the last grant has run out. Then it is over.
    World world;
    world.join();
    world.port.pass(500);
    world.viewer_renews(); // Lasts 500 ms longer than the host's own.
    check(world.seen.grants.size() == 1, "half a renewal is no grant");
    world.port.pass(300);
    world.challenge();
    world.answer();
    check(world.seen.grants.size() == 2, "the pair is");
    world.picture();
    world.paint();
    world.port.pass(300);
    world.challenge();
    world.answer(); // The host's own lease now outlasts the grant, which ends with the viewer's.
    const auto cutoff = world.seen.grants.back().monotonic_cutoff;
    const auto wake = world.host->next_wake();
    check(wake && *wake <= cutoff, "the wake knows the grant");
    world.port.pass(cutoff - world.port.time.monotonic - 1);
    check(world.host->picture_room() > 0, "a grant holds to its last millisecond");
    world.port.pass(1);
    check(!world.host->picture_room() && world.host->phase() == TransportPhase::stopping, "and not one longer");
    World both;
    both.show();
    both.port.pass(1'000);
    both.challenge();
    both.answer(); // To 4,000 ms, with a grant to 3,000 ms and a viewer whose lease was made longer.
    both.port.pass(2'000);
    both.host->tick();
    check(both.host->phase() == TransportPhase::stopping && both.seen.grants.size() == 1, "one renewed lease does not carry the other");
}

void pictures() {
    World world;
    world.show();
    const auto room = world.host->picture_room();
    check(room == 40 * 1024 - RecordSender::packet_bytes(24), "a picture starts with 40 KiB of room");
    check(!world.host->send_picture({}) && !world.host->send_picture(Bytes(room + 1, 1)) && world.host->phase() == TransportPhase::active, "an empty or oversized picture is not sent");
    world.picture(6'000);
    check(world.host->picture_room() > 0, "one small picture may be followed by another");
    world.picture(6'000);
    check(!world.host->picture_room() && !world.host->send_picture(Bytes(10, 1)), "but not by two");
    world.paint(); // Answers the second, which settles the first too.
    check(world.seen.painted_.back() == 3 && world.host->picture_room() > 0, "an answer settles everything before it");
    world.picture(20'000);
    check(!world.host->picture_room(), "a large picture waits for its answer");
    world.paint();
    world.port.waiting[1] = max_host_media_bytes + 1;
    check(!world.host->picture_room(), "nothing is added to a full queue");
    World full;
    full.show();
    full.port.waiting[0] = max_control_buffered;
    full.port.pass(300);
    full.challenge();
    full.ended("control_send_failed");

    // The same numbers as the browser's budget.
    FrameBudget budget;
    check(budget.limit(0) == 40'960, "the budget starts at 40 KiB");
    budget.painted(1'000, 200, 40'000);
    check(budget.limit(1'100) == 49'152 && budget.limit(2'000) == 40'960, "grows by 8 KiB and falls back when idle");
    budget.painted(2'100, 2'000, 40'000);
    check(budget.limit(2'200) == 32'768, "and shrinks to 32 KiB");
    budget.painted(2'300, 100, 1'000);
    check(budget.limit(2'400) == 32'768, "a small picture proves nothing about a large one");
}

void sockets() {
    { World world; world.port.connects = false; check(world.host->start(world.scope, world.bootstrap()), "started"); world.ended("socket_open_failed"); }
    { World world; world.begin(); world.port.sends = false; world.host->opened(Lane::control); world.ended("control_admission_failed"); }
    { World world; world.begin(); world.host->opened(Lane::control); world.port.sends = false; world.host->opened(Lane::media); world.ended("media_admission_failed"); }
    { World world; world.begin(); world.host->closed(Lane::media); world.ended("lane_dropped"); }
    { World world; world.begin(); world.port.pass(join_ms); world.host->tick(); world.ended("join_timeout"); }
    { World world; world.host->stop(); check(world.host->phase() == TransportPhase::ended && !world.host->start(world.scope, world.bootstrap()) && world.port.connected.empty(), "a Stop before the start is final"); }
    { World world; world.join(); world.host.reset(); check(world.port.closed[0] && world.port.closed[1] && world.seen.ends.empty(), "an owner that goes away closes both lanes"); }
}

} // namespace

// A session that follows the Windows screen says so in the signed manifest. Nothing else passes for one.
void kinds() {
    const auto manifest = [](World& world, const std::function<void(std::map<std::string, std::string>&)>& change = {}) {
        world.begin();
        world.open_lanes();
        world.host->text(Lane::control, world.sign(world.manifest_body(change)));
    };
    World right(Payload::console);
    manifest(right);
    check(right.host->phase() == TransportPhase::joining && right.seen.shown.size() == 1, "the right kind is taken");
    for (const auto* wrong : {"", "\"\"", "\"frontera_console_v1\"", "\"pictures\"", "1", "true", "null"}) {
        World world(Payload::console);
        manifest(world, [&](auto& fields) { if (*wrong) fields["payload"] = wrong; else fields.erase("payload"); });
        check(world.host->phase() != TransportPhase::joining && world.seen.shown.empty(), std::string("another kind is refused: ") + wrong);
    }
}

// ---- a session that follows the Windows screen

void renewable_console() {
    for (const auto kind : {Payload::pictures, Payload::console}) {
        for (const auto delta : {-1, 0, 1}) {
            if (kind == Payload::console && !delta) continue;
            World world(kind);
            world.scope.hard_expiry = renewable_expiry + delta;
            check(!world.host->start(world.scope, world.bootstrap()) && world.port.connected.empty(),
                  "only the exact console marker can replace the pilot deadline");
        }
    }
    {
        World wrong(Payload::console);
        wrong.scope.hard_expiry = renewable_expiry;
        wrong.begin();
        wrong.open_lanes();
        wrong.host->text(Lane::control, wrong.sign(wrong.manifest_body([](auto& fields) {
            fields["hardExpiryMs"] = std::to_string(renewable_expiry - 1);
        })));
        check(wrong.seen.shown.empty() && wrong.host->reason() == "invalid_manifest", "the signed marker must match");
    }
    World world(Payload::console);
    world.scope.hard_expiry = renewable_expiry;
    world.ttl = frontera::staff_console::timing::lease_ms;
    world.join();
    const auto tomorrow = world.port.time.monotonic + 24 * 60 * 60 * 1'000;
    while (world.port.time.monotonic <= tomorrow) {
        world.port.pass(9'000);
        world.challenge();
        world.answer();
        world.viewer_renews();
        check(world.host->phase() == TransportPhase::active && world.host->leased_until() == world.port.time.monotonic + static_cast<double>(world.ttl),
              "a fresh pair of leases keeps the fleet connection active");
    }
    world.port.pass(static_cast<double>(world.ttl));
    world.host->tick();
    world.stopping("lease_expired");
}

// Ten seconds, and only there.
void long_leases() {
    namespace timing = frontera::staff_console::timing;
    struct Case { Payload kind; std::int64_t life; bool good; };
    for (const auto& one : std::vector<Case>{{Payload::console, timing::lease_ms, true}, {Payload::console, timing::lease_ms + 1, false}, {Payload::pictures, 3'000, true}, {Payload::pictures, 3'001, false}})
        for (const int whose : {0, 1, 2}) {
            World world(one.kind);
            const auto what = std::to_string(one.life) + " ms, " + (whose == 0 ? "the host's" : whose == 1 ? "the viewer's" : "the viewer's first");
            if (whose == 2) {
                world.begin();
                world.open_lanes();
                world.send_manifest();
                world.challenge();
                world.answer();
                world.server_ready();
                world.ttl = one.life;
                world.viewer_hello();
            } else {
                world.join();
                world.port.pass(300);
                if (whose == 0) { world.challenge(); world.answer(one.life); } else world.viewer_renews(RecordKind::lease, one.life);
            }
            check((world.host->phase() == TransportPhase::active) == one.good, "a lease of " + what);
            if (!one.good) check(world.host->reason() == (whose == 0 ? "invalid_lease" : whose == 1 ? "invalid_peer_lease_renewal" : "invalid_peer_ready_lease"), "is refused for that: " + world.host->reason());
        }

    // A renewal that was late has used up that time, on both sides, and one whose time is over renews nothing.
    for (const double late : {3'000.0, 8'000.0, 9'600.0}) {
        World world(Payload::console);
        world.ttl = timing::lease_ms;
        world.join();
        world.port.pass(300);
        world.challenge();
        world.texts();
        const auto issued = world.port.time.monotonic;
        const auto own = world.lease("host", world.question->first, world.question->second), theirs = world.lease("viewer", 2, world.nonce());
        world.port.pass(late);
        world.host->tick();
        check(world.host->phase() == TransportPhase::active, "nothing has run out yet");
        world.host->text(Lane::control, own);
        world.viewer_lease = 2;
        world.viewer_record(RecordKind::lease, view_of(theirs));
        check(world.host->phase() == TransportPhase::active && world.seen.grants.size() == 2 && world.seen.grants.back().monotonic_cutoff == issued + timing::lease_ms && world.host->leased_until() == issued + timing::lease_ms, "a late renewal counts from when it was asked for");
        world.port.pass(timing::lease_ms - late - 1);
        world.host->tick();
        check(world.host->phase() == TransportPhase::active, "to its last millisecond");
        world.port.pass(1);
        world.host->tick();
        check(world.host->phase() == TransportPhase::stopping && world.host->reason() == "lease_expired" && !world.host->ended_by_relay(), "and not one longer");
    }
    { // Eight seconds of them at once, the oldest first.
        World world(Payload::console);
        world.ttl = timing::lease_ms;
        world.join();
        std::vector<std::pair<std::int64_t, std::string>> waiting;
        for (std::int64_t sequence = 2; world.port.time.monotonic < 13'000; ++sequence) { world.port.pass(300); world.host->tick(); waiting.emplace_back(sequence, world.lease("viewer", sequence, world.nonce())); }
        for (const auto& [sequence, text] : waiting) { world.viewer_lease = sequence; world.viewer_record(RecordKind::lease, view_of(text)); }
        check(waiting.size() > 25 && world.host->phase() == TransportPhase::active && world.host->peer_renewed_at() == world.port.time.monotonic, "a burst of renewals is taken one after another");
    }
}

// Design 48, D2.1, line by line.
void console_budget() {
    constexpr std::size_t kib = 1'024;
    ConsoleBudget fresh;
    check(fresh.limit(0) == 40 * kib && ConsoleBudget::most == 245'760, "it begins with 40 KiB");
    const auto after = [](std::size_t start, double took, std::size_t bytes) { // A budget that had reached `start`.
        ConsoleBudget budget;
        double now = 1'000;
        for (int at = 0; at < 100 && budget.limit(now) < start; ++at) { const auto left = start - budget.limit(now); budget.painted(now, now + 50, left > 8 * 1'024 ? budget.limit(now) : budget.limit(now) / 2 - 1); now += 51; }
        check(budget.limit(now) >= start, "the budget grows on a fast line");
        const auto before = budget.limit(now);
        budget.painted(now, now + took, bytes ? bytes : before);
        return std::pair{before, budget.limit(now + took)};
    };
    { const auto [before, next] = after(100 * kib, 50, 0); check(next == before + 32 * kib, "fast and full: 32 KiB more"); }
    { const auto [before, next] = after(100 * kib, 150, 60 * kib); check(next == std::max(before, std::min(before + 32 * kib, 120 * kib)), "but not more than the line would take in 300 ms"); }
    { const auto [before, next] = after(100 * kib, 50, 20 * kib); check(next == std::min(before + 8 * kib, std::max(before, 120 * kib)), "fast and less than half full: 8 KiB more"); }
    { const auto [before, next] = after(100 * kib, 10, 8'191); check(next == before, "a tiny picture says nothing"); }
    { const auto [before, next] = after(100 * kib, 10, 8'192); check(next == before + 8 * kib, "from 8 KiB on it does"); }
    for (const double took : {151.0, 300.0}) { const auto [before, next] = after(100 * kib, took, 0); check(next == before, "what is fast enough stays"); }
    { const auto [before, next] = after(100 * kib, 301, 0); check(next == std::min(before * 3 / 4, before * 250 / 301), "slower: three quarters at most"); }
    { const auto [before, next] = after(100 * kib, 600, 0); check(next == before * 250 / 600, "or what the line takes in 250 ms"); }
    { const auto [before, next] = after(100 * kib, 601, 0); check(next == 32 * kib && before > next, "and after that the least"); }
    { const auto [before, next] = after(240 * kib, 50, 0); check(before == 240 * kib && next == 240 * kib, "240 KiB is the most"); }
    for (const double took : {0.0, -5.0}) { const auto [before, next] = after(100 * kib, took, 0); check(next == before, "a time that cannot be says nothing"); }
    ConsoleBudget idle;
    idle.painted(1'000, 1'050, 40 * kib);
    check(idle.limit(4'049) == 72 * kib && idle.limit(4'050) == 40 * kib, "after three seconds without an answer it begins again");
    idle.painted(5'000, 11'000, 40 * kib);
    check(idle.limit(11'000) == 32 * kib, "and a picture that has waited for a silent line is a slow one");
}

struct Nobody final : TransportObserver { // Says yes to everything.
    int acknowledged = 0, resyncs = 0, preferences = 0, movements = 0;
    bool evidence(Evidence, std::string_view) override { return true; }
    bool granted(const TransportGrant&) override { return true; }
    bool painted(std::int64_t) override { return false; }
    bool input(View) override { return false; }
    bool console(const frontera::staff_console::Message& message, View) override {
        acknowledged += message.op == frontera::staff_console::Op::ack;
        resyncs += message.op == frontera::staff_console::Op::resync;
        preferences += message.op == frontera::staff_console::Op::quality;
        movements += message.op == frontera::staff_console::Op::move_tab;
        return true;
    }
    void clean_up() override {}
    void ended(const TransportEnd&) override {}
};
struct Screen { // A connection with one desktop on it.
    testing::Port port;
    testing::Relay relay{port};
    Nobody nobody;
    PeerTransport host;
    frontera::staff_console::Stamp stamp{1, 1};

    explicit Screen(frontera::staff_console::ScreenKind kind = frontera::staff_console::ScreenKind::ordinary, bool control = false) : host(std::move(*HostKeys::make()), port, nobody, Payload::console) {
        check(host.start(relay.scope, {relay.scope, token(3), token(4)}), "started");
        relay.join(host);
        announce(1, 1, kind, control);
    }
    void announce(std::uint32_t generation, std::uint32_t mapping, frontera::staff_console::ScreenKind kind = frontera::staff_console::ScreenKind::ordinary, bool control = false) {
        using namespace frontera::staff_console;
        Message screen;
        screen.op = Op::screen;
        screen.generation = generation;
        screen.mapping = mapping;
        screen.kind = kind;
        screen.coverage = kind == ScreenKind::ordinary ? Coverage::local_verified : Coverage::milepost_only;
        screen.control = control;
        screen.width = 1'920;
        screen.height = 1'080;
        check(host.send_switch(generation) && host.send_screen(screen), "a screen is announced");
        stamp = {generation, mapping};
    }
    void answer(frontera::staff_console::Op op, const frontera::staff_console::FrameRef& frame) {
        frontera::staff_console::Message made;
        made.op = op;
        made.generation = frame.stamp.generation;
        made.mapping = frame.stamp.mapping;
        made.frame = frame.id;
        relay.answer(made);
    }
    frontera::staff_console::FrameRef shown(std::size_t size = 3'000) { const auto frame = relay.show(stamp, Bytes(size, 7)); check(frame.has_value(), "a picture is sent"); answer(frontera::staff_console::Op::ack, *frame); return *frame; }
    static std::vector<frontera::staff_console::Tile> tiles(std::initializer_list<std::uint16_t> which, std::size_t size = 500) { std::vector<frontera::staff_console::Tile> all; for (const auto index : which) all.push_back({index, frontera::staff_console::TileFormat::png, Bytes(size, 7)}); return all; }
    std::optional<frontera::staff_console::FrameRef> send(std::vector<frontera::staff_console::Tile> parts, const frontera::staff_console::FrameId& base) {
        return host.send_console_tiles(stamp, std::move(parts), base, relay.nonce_of_picture(), port.time.monotonic + 400, [](const auto&) { return true; });
    }
};

void quality_replies() {
    using namespace frontera::staff_console;
    Screen it(ScreenKind::ordinary, true);
    const auto first = it.shown();
    const auto second = it.send(Screen::tiles({0}), first.id);
    check(second.has_value(), "a picture is outstanding");
    it.answer(Op::quality, first);
    check(it.nobody.preferences == 1 && it.nobody.acknowledged == 1 && !it.nobody.resyncs &&
          !it.send(Screen::tiles({1}), first.id), "quality does not settle the outstanding picture");
    it.answer(Op::move_tab, first);
    it.answer(Op::move_tab, first);
    check(it.nobody.movements == 1 && it.nobody.acknowledged == 1, "one request per picture, never a receipt");
    it.answer(Op::ack, *second);
    it.answer(Op::move_tab, first);
    check(it.nobody.movements == 1, "a replaced frame cannot move the tab");
    it.announce(2, 2);
    it.answer(Op::move_tab, *second);
    check(it.nobody.movements == 1, "the last displayed frame cannot move the tab across a switch");
    it.answer(Op::quality, first);
    check(it.nobody.preferences == 1 && it.nobody.acknowledged == 2 && it.host.phase() == TransportPhase::active, "an old choice cannot cross a switch");
    Screen view;
    const auto idle = view.shown();
    view.answer(Op::move_tab, idle);
    check(!view.nobody.movements, "no movement on a view-only desktop");
    Screen locked(ScreenKind::locked, true);
    const auto screen = locked.shown();
    locked.answer(Op::quality, screen);
    check(!locked.nobody.preferences, "never applied to a lock screen");
    Screen early(ScreenKind::ordinary, true);
    const auto sent = early.relay.show(early.stamp, std::vector<std::uint8_t>(500, 7));
    check(sent.has_value(), "the first picture is outstanding");
    early.answer(Op::quality, *sent);
    early.answer(Op::move_tab, *sent);
    locked.answer(Op::move_tab, screen);
    it.answer(Op::move_tab, first);
    check(!early.nobody.movements && !locked.nobody.movements && it.nobody.movements == 1, "a current painted desktop only");
    check(!early.nobody.preferences && !early.nobody.acknowledged, "the very first picture still needs its own ACK");
}

// A picture is only offered to an empty queue. Once it is part of the stream, the line has its own time for it.
void console_queue() {
    namespace timing = frontera::staff_console::timing;
    Screen it;
    const auto until = [&] { return it.port.leaves_by.back(); };
    it.shown();
    check(until() == it.port.time.monotonic + timing::lease_ms, "it has to leave while the leases last");
    it.port.waiting = 1;
    const auto sent = it.port.media.size();
    int asked = 0;
    check(it.host.encoding_room() == it.host.budget() && it.host.encoding_room() > 0, "a renewal in flight need not waste a desktop capture");
    check(!it.host.record_room() && !it.host.picture_room() && !it.host.send_console_picture(it.stamp, Bytes(100, 7), it.relay.nonce_of_picture(), it.port.time.monotonic + 400, [&](const auto&) { ++asked; return true; }), "nothing is admitted or sent while something waits");
    check(!asked && it.port.media.size() == sent && it.host.phase() == TransportPhase::active, "and that is no fault");
    it.port.waiting = 0;
    {
        Screen busy;
        busy.shown();
        const auto frame = busy.relay.show(busy.stamp, Bytes(100, 7));
        check(frame && !busy.host.encoding_room() && !busy.host.record_room(), "a picture still needs its own receipt before another is encoded");
        busy.answer(frontera::staff_console::Op::ack, *frame);
        check(busy.host.encoding_room() == busy.host.record_room() && busy.host.record_room(), "the normal size returns after that receipt");
    }
    check(!it.host.send_console_picture(it.stamp, Bytes(100, 7), it.relay.nonce_of_picture(), it.port.time.monotonic + 400, [&](const auto&) { it.port.waiting = 1; return true; }) && it.host.phase() == TransportPhase::stopping, "the last look at the queue comes after everything else");

    // Nothing that comes after the last look can refuse it, and the last look counts.
    int gone = 0, ended = 0;
    for (int at = 1; at < 100; ++at) {
        Screen late;
        late.shown();
        const auto before = late.port.media.size();
        const auto end = late.port.time.monotonic + 400;
        const auto frame = late.host.send_console_picture(late.stamp, Bytes(100, 7), late.relay.nonce_of_picture(), end, [&](const auto&) { late.port.jump_at = at; late.port.jump_to = end; return true; });
        const bool left = late.port.media.size() > before;
        check(frame.has_value() == left && (left || late.host.phase() == TransportPhase::stopping), "it leaves, or the attempt ends");
        if (left) check(late.port.sent_at.back() < end, "and never after its time");
        ++(left ? gone : ended);
        if (late.port.jump_at > 0) break;
    }
    check(gone >= 1 && ended >= 5, "every look was tried: " + std::to_string(ended));

    { // The end of everything is nearer than any lease.
        Screen end;
        end.port.pass(500);
        end.relay.renew_host();
        end.relay.renew_viewer();
        end.shown();
        check(end.port.leaves_by.back() == end.port.time.monotonic + timing::lease_ms, "a lease that was just renewed");
    }
}

void console_tiles() {
    using namespace frontera::staff_console;
    using frontera::staff_peer::Bytes;
    Screen it;
    const FrameId none{};
    check(!it.send(Screen::tiles({0}), none), "no tiles before a whole picture");
    const auto first = it.relay.show(it.stamp, Bytes(3'000, 7));
    check(!it.send(Screen::tiles({0}), first->id), "nor before it was painted");
    it.answer(Op::ack, *first);
    it.relay.messages();
    for (const auto& [what, parts, base] : std::vector<std::tuple<const char*, std::vector<Tile>, FrameId>>{
             {"over no picture", Screen::tiles({0}), none}, {"over another picture", Screen::tiles({0}), [&] { auto id = first->id; id[20] ^= 1; return id; }()}, {"none", {}, first->id},
             {"beyond the screen", Screen::tiles({67, 68}), first->id}, {"out of order", Screen::tiles({2, 1}), first->id}, {"too many bytes", Screen::tiles({0, 1}, 122'830), first->id}})
        check(!it.send(parts, base) && it.relay.messages().empty() && it.host.phase() == TransportPhase::active, std::string("tiles that do not fit are not sent: ") + what);
    const auto over = it.send(Screen::tiles({0, 5, 67}), first->id);
    const auto got = it.relay.messages();
    check(over && got.size() == 1 && got[0].op == Op::tiles && got[0].base == first->id && got[0].frame == over->id && got[0].tiles.size() == 3, "those that fit are");
    check(it.port.media.back().size() == tiles_overhead_bytes + 3 * (tile_overhead_bytes + 500), "with exactly the counted size");
    check(!it.send(Screen::tiles({1}), first->id) && !it.relay.show(it.stamp, Bytes(100, 7)), "and nothing follows before the answer");
    it.answer(Op::ack, *over);
    check(!it.send(Screen::tiles({1}), first->id) && it.send(Screen::tiles({1}, (max_picture_record_bytes - tiles_overhead_bytes - tile_overhead_bytes)), over->id), "then they go over the new one, up to the last byte");
    it.announce(2, 2);
    check(!it.send(Screen::tiles({1}), over->id) && it.host.phase() == TransportPhase::active, "another screen begins with a whole picture");
    Screen page(ScreenKind::sign_in);
    check(!page.send(Screen::tiles({0}), page.shown().id), "and a sign-in page has only those");
}

int main(int count, char** values) {
    try {
        if (count != 2) throw std::runtime_error("Give the shared cases file");
        if (!crypto::ready()) throw std::runtime_error("The encryption library did not start");
        vectors(values[1]);
        bootstraps();
        whole_attempt();
        early_media();
        wrong_messages();
        limits();
        stops();
        crossings();
        pictures();
        sockets();
        kinds();
        renewable_console();
        long_leases();
        console_budget();
        console_queue();
        quality_replies();
        console_tiles();
        std::cout << "Frontera peer transport (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera peer transport (native) failed: " << error.what() << '\n';
        return 1;
    }
}
