// Tests for the two encrypted lanes against a real loopback server with the relay's own handshake rules.
// Usage: socket_tests <port> <SHA-256 of the server's certificate>. run-sockets.ps1 starts the server.

#include "../../../native/staff_peer_sockets.hpp"

#include <malloc.h>

#include <atomic>
#include <iostream>
#include <new>
#include <stdexcept>

using namespace frontera::staff_peer;

// Counts the buffers of one large packet that exist right now, to see that one Windows may still be reading is never freed.
static std::atomic<int> large_buffers{0};
static bool is_large(void* block) { const auto size = _msize(block); return size >= max_host_media_bytes && size < max_host_media_bytes + 128; }
void* operator new(std::size_t size) {
    auto* block = std::malloc(size ? size : 1);
    if (!block) throw std::bad_alloc();
    if (is_large(block)) ++large_buffers;
    return block;
}
void operator delete(void* block) noexcept { if (block) { if (is_large(block)) --large_buffers; std::free(block); } }
void operator delete(void* block, std::size_t) noexcept { operator delete(block); }

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

std::uint16_t port = 0;
std::array<std::uint8_t, 32> certificate{};
constexpr char origin[] = "https://frontera-host.invalid";
const std::string paths[] = {"/frontera/v2/control", "/frontera/v2/media"};

Bytes bytes_of(std::string_view text) { return {text.begin(), text.end()}; }

// The transport is closed to the outside, so these tests read the queue through one that only writes down what it is told.
struct Event { Lane lane; char what; Bytes data; };

} // namespace

// A stand-in with the same calls as the real one. The sockets are built against it here, and only here.
namespace frontera::staff_peer {
struct Recorder { std::vector<Event> events; std::function<void(Lane, std::string_view)> on_text; bool runs = false; };
static Recorder recorder;
PeerTransport::PeerTransport(HostKeys keys, TransportPort& to, TransportObserver& observer, Payload payload, RtcOptions) : port_(to), observer_(observer), keys_(std::move(keys)), payload_(payload) {}
PeerTransport::~PeerTransport() = default;
void PeerTransport::opened(Lane lane) { recorder.events.push_back({lane, 'o', {}}); }
void PeerTransport::text(Lane lane, std::string_view message) { if (recorder.on_text) return recorder.on_text(lane, message); recorder.events.push_back({lane, 't', bytes_of(message)}); }
void PeerTransport::binary(Lane lane, View packet) { recorder.events.push_back({lane, 'b', Bytes(packet.begin(), packet.end())}); }
void PeerTransport::closed(Lane lane) { recorder.events.push_back({lane, 'c', {}}); }
void PeerTransport::tick() {}
std::optional<double> PeerTransport::next_wake() { return recorder.runs ? std::optional(port_.now().monotonic + 1'000) : std::nullopt; }
void PeerTransport::stop(std::string) { phase_ = TransportPhase::ended; }
} // namespace frontera::staff_peer

namespace {

struct Nobody final : TransportObserver {
    bool evidence(Evidence, std::string_view) override { return true; }
    bool granted(const TransportGrant&) override { return true; }
    bool painted(std::int64_t) override { return true; }
    bool input(View) override { return true; }
    void clean_up() override {}
    void ended(const TransportEnd&) override {}
};

struct Client {
    Nobody nobody;
    std::unique_ptr<PeerSockets> sockets;
    std::unique_ptr<PeerTransport> owner;

    explicit Client(bool trusted = true, bool right = true) {
        SocketOptions options;
        options.use_proxy = false;
        if (trusted) { options.test_certificate = certificate; if (!right) (*options.test_certificate)[0] ^= 1; }
        recorder.events.clear();
        sockets = std::make_unique<PeerSockets>(options);
        owner = std::make_unique<PeerTransport>(HostKeys{}, *sockets, nobody);
    }
    bool connect(Lane lane, std::string_view path = {}, std::string_view from = origin) {
        return sockets->connect(lane, {"127.0.0.1", port}, path.empty() ? std::string_view(paths[static_cast<int>(lane)]) : path, from);
    }
    // The next event, or 0 when nothing comes.
    Event next(DWORD wait = 5'000) {
        const auto until = GetTickCount64() + wait;
        while (recorder.events.empty()) {
            if (sockets->deliver(*owner)) continue;
            const auto now = GetTickCount64();
            if (now >= until || WaitForSingleObject(sockets->ready(), static_cast<DWORD>(until - now)) != WAIT_OBJECT_0) return {Lane::control, 0, {}};
        }
        auto event = std::move(recorder.events.front());
        recorder.events.erase(recorder.events.begin());
        return event;
    }
    Client& open(Lane lane = Lane::control) {
        check(connect(lane), "a lane starts to connect");
        const auto event = next();
        check(event.what == 'o' && event.lane == lane, "a lane opens");
        return *this;
    }
    bool say(std::string_view text, Lane lane = Lane::control) { return sockets->send(lane, true, bytes_of(text)); }
    bool echoes(std::string_view text, Lane lane = Lane::control) { const auto sent = say(text, lane); const auto event = next(); return sent && event.what == 't' && event.lane == lane && event.data == bytes_of(text); }
    void over() { const auto event = next(); check(event.what == 'c', "the lane is reported as closed"); check(!say("x", event.lane) && !sockets->buffered(event.lane) && next(50).what == 0, "once, and nothing works on it"); }
};

void trust() {
    for (const auto& [trusted, right] : {std::pair{false, true}, std::pair{true, false}}) {
        Client client(trusted, right);
        check(client.connect(Lane::control) && client.next(15'000).what == 'c' && client.next(50).what == 0, "a certificate nobody vouches for is refused before anything is sent");
    }
    Client wrong;
    check(wrong.connect(Lane::control, "/other") && wrong.next().what == 'c', "a refused path is closed");
    Client stranger;
    check(stranger.connect(Lane::control, {}, "https://other.example.com") && stranger.next().what == 'c', "another origin is refused by the relay's rules");
    Client nobody;
    const auto real = std::exchange(port, std::uint16_t{1});
    check(!nobody.connect(Lane::control) || nobody.next(15'000).what == 'c', "a closed door is reported");
    port = real;
}

void talking() {
    Client client;
    client.open(Lane::control);
    check(!client.connect(Lane::control), "a lane connects once");
    client.open(Lane::media);
    check(client.echoes("hello") && client.echoes("h\xC3\xA9llo \xF0\x9F\x98\x80", Lane::media), "text goes both ways on both lanes");
    for (const std::size_t size : {std::size_t{1}, std::size_t{16'383}, max_viewer_media_bytes}) {
        Bytes data(size);
        for (std::size_t at = 0; at < size; ++at) data[at] = static_cast<std::uint8_t>(at * 31);
        check(client.sockets->send(Lane::media, false, data), "a packet is sent");
        const auto event = client.next();
        check(event.what == 'b' && event.lane == Lane::media && event.data == data, "and comes back whole");
    }
    for (int at = 0; at < 1'000; ++at) check(client.say("message " + std::to_string(at)), "many messages are accepted");
    for (int at = 0; at < 1'000; ++at) check(client.next().data == bytes_of("message " + std::to_string(at)), "and arrive in order");
    check(!client.sockets->buffered(Lane::control), "then nothing waits");
    client.say("pieces 15500", Lane::media);
    const auto whole = client.next();
    check(whole.what == 'b' && whole.data == Bytes(15'500, 7), "a message in many pieces is one message");
    client.say("pieces 200000", Lane::media);
    const auto large = client.next();
    check(large.what == 'b' && large.data.size() == max_viewer_media_bytes + 1, "an oversized one is cut one byte over the limit");
    check(client.echoes("still here"), "and the other lane goes on");
}

void pressure() {
    Client client;
    client.open(Lane::media);
    client.say("pause 600", Lane::media);
    std::size_t most = 0;
    int accepted = 0;
    for (int at = 0; at < 60; ++at) { accepted += client.sockets->send(Lane::media, false, Bytes(max_host_media_bytes, 5)); most = std::max(most, client.sockets->buffered(Lane::media)); }
    check(accepted == 60 && most > max_media_buffered, "what the network has not taken yet is counted");
    const auto began = GetTickCount64();
    client.sockets->close(Lane::media);
    check(GetTickCount64() - began < 200 && !client.sockets->buffered(Lane::media) && !client.sockets->send(Lane::media, false, Bytes(5, 1)) && client.next(100).what == 0, "closing media cuts it at once, whatever was waiting");
    check(large_buffers == 1, "only the packet that Windows was sending is kept: " + std::to_string(large_buffers.load()));
    client.sockets.reset();
    const auto all_gone = [] { for (int wait = 0; wait < 400 && large_buffers; ++wait) Sleep(5); return !large_buffers; };
    check(all_gone(), "until Windows has let go of it");
    for (int round = 0; round < 40; ++round) { // Going away in the middle of sending, at different moments.
        Client other;
        other.open(Lane::media);
        if (round % 2) other.say("pause 100", Lane::media);
        for (int at = 0; at < 1 + round % 20; ++at) other.sockets->send(Lane::media, false, Bytes(max_host_media_bytes, 5));
        for (int spin = 0; spin < round * 2'000; ++spin) YieldProcessor();
        if (round % 4 < 2) other.sockets->close(Lane::media);
        other.sockets.reset();
    }
    check(all_gone(), "also after many such endings");
}

// Messages keep coming faster than they are handled. The owner still gets through at once.
void floods() {
    for (const bool early : {true, false}) {
        Client client;
        client.open();
        const HANDLE wake = CreateEventW(nullptr, FALSE, early, nullptr);
        int handled = 0;
        double signaled = 0, heard = 0;
        recorder.runs = true;
        recorder.on_text = [&](Lane, std::string_view) {
            for (const auto until = client.sockets->now().monotonic + 1; client.sockets->now().monotonic < until;) YieldProcessor();
            client.say("again");
            client.say("again");
            if (++handled == 200) { signaled = client.sockets->now().monotonic; SetEvent(wake); }
            if (handled == 2'000) client.owner->stop(); // Never heard. The check below says so.
        };
        for (int at = 0; at < 300; ++at) client.say("again");
        Sleep(200);
        run_attempt(*client.owner, *client.sockets, wake, [&] { heard = client.sockets->now().monotonic; client.owner->stop(); });
        recorder.runs = false;
        recorder.on_text = nullptr;
        CloseHandle(wake);
        check(early ? handled == 0 && heard : handled == 200 && heard && heard - signaled < 20, "a flood never holds up a Stop: after " + std::to_string(handled));
    }
}

void endings() {
    for (const auto* how : {"goodbye", "vanish"}) {
        Client client;
        client.open();
        client.say(how);
        client.over();
    }
    { // The last words on the control lane still go out.
        Client client;
        client.open();
        for (int at = 0; at < 50; ++at) client.say("word " + std::to_string(at));
        client.say("the very last word");
        client.sockets->close(Lane::control);
        check(client.sockets->flushed(2'000) && client.next(50).what == 0 && !client.say("more"), "a closed control lane sends what it had, and reports nothing");
        Client witness;
        witness.open();
        witness.say("last");
        check(witness.next().data == bytes_of("last was the very last word"), "the server got the last word");
    }
    { Client client; check(client.connect(Lane::control), "connecting"); client.sockets->close(Lane::control); check(client.sockets->flushed(500) && client.next(200).what == 0, "a lane can be closed while it connects"); }
    { Client client; check(client.connect(Lane::control) && client.connect(Lane::media), "connecting"); client.sockets.reset(); }
    { Client client; client.open().say("pause 400"); client.say("never answered"); const auto began = GetTickCount64(); client.sockets.reset(); check(GetTickCount64() - began < 300, "going away waits for nobody"); }

    DWORD before = 0, after = 0;
    for (int round = 0; round < 20; ++round) { Client client; client.open().echoes("warm"); }
    Sleep(300);
    GetProcessHandleCount(GetCurrentProcess(), &before);
    DWORD halfway = 0;
    for (auto* count : {&halfway, &after}) { // Windows' own threads come and go, so a few handles say nothing. A connection that left one open would add sixty each time.
        for (int round = 0; round < 60; ++round) {
            Client client;
            client.open(Lane::control).open(Lane::media);
            check(client.echoes("round"), "a round");
            if (round % 3 == 1) client.say("vanish");
            if (round % 3 == 2) client.sockets->close(Lane::control);
        }
        for (int wait = 0; wait < 50; ++wait) { Sleep(50); GetProcessHandleCount(GetCurrentProcess(), count); if (*count <= before + 6) break; }
    }
    check(after <= before + 15 && after <= halfway + 6, "a hundred and twenty connections leave nothing open: " + std::to_string(before) + ", " + std::to_string(halfway) + ", " + std::to_string(after));
    std::cout << "handles: " << before << " before, " << halfway << " after sixty connections, " << after << " after a hundred and twenty\n";
}

// What could not leave in time never does, and then the lane is over.
void deadlines() {
    const Bytes word = bytes_of("in time");
    {
        Client client;
        client.open();
        check(client.sockets->send(Lane::control, true, word, client.sockets->now().monotonic + 5'000) && client.next().data == bytes_of("in time"), "in time");
        check(!client.sockets->send(Lane::control, true, word, client.sockets->now().monotonic), "too late at once");
        check(client.next().what != 0 && !client.say("more"), "ends the lane");
    }
    for (const bool late : {true, false}) { // Behind packets that the network does not take for a while.
        Client client;
        client.open(Lane::media);
        client.say("pause 300", Lane::media);
        for (int at = 0; at < 600; ++at) client.sockets->send(Lane::media, false, Bytes(15'000, 5)); // Small enough to come back.
        check(client.sockets->buffered(Lane::media) > 1'000'000, "the network is busy");
        check(client.sockets->send(Lane::media, false, bytes_of("in time"), client.sockets->now().monotonic + (late ? 50 : 60'000)), "it has to wait");
        bool arrived = false, ended = false;
        std::size_t heard = 0;
        for (const auto until = GetTickCount64() + 10'000; !arrived && !ended && GetTickCount64() < until;) {
            const auto got = client.next(100);
            arrived = got.what == 'b' && got.data == bytes_of("in time");
            ended = got.what == 'c';
            heard += got.what != 0;
        }
        check(late ? ended && !arrived : arrived && !ended, (late ? "what waited too long never leaves, and the lane is over: " : "what waited and was in time arrives: ") + std::to_string(heard) + " events, " + std::to_string(client.sockets->buffered(Lane::media)) + " bytes left");
        check(client.sockets->send(Lane::media, false, Bytes(5, 1)) == !late, "as the lane itself says");
    }
}

void clocks() {
    Client client;
    const auto first = client.sockets->now();
    Sleep(30);
    const auto second = client.sockets->now();
    FILETIME time{};
    GetSystemTimeAsFileTime(&time);
    const auto wall = (static_cast<std::int64_t>(std::uint64_t{time.dwHighDateTime} << 32 | time.dwLowDateTime) - 116'444'736'000'000'000) / 10'000;
    check(second.monotonic - first.monotonic >= 25 && second.monotonic - first.monotonic < 1'000 && std::abs(second.wall - wall) < 100, "both clocks count milliseconds");
}

} // namespace

int main(int count, char** values) {
    try {
        if (count != 3 || std::string_view(values[2]).size() != 64) throw std::runtime_error("Give the port and the certificate's SHA-256");
        port = static_cast<std::uint16_t>(std::stoi(values[1]));
        for (std::size_t at = 0; at < certificate.size(); ++at) certificate[at] = static_cast<std::uint8_t>(std::stoi(std::string(values[2]).substr(at * 2, 2), nullptr, 16));
        clocks();
        deadlines();
        trust();
        talking();
        pressure();
        floods();
        endings();
        std::cout << "Frontera peer sockets (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera peer sockets (native) failed: " << error.what() << '\n';
        return 1;
    }
}
