// Tests for FPC1: the shared cases, which record may follow which, and the peer's end of a real local pipe.
// Usage: control_tests <control_vectors.txt>

#include "../../../native/staff_peer_control_pipe.hpp"

#include <atomic>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>

using namespace frontera;
using namespace frontera::staff_peer;
using control::Op;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) { // Another thread may be in the middle of something, so this ends the whole test at once.
        std::cerr << "Frontera peer control (native) failed: " << what << std::endl;
        std::_Exit(1);
    }
    ++checks;
}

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

// The fields by name, so that two fields that were swapped in both directions still show.
std::string describe(const control::Message& m) {
    std::ostringstream out;
    auto put = [&, first = true](const char* name, const auto& value) mutable { out << (std::exchange(first, false) ? "" : ",") << name << '=' << value; };
    switch (m.op) {
    case Op::open: put("enrollment", m.enrollment); put("connection", hex(m.connection)); break;
    case Op::begin:
        put("run", hex(m.run)); put("begin", hex(m.begin)); put("session", m.session); put("binding", m.binding); put("authority", m.authority); put("hard", m.hard_expiry);
        put("viewer", m.viewer_origin); put("socket", m.socket_target); put("control", m.control_ticket); put("media", m.media_ticket); break;
    case Op::permit: {
        const auto& p = m.permit;
        const auto& s = p.seen;
        put("version", p.version); put("seen", p.seen_at); put("until", p.until); put("view", p.view); put("control", p.control); put("console", s.console); put("session", s.session);
        put("lock", static_cast<int>(s.lock)); put("logon", s.logon); put("prelogon", s.prelogon); put("desktop", static_cast<int>(s.desktop)); put("uac", s.uac); put("context", s.context);
        put("helper", s.helper); put("layout", s.layout); put("width", s.width); put("height", s.height); put("coverage", static_cast<int>(s.coverage)); break;
    }
    case Op::revoke: put("version", m.version); break;
    case Op::helper: put("helper", m.helper); put("process", m.process); put("section", m.section); put("size", m.size); put("channel", m.channel); put("link", hex(m.link)); break;
    case Op::helper_gone: put("helper", m.helper); put("planned", m.planned); break;
    case Op::stop: put("reason", static_cast<int>(m.reason)); break;
    case Op::keys: put("exchange", hex(m.exchange_key)); put("signing", hex(m.signing_key)); break;
    case Op::begun: put("begin", hex(m.begin)); break;
    case Op::evidence: put("kind", static_cast<int>(m.kind)); put("envelope", m.envelope); break;
    case Op::closing: put("until", m.until); put("trigger", m.trigger); put("summary", hex({reinterpret_cast<const std::uint8_t*>(m.summary.data()), m.summary.size()})); break;
    case Op::granted: put("sequence", m.sequence); put("until", m.until); put("wall", m.wall); put("envelope", m.envelope); put("other", m.other); break;
    case Op::screen: put("version", m.version); put("generation", m.generation); put("mapping", m.mapping); break;
    case Op::account:
    case Op::release: put("generation", m.generation); put("complete", m.complete); break;
    case Op::settled: put("generation", m.generation); put("kinds", static_cast<int>(m.kinds)); put("complete", m.complete); break;
    case Op::ended: put("expired", m.expired); put("signed", m.is_signed); put("confirmed", m.confirmed); put("wall", m.wall); put("why", m.why); break;
    default: return "-";
    }
    return out.str();
}

LaunchId launch{};
control::Id attempt{};

void shared(const char* path) {
    std::ifstream file(path);
    int good = 0, bad = 0, orders = 0;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::istringstream words(line);
        std::string kind, name, op, sequence, result, data, fields;
        words >> kind >> name;
        if (kind == "launch") { const auto bytes = unhex(name); std::copy(bytes.begin(), bytes.end(), launch.begin()); continue; }
        if (kind == "attempt") { const auto bytes = unhex(name); std::copy(bytes.begin(), bytes.end(), attempt.begin()); continue; }
        if (kind == "order") {
            words >> result >> data;
            std::vector<int> ops;
            std::istringstream list(data);
            for (std::string part; std::getline(list, part, ',');) ops.push_back(std::stoi(part));
            control::Order order;
            for (std::size_t at = 0; at < ops.size(); ++at) check(order.next(static_cast<Op>(ops[at])) == (result == "ok" || at + 1 < ops.size()), name + " at " + std::to_string(at));
            ++orders;
            continue;
        }
        words >> op >> sequence >> result >> data >> fields;
        const auto bytes = unhex(data);
        const auto number = static_cast<std::uint32_t>(std::stoul(sequence));
        const auto read = control::decode(bytes, launch, attempt, number);
        check(read.has_value() == (result == "ok"), name + " should be " + result);
        if (!read) { ++bad; continue; }
        check(describe(*read) == fields && static_cast<int>(read->op) == std::stoi(op), name + " has the agreed fields, not " + describe(*read));
        const auto again = control::encode(*read, launch, attempt, number);
        check(again && *again == bytes, name + " is written the same way");
        ++good;
    }
    check(good >= 27 && bad >= 78 && orders >= 30, "the shared cases were read");
}

// The Agent's end, played by the test.
struct Agent {
    HANDLE pipe = nullptr;
    HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::uint32_t sent = 0, received = 0;

    ~Agent() { if (pipe) CloseHandle(pipe); CloseHandle(never); }
    bool write(std::span<const std::uint8_t> bytes, DWORD limit = 5'000) { auto copy = std::vector(bytes.begin(), bytes.end()); return transfer(pipe, never, GetTickCount64() + limit, copy.data(), copy.size(), false) == PeerFailure::none; }
    bool say(const control::Message& message, DWORD limit = 5'000) { const auto bytes = control::encode(message, launch, attempt, ++sent); return bytes && write(*bytes, limit); }
    std::optional<control::Message> hear(DWORD limit = 5'000) {
        std::vector<std::uint8_t> bytes(8);
        if (transfer(pipe, never, GetTickCount64() + limit, bytes.data(), 8, true) != PeerFailure::none) return std::nullopt;
        const auto size = control::record_size(std::span(bytes).first<8>());
        if (!size) return std::nullopt;
        bytes.resize(size);
        if (transfer(pipe, never, GetTickCount64() + limit, bytes.data() + 8, size - 8, true) != PeerFailure::none) return std::nullopt;
        return control::decode(bytes, launch, attempt, ++received);
    }
};

control::Message message(Op op) {
    control::Message made;
    made.op = op;
    made.enrollment = 5;
    made.connection.fill(1);
    made.run.fill(2);
    made.begin.fill(3);
    made.session = made.binding = made.authority = made.control_ticket = "t";
    made.media_ticket = "m";
    made.viewer_origin = "https://viewer.example.com";
    made.socket_target = "wss://relay.example.net";
    made.hard_expiry = 1'800'000'000'000;
    made.permit.version = made.version = 1;
    made.reason = 1;
    made.exchange_key.fill(4);
    made.signing_key.fill(5);
    made.kind = 1;
    made.envelope = "a";
    made.other = "b";
    made.sequence = made.wall = made.generation = made.kinds = 1;
    made.until = made.permit.seen_at = made.permit.until = 1;
    made.why = "stopped";
    made.trigger = "local_stop";
    made.summary = "origin=peer code=1";
    return made;
}

struct Pair {
    Agent agent;
    HANDLE peer = nullptr;
    std::unique_ptr<control::ControlPipe> link;

    Pair() {
        static std::atomic<int> number{0};
        const auto name = L"\\\\.\\pipe\\8West.Frontera.ControlTests." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(++number);
        agent.pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS, 1, 4'096, 4'096, 0, nullptr);
        peer = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (agent.pipe == INVALID_HANDLE_VALUE || peer == INVALID_HANDLE_VALUE) throw std::runtime_error("A test pipe could not be made");
        link = std::make_unique<control::ControlPipe>(peer, launch);
    }
    ~Pair() { link.reset(); if (peer) CloseHandle(peer); }
    std::optional<control::Message> next(DWORD limit = 5'000) { return WaitForSingleObject(link->ready(), limit) == WAIT_OBJECT_0 ? link->next() : std::nullopt; }
    Pair& opened() {
        check(agent.say(message(Op::open)), "the Agent opens");
        const auto open = next();
        check(open && open->op == Op::open && link->attempt() == attempt, "the peer learns its attempt");
        check(link->send(message(Op::keys)), "and answers with its keys");
        const auto keys = agent.hear();
        check(keys && keys->op == Op::keys, "which arrive");
        return *this;
    }
    Pair& begun() {
        opened();
        check(agent.say(message(Op::begin)) && next()->op == Op::begin && link->send(message(Op::begun)) && agent.hear()->op == Op::begun, "the attempt begins");
        return *this;
    }
};

void conversation() {
    {
        Pair early;
        check(!early.link->send(message(Op::keys)) && !early.link->failed(), "nothing is said before the Agent has opened");
    }
    Pair pair;
    pair.opened();
    check(!pair.link->send(message(Op::begun)) && !pair.link->send(message(Op::permit)) && !pair.link->failed(), "what may not be said is refused and harms nothing");
    check(pair.agent.say(message(Op::begin)) && pair.next()->op == Op::begin && pair.link->send(message(Op::begun)) && pair.agent.hear()->op == Op::begun, "the attempt begins");
    check(WaitForSingleObject(pair.link->ready(), 0) == WAIT_TIMEOUT && !pair.link->next(), "then nothing waits");

    // Both sides talk at once, and every record arrives whole and in order.
    std::atomic<int> heard{0};
    std::thread listening([&] { for (; heard < 2'000; ++heard) { const auto got = pair.agent.hear(); if (!got || got->op != Op::granted || got->sequence != static_cast<std::uint64_t>(heard + 1)) return; } });
    // Bound both producers, even when the idle-priority consumer loses its time slice.
    std::atomic<std::uint64_t> taken{0};
    std::uint64_t said = 0;
    const auto until = GetTickCount64() + 30'000;
    std::thread talking([&] {
        for (std::uint64_t at = 1; at <= 2'000; ++at) {
            while (at > taken.load() + 100) {
                if (pair.link->failed() || GetTickCount64() >= until) return;
                Sleep(1);
            }
            auto permit = message(Op::permit);
            permit.permit.version = at;
            if (!pair.agent.say(permit)) return;
        }
    });
    while ((taken < 2'000 || said < 2'000) && GetTickCount64() < until && !pair.link->failed()) {
        if (said < 2'000 && said < static_cast<std::uint64_t>(heard) + 100) { auto grant = message(Op::granted); grant.sequence = ++said; grant.envelope.assign(900, 'e'); if (!pair.link->send(grant)) break; }
        if (const auto got = pair.link->next()) { if (got->op != Op::permit || got->permit.version != ++taken) break; }
    }
    talking.join();
    listening.join();
    check(taken == 2'000 && said == 2'000 && heard == 2'000, "two thousand records cross in each direction");

    // Finish is the last record. What comes right behind it belongs to somebody else and stays in the pipe.
    const auto finish = control::encode(message(Op::finish), launch, attempt, ++pair.agent.sent);
    auto both = *finish;
    const std::string_view after = "FPL1 comes next";
    both.insert(both.end(), after.begin(), after.end());
    check(pair.agent.write(both) && pair.next()->op == Op::finish, "the Agent has finished");
    check(!pair.link->finished(0) && pair.link->send(message(Op::settled)) && pair.link->send(message(Op::finished)) && !pair.link->send(message(Op::settled)), "so does the peer, once");
    check(pair.agent.hear()->op == Op::settled && pair.agent.hear()->op == Op::finished && pair.link->finished(2'000), "everything has left");
    pair.link.reset();
    std::vector<std::uint8_t> rest(after.size());
    check(transfer(pair.peer, pair.agent.never, GetTickCount64() + 1'000, rest.data(), rest.size(), true) == PeerFailure::none && std::equal(rest.begin(), rest.end(), after.begin()), "and what follows was not touched");
}

void faults() {
    const auto ends = [](const char* what, const std::function<void(Pair&)>& act) {
        Pair pair;
        pair.begun();
        act(pair);
        for (const auto until = GetTickCount64() + 5'000; !pair.link->failed() && GetTickCount64() < until;) Sleep(1);
        check(pair.link->failed() && WaitForSingleObject(pair.link->ready(), 0) == WAIT_OBJECT_0 && !pair.link->send(message(Op::granted)) && !pair.link->finished(0), std::string(what) + " ends the link");
        pair.link->next();
        check(WaitForSingleObject(pair.link->ready(), 0) == WAIT_OBJECT_0, "and it stays told");
    };
    const auto raw = [](Op op, const control::Id& about, std::uint32_t sequence) { return *control::encode(message(op), launch, about, sequence); };
    auto other = attempt;
    other[0] ^= 1;
    ends("another attempt", [&](Pair& pair) { pair.agent.write(raw(Op::permit, other, 3)); });
    ends("a repeated record", [&](Pair& pair) { pair.agent.write(raw(Op::permit, attempt, 2)); });
    ends("a skipped record", [&](Pair& pair) { pair.agent.write(raw(Op::permit, attempt, 4)); });
    ends("a second open", [&](Pair& pair) { pair.agent.write(raw(Op::open, attempt, 3)); });
    ends("a record of the peer's own kind", [&](Pair& pair) { pair.agent.write(raw(Op::granted, attempt, 3)); });
    ends("noise", [&](Pair& pair) { pair.agent.write(std::vector<std::uint8_t>(100, 'x')); });
    ends("a closed pipe", [&](Pair& pair) { CloseHandle(std::exchange(pair.agent.pipe, nullptr)); });
    ends("a flood that nobody takes", [&](Pair& pair) { for (int at = 0; at < 400 && pair.agent.say(message(Op::permit), 300); ++at) {} });

    { // Windows stops the service. For the attempt that is the same as an Agent that has gone.
        Pair pair;
        pair.begun();
        check(pair.agent.say(message(Op::permit)) && WaitForSingleObject(pair.link->ready(), 5'000) == WAIT_OBJECT_0, "something still waits");
        std::thread([&] { pair.link->end(); }).join();
        check(pair.link->failed() && !pair.link->send(message(Op::granted)) && !pair.link->finished(0), "nothing more is said");
        check(pair.next()->op == Op::permit && !pair.next() && WaitForSingleObject(pair.link->ready(), 0) == WAIT_OBJECT_0, "and the owner of the attempt hears it at once");
    }
    { // The Agent has stopped reading. The attempt is not held up, and nothing is lost in silence.
        Pair pair;
        pair.begun();
        auto grant = message(Op::granted);
        grant.envelope.assign(2'000, 'e');
        const auto began = GetTickCount64();
        int accepted = 0;
        while (pair.link->send(grant)) ++accepted;
        check(GetTickCount64() - began < 500 && accepted >= 256 && accepted < 300 && pair.link->failed(), "an Agent that does not read ends the link without holding anybody up");
    }
    for (const bool writing : {false, true}) { // Ended in the middle of a read or a write that never completes.
        Pair pair;
        pair.begun();
        if (writing) { auto grant = message(Op::granted); grant.envelope.assign(2'000, 'e'); for (int at = 0; at < 20; ++at) pair.link->send(grant); }
        Sleep(20);
        const auto began = GetTickCount64();
        pair.link.reset();
        check(GetTickCount64() - began < 500, "ending it waits for nobody");
    }
}

// FPC1 inside a whole FPL1 link.
void lent() {
    for (const bool good : {true, false}) {
        Agent agent;
        const auto name = L"\\\\.\\pipe\\8West.Frontera.ControlTests.Lent." + std::to_wstring(GetCurrentProcessId()) + (good ? L".a" : L".b");
        agent.pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS, 1, 4'096, 4'096, 0, nullptr);
        PeerOptions options;
        options.pipe = name;
        options.launch = launch;
        options.verify_owner = [](HANDLE) { return true; };
        int released = 0;
        options.release = [&] { ++released; return true; };
        options.during = [&](HANDLE pipe) {
            control::ControlPipe link(pipe, launch);
            while (WaitForSingleObject(link.ready(), 5'000) == WAIT_OBJECT_0) {
                const auto got = link.next();
                if (!got) return false;
                if (got->op == Op::open) link.send(message(Op::keys));
                if (got->op == Op::finish) return link.send(message(Op::finished)) && link.finished(1'000);
            }
            return false;
        };
        PeerResult result;
        std::thread peer([&] { result = run_peer(options); });
        OVERLAPPED connecting{};
        connecting.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        const bool there = ConnectNamedPipe(agent.pipe, &connecting) || GetLastError() == ERROR_PIPE_CONNECTED || (GetLastError() == ERROR_IO_PENDING && WaitForSingleObject(connecting.hEvent, 5'000) == WAIT_OBJECT_0);
        CloseHandle(connecting.hEvent);
        check(there, "the peer connects");
        Challenge challenge{};
        challenge.fill(7);
        Record record{};
        const auto limit = [] { return GetTickCount64() + 5'000; };
        check(agent.write(encode(PeerOp::challenge, launch, challenge)) && transfer(agent.pipe, agent.never, limit(), record.data(), record.size(), true) == PeerFailure::none && decode(record, PeerOp::ready, launch, challenge), "Ready");
        check(agent.say(message(Op::open)) && agent.hear()->op == Op::keys, "FPC1 runs in between");
        if (good) {
            check(agent.say(message(Op::finish)) && agent.hear()->op == Op::finished, "and finishes");
            check(agent.write(encode(PeerOp::close, launch, challenge)) && transfer(agent.pipe, agent.never, limit(), record.data(), record.size(), true) == PeerFailure::none && decode(record, PeerOp::drained, launch, challenge), "then Close and Drained as before");
        } else agent.write(encode(PeerOp::close, launch, challenge)); // Close without Finish.
        peer.join();
        check(released == 1 && result.authenticated && result.drained == good && result.phase == (good ? PeerPhase::closed : PeerPhase::failed) && (good || result.failure == PeerFailure::protocol), "everything is given back, and Drained only follows Finished");
    }
}

} // namespace

int main(int count, char** values) {
    try {
        if (count != 2) throw std::runtime_error("Give the shared cases");
        shared(values[1]);
        conversation();
        faults();
        lent();
        std::cout << "Frontera peer control (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera peer control (native) failed: " << error.what() << '\n';
        return 1;
    }
}
