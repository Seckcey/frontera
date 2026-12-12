#include "session_protocol.hpp"

#include <fcntl.h>
#include <io.h>

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <thread>

namespace {
using namespace frontera::managed;

constexpr std::string_view session = "AAAAAAAAAAAAAAAAAAAAAQ";
constexpr std::string_view key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE";

int checks = 0;
int failures = 0;

void expect(bool condition, std::string_view name) {
    ++checks;
    if (!condition) {
        ++failures;
        std::cerr << "FAIL " << name << '\n';
    }
}

std::string nonce(unsigned sequence) {
    constexpr auto hex = "0123456789abcdef";
    std::string value(32, '0');
    for (auto it = value.rbegin(); sequence; ++it, sequence >>= 4) *it = hex[sequence & 15];
    return value;
}

std::string line(std::string_view operation, unsigned sequence, std::string_view role) {
    auto text = std::string(operation) + " " + nonce(sequence) + " " + std::string(role);
    if (operation == "BEGIN") text += " " + std::string(session) + " " + std::string(key);
    return text + "\n";
}

bool offer(Lease& lease, const std::string& wire, std::uint64_t now) {
    const auto request = parse_request(wire);
    return request && lease.offer(*request, now);
}

bool commit(Lease& lease, const std::string& wire, std::uint64_t now) {
    return offer(lease, wire, now) && lease.acknowledge(now, now);
}

bool enter(Lease& lease, std::string_view role, std::uint64_t begun_at) {
    return lease.greeted(100, 100) && commit(lease, line("CHECK", 1, "READY"), 101)
        && commit(lease, line("BEGIN", 2, role), begun_at);
}

void syntax_tests() {
    expect(opening_frame(Opening::manual) == "FRONTERA-SESSION-1\n" && opening_frame(Opening::request) == "FRONTERA-REQUEST-1\n",
        "manual and on-demand links have distinct fixed opening frames");
    expect(canonical_token(session, 16) && canonical_token(key, 32)
        && !canonical_token(session, 32) && !canonical_token(key, 16), "fixed token widths");
    auto alias = std::string(key);
    alias.back() = 'F';
    expect(!canonical_token(alias, 32) && !canonical_token(std::string(43, 'A'), 32)
        && !canonical_token(std::string(key) + '=', 32), "canonical nonzero unpadded key");
    for (const std::string_view role : {"STAFF", "ASSIGNED"}) {
        const auto begun = line("BEGIN", 15, role);
        const auto begin = parse_request(begun);
        const auto renewal = line("RENEW", 16, role);
        const auto renew = parse_request(renewal);
        expect(begin && begin->kind == Kind::begin && begin->role == parse_role(role)
            && begin->session == session && begin->host_key == key
            && reply_to(*begin).line() == "BEGUN 0000000000000000000000000000000f\n", "exact Begin and reply");
        expect(renew && renew->kind == Kind::renew && renew->role == parse_role(role)
            && renew->session.empty() && renew->host_key.empty()
            && reply_to(*renew).line() == "RENEWED 00000000000000000000000000000010\n", "exact Renew and reply");
    }
    const auto ready = line("CHECK", 1, "READY");
    const auto check = parse_request(ready);
    expect(check && !check->role && reply_to(*check).line() == "VISIBLE 00000000000000000000000000000001\n",
        "exact Ready and reply");
    for (const auto& bad : {
        ready.substr(0, ready.size() - 1), ready + "\n", " " + ready, ready + "x",
        line("CHECK", 2, "READY "), line("CHECK", 2, "\tREADY"), line("CHECK", 2, "ready"),
        line("CHECK", 2, "STAFF https://fixture.invalid"), line("RENEW", 3, "READY"),
        line("BEGIN", 4, "ASSIGNED extra"), line("BEGIN", 4, "STAFF\r"),
        std::string("CHECK ") + std::string(32, 'A') + " READY\n",
        std::string("CHECK ") + std::string(31, '0') + " READY\n",
        std::string("CHECK ") + nonce(5) + "  STAFF\n",
        std::string("CHECK ") + nonce(5) + " STAFF\r\n",
        std::string("STOP\n"), std::string(128, 'x') + "\n",
    }) expect(!parse_request(bad), "malformed line cannot receive a reply");
    Frame fragmented;
    expect(fragmented.append(std::string_view(ready).substr(0, 11)) == Frame::State::partial
        && fragmented.append(std::string_view(ready).substr(11)) == Frame::State::complete
        && fragmented.line() == ready, "fragmented bytes assemble exactly one line");
    Frame trailing;
    Frame at_limit;
    Frame over_limit;
    Frame nul;
    expect(trailing.append(ready + ready) == Frame::State::invalid
        && trailing.append(ready) == Frame::State::invalid, "coalesced or trailing lines fail terminally");
    expect(at_limit.append(std::string(127, 'x') + '\n') == Frame::State::complete
        && over_limit.append(std::string(128, 'x')) == Frame::State::invalid, "bounded ASCII frame");
    expect(nul.append(std::string_view("xx\0", 3)) == Frame::State::invalid, "NUL is refused");
}

void lease_tests() {
    Lease unopened(0);
    expect(unopened.current(4999) && !unopened.current(5000)
        && !offer(unopened, line("CHECK", 1, "READY"), 120), "startup bound and no frames before hello");
    Lease expired(0);
    expect(expired.greeted(4600, 4600) && offer(expired, line("CHECK", 1, "READY"), 4999)
        && !expired.acknowledge(5000, 4999), "first Ready acknowledgement must finish before startup expiry");
    Lease pending(0);
    expect(pending.greeted(100, 100) && offer(pending, line("CHECK", 1, "READY"), 120)
        && !offer(pending, line("BEGIN", 2, "STAFF"), 121), "Begin cannot overtake an unacknowledged Ready");
    Lease before_ready(0);
    expect(before_ready.greeted(100, 100) && !offer(before_ready, line("BEGIN", 2, "STAFF"), 121),
        "Begin requires a successful Ready");
    Lease waiting(0);
    bool pulses = waiting.greeted(100, 100);
    for (unsigned pulse = 1; pulse <= 8; ++pulse)
        pulses = pulses && commit(waiting, line("CHECK", pulse, "READY"), pulse * 1000);
    expect(pulses && waiting.current(9000) && commit(waiting, line("BEGIN", 9, "ASSIGNED"), 9000),
        "fresh Ready acknowledgements support waiting and later Begin beyond five seconds");
    Lease lost(0);
    expect(lost.greeted(100, 100) && offer(lost, line("CHECK", 1, "READY"), 110)
        && lost.acknowledge(125, 120) && lost.current(2119) && !lost.current(2120)
        && !offer(lost, line("CHECK", 2, "READY"), 2120) && !lost.current(1000),
        "freshness comes from the UI check and a gap ends a waiting link");
    Lease stale(0);
    expect(stale.greeted(100, 100) && offer(stale, line("CHECK", 1, "READY"), 110)
        && !stale.acknowledge(112, 109), "a UI receipt predating the command cannot approve it");
    for (const auto& forbidden : {
        line("CHECK", 3, "READY"), line("CHECK", 3, "ASSIGNED"),
        line("RENEW", 3, "ASSIGNED"), line("BEGIN", 3, "STAFF"), line("RENEW", 1, "STAFF"),
    }) {
        Lease established(0);
        expect(enter(established, "STAFF", 200) && !offer(established, forbidden, 201) && !established.current(201),
            "role change, replay, or second Begin stops the link");
    }
    Lease no_renewal(0);
    bool visible = enter(no_renewal, "STAFF", 200);
    for (unsigned pulse = 1; pulse <= 30; ++pulse)
        visible = visible && commit(no_renewal, line("CHECK", 10 + pulse, "STAFF"), pulse * 1000);
    expect(visible && no_renewal.current(30'199) && !no_renewal.current(30'200)
        && !offer(no_renewal, line("RENEW", 99, "STAFF"), 30'200),
        "visibility alone cannot extend the 30-second grant");
    Lease renewed(0);
    bool fresh = enter(renewed, "ASSIGNED", 200);
    for (unsigned pulse = 1; pulse <= 29; ++pulse)
        fresh = fresh && commit(renewed, line("CHECK", 10 + pulse, "ASSIGNED"), pulse * 1000);
    expect(fresh && commit(renewed, line("RENEW", 70, "ASSIGNED"), 29'500)
        && renewed.current(30'500) && !renewed.current(31'500),
        "renewal extends the grant but visibility still expires in two seconds");
    Lease capped(0);
    bool sustained = enter(capped, "STAFF", 200);
    for (unsigned pulse = 1; pulse <= 1800; ++pulse)
        sustained = sustained && commit(capped, line(pulse % 20 == 0 ? "RENEW" : "CHECK", 10 + pulse, "STAFF"), pulse * 1000);
    expect(sustained && capped.current(1'800'199) && !capped.current(1'800'200),
        "renewals cannot exceed 30 minutes from Begin");
    Lease finite(0);
    bool bounded = finite.greeted(100, 100);
    for (unsigned pulse = 1; pulse <= max_nonces; ++pulse)
        bounded = bounded && commit(finite, line("CHECK", pulse, "READY"), 101);
    expect(bounded && !offer(finite, line("CHECK", static_cast<unsigned>(max_nonces + 1), "READY"), 101),
        "nonce history remains bounded without making old nonces reusable");
}

std::uint64_t clock_ms() {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

class FixtureDeadline {
public:
    explicit FixtureDeadline(std::uint64_t deadline) : deadline_(deadline), timer_([this] { wait(); }) {}
    ~FixtureDeadline() {
        {
            const std::lock_guard guard(mutex_);
            finished_ = true;
        }
        wake_.notify_one();
        timer_.join();
    }
    void reset(std::uint64_t deadline) {
        const std::lock_guard guard(mutex_);
        deadline_ = deadline;
        wake_.notify_one();
    }

private:
    void wait() {
        std::unique_lock lock(mutex_);
        while (!finished_) {
            const auto now = clock_ms();
            if (now >= deadline_) std::_Exit(1);
            wake_.wait_for(lock, std::chrono::milliseconds(deadline_ - now));
        }
    }

    std::mutex mutex_;
    std::condition_variable wake_;
    std::uint64_t deadline_;
    bool finished_ = false;
    std::thread timer_;
};

bool emit(std::string_view text) {
    return static_cast<bool>(std::cout.write(text.data(), static_cast<std::streamsize>(text.size())).flush());
}

int fixture_stdio(Opening opening, bool stop_on_check) {
    // Only synthetic stdin/stdout. This executable has no pipe client, capture, or device imports.
    if (_setmode(_fileno(stdin), _O_BINARY) < 0 || _setmode(_fileno(stdout), _O_BINARY) < 0) return 1;
    Lease lease(clock_ms());
    FixtureDeadline watchdog(lease.deadline());
    const auto visible = clock_ms();
    if (!emit(opening_frame(opening)) || !lease.greeted(clock_ms(), visible)) return 1;
    watchdog.reset(lease.deadline());
    bool renewed = false;
    while (lease.current(clock_ms())) {
        Frame frame;
        auto reading = Frame::State::partial;
        bool received = false;
        while (reading == Frame::State::partial) {
            const auto next = std::cin.get();
            if (next == std::istream::traits_type::eof())
                return renewed && !received && lease.current(clock_ms()) ? 0 : 1;
            const auto byte = static_cast<char>(next);
            reading = frame.append({&byte, 1});
            received = true;
        }
        if (reading != Frame::State::complete) return 1;
        const auto parsed = parse_request(frame.line());
        const auto now = clock_ms();
        if (!parsed || !lease.offer(*parsed, now)) return 1;
        if (stop_on_check && renewed && parsed->kind == Kind::check)
            return emit(stop_frame) ? 0 : 1;
        if (!emit(reply_to(*parsed).line()) || !lease.acknowledge(clock_ms(), now)) return 1;
        watchdog.reset(lease.deadline());
        renewed = renewed || parsed->kind == Kind::renew;
    }
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 1) {
        const std::string_view option(argv[1]);
        if (option != "--synthetic-session-stdio" && option != "--synthetic-request-stdio") return 2;
        const auto opening = option == "--synthetic-request-stdio" ? Opening::request : Opening::manual;
        if (argc == 2) return fixture_stdio(opening, false);
        if (argc == 3 && std::string_view(argv[2]) == "--stop-on-post-renew-check") return fixture_stdio(opening, true);
        return 2;
    }
    syntax_tests();
    lease_tests();
    if (!failures) std::cout << "Frontera managed session: " << checks << " checks passed.\n";
    return failures ? 1 : 0;
}
