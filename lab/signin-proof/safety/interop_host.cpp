// TEST ONLY. The Windows host of the browser test: the real attempt, connection, sockets and encryption, with a played Agent and
// helper that draw plain colors. server/internal/tunnel/console_browser_test.go starts it and speaks to it in lines.
// Usage: interop_host <SHA-256 of the relay's certificate>

#include "../../../native/staff_console_attempt.hpp"
#include "../../../native/staff_peer_sockets.hpp"

#include <deque>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>

using namespace frontera;
using namespace frontera::staff_peer;
using control::Op;

namespace {

constexpr std::uint32_t width = 640, height = 400;

[[noreturn]] void quit(const std::string& why) { std::cout << "failed " << why << std::endl; ExitProcess(1); }

std::uint8_t color_of(std::uint32_t screen, int channel) { return static_cast<std::uint8_t>(30 + (screen * (37 + 48 * channel)) % 200); } // Blue, green, red.

struct Agent final : control::Port {
    std::deque<control::Message> waiting, heard;
    control::Order order;
    std::optional<control::Id> known;

    void say(control::Message message) { if (!order.next(message.op)) quit("the Agent said something that it may not"); waiting.push_back(std::move(message)); }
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

struct Helper final : HelperPort {
    PeerSockets& clock;
    const std::uint32_t& front;
    std::optional<CaptureAsk> work;
    double ready = 0;
    bool stopped = false;

    Helper(PeerSockets& time, const std::uint32_t& screen) : clock(time), front(screen) {}
    bool begin(const CaptureAsk& ask) override { if (work || stopped) return false; work = ask; ready = clock.now().monotonic + 20; return true; }
    std::optional<CaptureAnswer> finished() override {
        const auto now = clock.now().monotonic;
        if (!work || (!stopped && now < ready)) return std::nullopt;
        CaptureAnswer answer{*std::exchange(work, std::nullopt), {}, now + 200, {}};
        answer.nonce.fill(static_cast<std::uint8_t>(answer.ask.number % 255 + 1));
        if (!stopped && answer.ask.context == front && answer.picture.reserve(answer.ask.width, answer.ask.height)) {
            auto pixels = answer.picture.pixels();
            for (std::size_t at = 0; at < pixels.size(); ++at) pixels[at] = at % 4 == 3 ? 255 : color_of(front, static_cast<int>(at % 4));
        }
        return answer;
    }
    void stop() override { stopped = true; }
    bool given_back() override { return !work || stopped; }
};

std::mutex reading;
std::deque<std::string> lines;

} // namespace

int main(int count, char** values) {
    std::array<std::uint8_t, 32> certificate{};
    if (count != 2 || std::strlen(values[1]) != 64 || !crypto::ready()) quit("start");
    for (std::size_t at = 0; at < 32; ++at) certificate[at] = static_cast<std::uint8_t>(std::stoi(std::string(values[1] + 2 * at, 2), nullptr, 16));
    SocketOptions options;
    options.use_proxy = false;
    options.test_certificate = certificate;
    PeerSockets sockets(options);
    Agent agent;
    std::uint32_t front = 1;
    auto attempt = std::make_unique<ConsoleAttempt>(agent, sockets, [&](const control::Message&) { return std::make_unique<Helper>(sockets, front); });

    std::thread([] { for (std::string line; std::getline(std::cin, line);) { const std::scoped_lock held(reading); lines.push_back(line); } ExitProcess(3); }).detach();

    const auto made = [](Op op) { control::Message message; message.op = op; return message; };
    auto open = made(Op::open);
    open.enrollment = 4;
    open.connection.fill(6);
    agent.say(open);

    std::uint64_t version = 0;
    double last_permit = -1e9;
    bool active = false, stopping = false;
    while (true) {
        while (attempt->transport() && sockets.deliver(*attempt->transport())) {}
        const auto now = sockets.now().monotonic;
        if (active && !stopping && now - last_permit >= 80) {
            auto permit = made(Op::permit);
            permit.permit = {++version, static_cast<std::uint64_t>(now * 1'000), static_cast<std::uint64_t>((now + 400) * 1'000), true, false,
                             {true, 2, staff_console::Lock::locked, 1, false, staff_console::Desktop::winlogon, false, front, 5, 3, width, height, staff_console::Coverage::milepost_only}};
            agent.say(permit);
            last_permit = now;
        }
        attempt->step();
        for (; !agent.heard.empty(); agent.heard.pop_front()) {
            const auto& news = agent.heard.front();
            if (news.op == Op::keys) std::cout << "keys " << attempt->transport()->exchange_key() << ' ' << attempt->transport()->signing_key() << std::endl;
            if (news.op == Op::begun) {
                auto helper = made(Op::helper);
                helper.helper = 5;
                helper.process = helper.size = 1;
                helper.section = 1;
                helper.channel = 2;
                helper.link.fill(3);
                agent.say(helper);
                active = true;
            }
            if (news.op == Op::screen && news.mapping) std::cout << "screen " << news.generation << ' ' << +color_of(front, 2) << ' ' << +color_of(front, 1) << ' ' << +color_of(front, 0) << std::endl;
            if (news.op == Op::closing) stopping = true;
            if (news.op == Op::account) {
                auto release = made(Op::release);
                release.generation = news.generation;
                release.complete = news.complete;
                agent.say(release);
                std::cout << "account " << (news.complete ? "complete" : "incomplete") << std::endl;
            }
            if (news.op == Op::ended) {
                std::cout << "ended " << (news.is_signed ? "signed " : "unsigned ") << (news.confirmed ? "confirmed " : "unconfirmed ") << news.why << std::endl;
                agent.say(made(Op::finish));
            }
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
                if (!words) quit("begin");
                agent.say(begin);
            } else if (word == "show") {
                words >> front;
            } else if (word == "stop" && !stopping) {
                stopping = true;
                auto stop = made(Op::stop);
                stop.reason = 1;
                agent.say(stop);
            }
        }
        WaitForSingleObject(sockets.ready(), 5);
    }
    sockets.flushed(1'000);
    attempt.reset();
    std::cout.flush();
    ExitProcess(0); // The reading thread still waits for a line.
}
