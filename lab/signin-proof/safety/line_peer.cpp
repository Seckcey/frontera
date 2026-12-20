// TEST ONLY. Linux has no WinHTTP, console helper or WIC. Use the portable
// product transport, signatures and line watch with a simulated JPEG producer
// and an ordinal sink. This does not qualify Windows delivery or local Stop.
#include "line_sockets.hpp"
#include "../../../native/staff_console_action.hpp"
#include <cstdlib>
#include <mutex>
#include <thread>

using namespace frontera;
using namespace frontera::staff_peer;
namespace fc = frontera::staff_console;

namespace {
using Time = fc::Time;
Time mono() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

[[noreturn]] void fail() {
    std::cout << "failed lab stand-in" << std::endl;
    std::_Exit(1);
}

struct Sink final : TransportObserver {
    fc::LineWatch watch;
    fc::FrameId frame{};
    Time acquired = 0, acked = 0, pending = 0;
    bool cleanup = false, finished = false;
    bool evidence(Evidence, std::string_view) override { return true; }
    bool granted(const TransportGrant&) override { return true; }
    bool painted(std::int64_t) override { return false; }
    bool input(View) override { return false; }
    void clean_up() override { cleanup = true; }
    void ended(const TransportEnd& end) override {
        std::cout << "ended " << (end.signed_end ? "signed " : "unsigned ")
                  << (end.confirmed ? "confirmed " : "unconfirmed ") << end.reason << std::endl;
        finished = true;
    }
    bool console(const fc::Message& m, View bytes) override {
        const auto now = mono();
        if (m.op == fc::Op::ack) {
            watch.acknowledged(now, true);
            frame = m.frame;
            acquired = pending;
            acked = now;
        }
        if (m.op != fc::Op::input) return true;
        const auto proof = fc::read_proof(bytes);
        const auto key = fc::read_action(m.body);
        if (!proof || !key) return false;
        if (key->down && key->character && !watch.suspended() && m.frame == frame &&
            now - acquired < 1000 + proof->painted_ms && now - acked < 4000) {
            std::cout << "key " << static_cast<unsigned>(key->character) - line_desktop::first_key
                      << ' ' << line_desktop::now() << " 0" << std::endl;
        }
        return true;
    }
};
} // namespace

int main() {
    if (!crypto::ready()) fail();
    auto keys = HostKeys::make();
    if (!keys) fail();
    LineSockets sockets;
    sockets.monotonic = [] { return static_cast<double>(mono()); };
    Sink sink;
    PeerTransport peer(std::move(*keys), sockets, sink, Payload::console);
    std::cout << "keys " << peer.exchange_key() << ' ' << peer.signing_key() << std::endl;
    std::mutex lock;
    std::deque<std::string> lines;
    std::thread([&] {
        for (std::string line; std::getline(std::cin, line);) {
            const std::scoped_lock guard(lock);
            lines.push_back(std::move(line));
        }
        std::_Exit(2);
    }).detach();
    bool announced = false, paused = false, drawing = false;
    std::int64_t start = 0;
    Time last = -1000, asked = 0;
    unsigned cycle = 0, tick = 0;
    fc::Stamp stamp{1,1};
    while (!sink.finished) {
        std::deque<std::string> incoming;
        { const std::scoped_lock guard(lock); lines.swap(incoming); }
        for (const auto& line : incoming) {
            std::istringstream words(line);
            std::string op;
            words >> op;
            if (op == "begin") {
                TransportBootstrap boot;
                auto& s = boot.scope;
                s.host_origin = fixed_host_origin;
                words >> s.session >> s.binding >> s.authority_key >> s.hard_expiry >> s.viewer_origin
                      >> s.socket_target >> boot.control_ticket >> boot.media_ticket;
                if (!words || !peer.start(s, boot)) fail();
            } else if (op == "line") {
                words >> start >> cycle;
            } else if (op == "socket") {
                if (!sockets.receive(peer, words)) fail();
            } else if (op == "picture") {
                std::string encoded;
                words >> encoded;
                const auto jpeg = from_base64url_up_to(encoded, 245760);
                if (!jpeg || !drawing) fail();
                drawing = false;
                std::array<std::uint8_t,16> nonce{};
                crypto::random(nonce);
                if (peer.picture_room() >= jpeg->size() &&
                    peer.send_console_picture(stamp, *jpeg, nonce, static_cast<double>(asked+200), [](const auto&) {return true;})) {
                    sink.pending = asked;
                    sink.watch.published(mono(), asked);
                    last = asked;
                }
            } else fail();
        }
        peer.tick();
        if (sink.cleanup) {
            sink.cleanup = false;
            std::cout << "account complete" << std::endl;
            peer.cleaned_up(true);
        }
        const auto now = mono();
        if (peer.phase() == TransportPhase::active) {
            sink.watch.renewed(static_cast<Time>(peer.peer_renewed_at()));
            if (!announced && peer.record_room()) {
                fc::Message screen;
                screen.op = fc::Op::screen;
                screen.generation = screen.mapping = 1;
                screen.kind = fc::ScreenKind::ordinary;
                screen.width = line_desktop::width;
                screen.height = line_desktop::height;
                screen.coverage = fc::Coverage::local_verified;
                screen.control = true;
                if (!peer.send_switch(1) || !peer.send_screen(screen)) fail();
                sink.watch.announced(now);
                announced = true;
            }
            sink.watch.suspend(now);
            if (paused != sink.watch.suspended()) {
                paused = !paused;
                if (!peer.send_paused(paused)) fail();
                std::cout << "pause " << line_desktop::now() << ' ' << paused << std::endl;
            }
            const auto next = line_desktop::tick(start, cycle);
            if (announced && !drawing && peer.picture_room() && now-last >= 100 &&
                (tick != next || now-last >= fc::timing::refresh_ms || sink.watch.hurries())) {
                asked = now;
                tick = next;
                drawing = true;
                std::cout << "picture " << tick << std::endl;
            }
        }
        if (incoming.empty()) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    std::cout << "finished" << std::endl;
    std::_Exit(0);
}
