#include "tunnel_panel.hpp"

#include <bcrypt.h>

namespace frontera::tunnel_panel {
namespace {

using tunnel_foreground::Host;
using tunnel_foreground::Kind;
using tunnel_foreground::Launch;
using tunnel_foreground::Peer;
using tunnel_foreground::startup_ms;
using tunnel_foreground::visibility_ms;

std::string stop_nonce() {
    constexpr std::string_view digits = "0123456789abcdef";
    std::array<UCHAR, 16> bytes{};
    if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return {};
    std::string nonce;
    for (const auto byte : bytes) {
        nonce.push_back(digits[byte >> 4]);
        nonce.push_back(digits[byte & 15]);
    }
    return tunnel_foreground::nonce_valid(nonce) ? nonce : std::string{};
}

class Exchange {
public:
    Exchange(LinkSignals& ui, const Arguments& args, DWORD process, DWORD session, Time dispatched)
        : ui_(ui), args_(args), launch_(args.attempt, process, session, dispatched, dispatched + offer_ms),
          peer_{args.rendezvous, process, session, MAXDWORD, 0, 0, false, true, false, false},
          pipe_(open(args.rendezvous)), dispatched_(dispatched), offer_until_(dispatched + offer_ms) {}

    void run() {
        if (!pipe_.valid() || !current()) return;
        peer_.connected_at = ticks();
        service_ = server_peer(pipe_.get());
        if (!foreground::verify_service(service_) || !trusted() || !current()) return;
        peer_.authenticated_at = ticks();
        if (peer_.authenticated_at <= dispatched_ || !pipe_.read() || !ui_.ask(Notice::show)) return;

        // The read remains outstanding during panel inspection and writes. A peer that pipelines a
        // second request before its reply has completed loses the channel.
        while (current()) {
            const HANDLE events[]{ui_.cancellation.get(), pipe_.write_event(), pipe_.read_event(), ui_.approved.get()};
            const auto event = WaitForMultipleObjects(ARRAYSIZE(events), events, FALSE, remaining(ui_.deadline.load()));
            if (!current()) break;
            switch (event) {
                case WAIT_OBJECT_0 + 1: if (written()) continue; break;
                case WAIT_OBJECT_0 + 2: if (read()) continue; break;
                case WAIT_OBJECT_0 + 3: if (observed()) continue; break;
                default: break;
            }
            break;
        }
        if (ui_.stopped()) stop();
    }

private:
    enum class Stage { showing, reading, observing, writing };

    static HANDLE open(std::string_view rendezvous) {
        std::wstring path(pipe_prefix);
        path.append(rendezvous.begin(), rendezvous.end());
        // Individual rights avoid FILE_CREATE_PIPE_INSTANCE, which aliases FILE_APPEND_DATA.
        constexpr DWORD access = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
        return CreateFileW(path.c_str(), access, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    }

    bool current(Time at = ticks()) const { return !ui_.stopped() && at < ui_.deadline.load(); }

    bool trusted() {
        peer_.console_session = WTSGetActiveConsoleSessionId();
        peer_.trusted = peer_.console_session == peer_.session && same_service(service_, server_peer(pipe_.get()));
        return peer_.trusted;
    }

    bool read() {
        const auto arrived = ticks();
        const auto bytes = pipe_.finish_read();
        if (!bytes || stage_ != Stage::reading) return false;
        const auto state = line_.append(*bytes);
        if (state == Line::State::invalid || !pipe_.read()) return false;
        if (state == Line::State::partial) return true;

        const auto frame = tunnel_foreground::decode(line_.wire());
        if (!frame || !trusted() || !current() ||
            (frame->kind != Kind::hello && frame->kind != Kind::check && frame->kind != Kind::prepare)) return false;
        // This host has no BEGIN path, so no remote clock or media credentials are used.
        reply_ = host_->receive(line_.wire(), peer_, arrived, 0);
        if (reply_.empty()) return false;
        request_ = frame->kind;
        nonce_ = frame->nonce;
        line_.clear();
        ui_.deadline = std::min(ui_.deadline.load(), arrived + visibility_ms);
        stage_ = Stage::observing;
        return ui_.ask(Notice::verify);
    }

    bool observed() {
        const auto observed_at = ui_.observed.load();
        const auto now = ticks();
        if (!ResetEvent(ui_.approved.get()) || !observed_at || observed_at > now || !current() || !trusted()) return false;
        peer_.visible = peer_.stop_visible = true;
        visible_at_ = observed_at;
        if (stage_ == Stage::showing) {
            host_ = Host::bind(launch_, peer_, now);
            if (!host_) return false;
            reply_ = "FRONTERA-PANEL-2 VISIBLE " + args_.attempt + " " + args_.rendezvous + "\n";
        } else if (stage_ != Stage::observing || !host_->observe(peer_, now)) {
            return false;
        }
        stage_ = Stage::writing;
        return current() && pipe_.write(reply_);
    }

    bool written() {
        if (stage_ != Stage::writing || !pipe_.finish_write() || !trusted()) return false;
        const auto now = ticks();
        if (!current(now)) return false;
        if (request_) {
            const auto visible = *request_ == Kind::check ? std::optional(visible_at_) : std::nullopt;
            if (!host_->commit_reply(nonce_, peer_, now, visible)) return false;
            if (visible) ui_.deadline = std::min(offer_until_, *visible + visibility_ms);
            if (*request_ == Kind::prepare) {
                // Give the service a bounded pending interval, then end the pre-media attempt.
                offer_until_ = std::min(offer_until_, now + visibility_ms);
                ui_.deadline = std::min(ui_.deadline.load(), offer_until_);
            }
        }
        request_.reset();
        nonce_.clear();
        reply_.clear();
        stage_ = Stage::reading;
        return true;
    }

    void stop() {
        const auto deadline = ui_.stopped_at.load() + visibility_ms;
        if (!host_ || !trusted() || !remaining(deadline) || !pipe_.end_write(deadline)) return;
        const auto nonce = stop_nonce();
        if (nonce.empty() || nonce == args_.attempt || nonce == args_.rendezvous) return;
        const auto wire = host_->local_stop(nonce, peer_, ticks());
        if (wire.empty() || !remaining(deadline) || !pipe_.write(wire)) return;
        if (WaitForSingleObject(pipe_.write_event(), remaining(deadline)) != WAIT_OBJECT_0 ||
            !pipe_.finish_write() || !remaining(deadline)) return;

        // One request may have crossed the local Stop. Consume it without replying, then require
        // the matching STOP_ACK. Neither event contributes to a signed terminal receipt.
        bool skipped = false;
        while (remaining(deadline)) {
            if (!pipe_.read_pending() && !pipe_.read()) return;
            if (WaitForSingleObject(pipe_.read_event(), remaining(deadline)) != WAIT_OBJECT_0 || !remaining(deadline)) return;
            const auto bytes = pipe_.finish_read();
            if (!bytes) return;
            auto chunk = *bytes;
            while (!chunk.empty()) {
                const auto state = line_.next(chunk);
                if (state == Line::State::invalid) return;
                if (state == Line::State::partial) break;
                const auto frame = tunnel_foreground::decode(line_.wire());
                if (!frame || !trusted()) return;
                const auto now = ticks();
                if (now >= deadline) return;
                if (frame->kind == Kind::stop_ack) {
                    if (chunk.empty()) host_->accept_stop_ack(line_.wire(), peer_, now);
                    return;
                }
                if (skipped || (frame->kind != Kind::hello && frame->kind != Kind::check && frame->kind != Kind::prepare)) return;
                line_.clear();
                skipped = true;
            }
        }
    }

    LinkSignals& ui_;
    const Arguments& args_;
    Launch launch_;
    Peer peer_;
    Pipe pipe_;
    foreground::PipePeer service_;
    const Time dispatched_;
    Time offer_until_, visible_at_ = 0;
    Stage stage_ = Stage::showing;
    Line line_;
    std::unique_ptr<Host> host_;
    std::optional<Kind> request_;
    std::string nonce_, reply_;
};

} // namespace

void run_link(std::shared_ptr<LinkSignals> signals, const Arguments& args, DWORD process, DWORD session, Time dispatched) {
    try {
        Exchange connection(*signals, args, process, session, dispatched);
        connection.run();
    } catch (...) {
        // The pipe and any outstanding I/O are closed before the UI leaves.
    }
    SetEvent(signals->done.get());
}

} // namespace frontera::tunnel_panel
