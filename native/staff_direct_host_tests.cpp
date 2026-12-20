// Synthetic authority, answerer, two independently scheduled mandatory lanes and
// an in-memory RTC proposal. No devices, system clock, resolver or desktop.
#include "staff_peer_transport.hpp"
#include "staff_rtc_lifetime.hpp"
#include <future>
#include "staff_rtc_played.hpp"
#include "secure_console_input.hpp"
#include <atomic>
#include <sodium.h>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace {
using namespace frontera::staff_peer;
namespace d = frontera::direct;
namespace c = frontera::staff_console;
using d::Op;
using d::Role;
using d::Record;
int checks{}, stops{}, sessions{}, pieces{}, races{}, grants{};
void require(bool ok, int at) {
    ++checks;
    if (!ok) throw std::runtime_error("check failed at " + std::to_string(at));
}
#define CHECK(test) require(static_cast<bool>(test), __LINE__)
Bytes bytes(std::string_view s) { return {s.begin(),s.end()}; }
std::string text(View s) { return {s.begin(),s.end()}; }
std::string token(int n, unsigned count = 32) { return to_base64url(Bytes(count, static_cast<std::uint8_t>(n))); }
std::string address(int i) { return std::to_string(100) + "." + std::to_string(i==1 ? 64 : 126) + ".0." + std::to_string(i); }
RtcProfile profile_for_test() {
    const auto h = crypto::sha256(bytes("FC03|" + address(1) + "|" + address(2)));
    char out[65]{};
    sodium_bin2hex(out, sizeof(out), h.data(), h.size());
    return {address(1), 32, out, 7};
}
std::string candidate(int i) { return "candidate:1 1 UDP 123 " + address(i) + " 52123 typ host"; }
Bytes sdp(bool offer) {
    std::string body = "v=0\r\no=- 2 2 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=msid-semantic:WMS *\r\n"
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\na=sctp-port:5000\r\n"
        "a=ice-options:trickle\r\na=setup:";
    body += offer ? "actpass\r\na=ice-ufrag:aaaa\r\na=ice-pwd:" : "active\r\na=ice-ufrag:bbbb\r\na=ice-pwd:";
    body += std::string(24, offer ? 'a' : 'b') + "\r\na=fingerprint:sha-256 ";
    for (int i=0; i<32; ++i) body += std::string(i ? ":" : "") + (offer ? "11" : "22");
    return bytes(body + "\r\n");
}
PlayedRtc* rtc{};
unsigned trials{};
std::unique_ptr<RtcPort> create() {
    auto port = std::make_unique<PlayedRtc>();
    port->expected = sdp(false);
    ++trials;
    rtc = port.get();
    return port;
}

struct Pair final : TransportPort, TransportObserver {
    Clock at{100, 1797264000000LL};
    std::deque<Bytes> media, receipts;
    std::string last;
    bool release = true, permitted = true;
    int granted_count{}, cleared_count{}, freezes{}, cleanup{}, closes{};
    std::vector<int> applied;
    HostKeys authority = std::move(HostKeys::make().value()), viewer = std::move(HostKeys::make().value());
    HostKeys keys = std::move(HostKeys::make().value());
    crypto::Key host = keys.exchange.open, signing = keys.signing.open;
    crypto::Secret<32> incoming, outgoing, pictures;
    PeerTransport h;
    static RtcProfile resolve(const std::string& pin) {
        auto profile = profile_for_test();
        profile.pair_pin = pin;
        return profile;
    }
    explicit Pair(Payload mode = Payload::console_v3) : h(std::move(keys), *this, *this, mode, {{},create,resolve}) {}
    RecordSender sender;
    RecordReceiver receiver;
    crypto::Digest digest{};
    std::uint64_t index{};
    std::uint32_t epoch = 1, pause{};
    int local = 1, remote = 1;
    Clock now() override { return at; }
    void advance(int n) { at.monotonic += n; at.wall += n; }
    bool connect(Lane, const SocketAddress&, std::string_view, std::string_view) override { return true; }
    bool send(Lane lane, bool is_text, Bytes data, double until) override {
        CHECK(until > at.monotonic);
        if (is_text) last = text(data);
        else (lane == Lane::media ? media : receipts).push_back(std::move(data));
        return true;
    }
    std::size_t buffered(Lane) override { return 0; }
    void close(Lane) override { ++closes; }
    std::array<std::string,3> evidence_text;
    bool evidence(Evidence kind, std::string_view value) override {
        auto& row = evidence_text.at(static_cast<unsigned>(kind));
        CHECK(row.empty());
        row.assign(value);
        return true;
    }
    bool granted(const TransportGrant& g) override {
        CHECK(g.sequence == ++granted_count && g.monotonic_cutoff > at.monotonic);
        ++grants;
        return true;
    }
    bool painted(std::int64_t) override { return false; }
    bool input(View) override { return false; }
    bool console(const c::Message& m, View) override {
        const int id = static_cast<int>(c::detail::sequence_of(m.frame));
        if (m.op == c::Op::ack) applied.push_back(id);
        if (m.op == c::Op::input && h.input_cutoff() > at.monotonic) applied.push_back(-id);
        return true;
    }
    bool released() override { return release; }
    bool resumable() override { return permitted; }
    bool cleared(std::uint32_t) override { ++cleared_count; return true; }
    void freeze(bool) override { ++freezes; }
    void clean_up() override { ++cleanup; }
    void ended(const TransportEnd&) override {}
    Bytes pop() {
        CHECK(!media.empty());
        auto data = std::move(media.front());
        media.pop_front();
        return data;
    }
    Bytes receive(RecordKind kind) {
        auto item = receiver.open(pop());
        CHECK(item && item->kind == kind);
        return item->payload;
    }
    Record read(Op op) {
        const auto item = d::decode(receive(RecordKind::frame),Role::host);
        CHECK(item && item->op == op && crypto::same(item->digest,digest));
        return *item;
    }
    Record make(Op op, Role role = Role::viewer) {
        Record r;
        r.digest.assign(digest.begin(), digest.end());
        r.op = op;
        r.role = role;
        if (op != Op::hello && op < Op::hint) { r.epoch = epoch; r.generation = r.mapping = 1; }
        return r;
    }
    Bytes sign(Record r, bool wrong = false) {
        crypto::Signature sig{};
        auto msg = d::signing_bytes(r);
        CHECK(msg && crypto::sign(sig, *msg, (r.role == Role::authority) != wrong ? authority.signing.secret : viewer.signing.secret));
        r.signature.assign(sig.begin(),sig.end());
        return d::encode(r).value();
    }
    Bytes wrap(View data, RecordKind kind = RecordKind::frame_ack) {
        ++index;
        return sender.seal(kind,remote,data).value();
    }
    void send_record(const Record& r) { h.binary(Lane::media,wrap(d::encode(r).value())); }
    std::string lease(bool own) {
        return sign_envelope("{\"type\":\"frontera-lease-v2\",\"digest\":\"" + to_base64url(digest) +
            "\",\"role\":\"" + (own ? "host" : "viewer") + "\",\"seq\":" + std::to_string(own ? local : remote) +
            ",\"nonce\":\"" + token(own ? local : remote+100) +
            "\",\"ttlMs\":10000,\"expiresMs\":" + std::to_string(at.wall+10000) + "}",authority.signing.secret).value();
    }
    void renew_host() {
        h.text(Lane::control,"{\"type\":\"challenge\",\"nonce\":\""+token(local)+"\"}");
        CHECK(open_envelope(last,signing));
        h.text(Lane::control,lease(true));
        if (local>1) CHECK(text(receive(RecordKind::lease)) == lease(true));
    }
    void renew() {
        ++local;
        renew_host();
        ++remote;
        h.binary(Lane::media,wrap(bytes(lease(false)),RecordKind::lease));
        CHECK(granted_count == remote);
    }
    void start(bool eligible = true, int fault = 0, int interrupt = 0, bool provisioned = true) {
        ++sessions;
        TransportScope scope{token(7,16), token(8), "https://viewer.frontera.test", fixed_host_origin, "wss://relay.test",
            to_base64url(authority.signing.open),at.wall+60000};
        CHECK(h.start(scope,{scope,token(3),token(4)}));
        if (interrupt==1) return;
        h.opened(Lane::control);
        if (interrupt==2) return;
        h.opened(Lane::media);
        if (interrupt==3) return;
        std::string body = "{\"type\":\"frontera-manifest-v2\",\"sid\":\""+scope.session+"\",\"binding\":\""+scope.binding+
            "\",\"purpose\":\"staff\",\"viewerOrigin\":\""+scope.viewer_origin+"\",\"hostOrigin\":\""+scope.host_origin+
            "\",\"viewerKx\":\""+to_base64url(viewer.exchange.open)+"\",\"hostKx\":\""+h.exchange_key()+
            "\",\"viewerSign\":\""+(fault == 1 ? h.signing_key() : to_base64url(viewer.signing.open))+"\",\"hostSign\":\""+
            h.signing_key()+"\",\"hardExpiryMs\":"+std::to_string(scope.hard_expiry)+",\"payload\":\"frontera_console_v"+
            ((fault == 2) == h.v3() ? "2" : "3")+"\"}";
        if (h.v3() && provisioned && fault != 2) {
            body.pop_back();
            const auto pin = fault == 4 ? std::string(64,'A') : profile_for_test().pair_pin;
            body += ",\"directPair\":\"" + pin + "\"}";
        }
        digest = crypto::sha256(bytes(body));
        h.text(Lane::control,sign_envelope(body, fault == 3 ? viewer.signing.secret : authority.signing.secret).value());
        if (fault) { CHECK(cleanup == 1 && h.phase() != TransportPhase::active); return; }
        if (interrupt==4) return;
        renew_host();
        if (interrupt==5) return;
        h.text(Lane::control,R"({"type":"ready"})");
        if (interrupt==6) return;
        CHECK(crypto_kx_client_session_keys(incoming.fill(),outgoing.fill(),viewer.exchange.open.data(),viewer.exchange.secret.data(),host.data())==0);
        if (h.v3()) CHECK(crypto::separate(outgoing,incoming,pictures,digest));
        crypto::StreamHeader header{};
        const auto data = pop();
        CHECK(data.size()==header.size());
        std::copy(data.begin(),data.end(),header.begin());
        CHECK(receiver.start(header,incoming,digest,StreamDirection::host_to_viewer,max_host_media_bytes));
        CHECK(text(receive(RecordKind::ready)) == lease(true));
        CHECK(sender.start(header,outgoing,digest,StreamDirection::viewer_to_host,max_viewer_media_bytes));
        h.binary(Lane::media,header);
        if (interrupt==7) return;
        h.binary(Lane::media,wrap(bytes(lease(false)),RecordKind::ready));
        CHECK(h.phase() == TransportPhase::active && granted_count == 1);
        if (!h.v3()) { CHECK(media.empty()); return; }
        CHECK(read(Op::hello).features == (provisioned ? 15 : 7));
        if (interrupt==8) return;
        auto hello = make(Op::hello);
        hello.features = eligible ? 15 : 7;
        hello.chunk = 900;
        hello.lifetime = 150;
        send_record(hello);
    }
    void screen(c::ScreenKind kind = c::ScreenKind::ordinary) {
        CHECK(h.send_switch(1));
        h.tenure(1);
        c::Message display;
        display.op = c::Op::screen;
        display.generation = display.mapping = 1;
        display.kind = kind;
        display.coverage = c::Coverage::local_verified;
        display.control = kind != c::ScreenKind::uac;
        display.width = 800;
        display.height = 600;
        CHECK(h.send_screen(display));
        const auto open = read(Op::open);
        CHECK(open.epoch == 1 && open.route == d::wss && open.first == 1);
        known();
        h.tick();
    }
    void known() {
        auto seen = make(Op::lease_seen);
        seen.lease = local;
        send_record(seen);
    }
    void event(RtcEvent e) { rtc->events.push_back(std::move(e)); h.tick(); }
    void copy(const Bytes& data) { event({RtcEvent::copy,data}); }
    void setup(int fault = 0, int interrupt = 0) {
        event({RtcEvent::offer,sdp(true)});
        auto offer = read(Op::offer);
        CHECK(offer.epoch == 2);
        if (interrupt==1) return;
        event({RtcEvent::candidate,bytes(candidate(1))});
        CHECK(text(read(Op::candidate).candidate)==candidate(1));
        event({RtcEvent::gathered});
        read(Op::gathered);
        if (interrupt==2) return;
        auto answer = make(Op::answer);
        answer.epoch = 2;
        const auto hash = crypto::sha256(d::encode(offer).value());
        answer.offer_hash.assign(hash.begin(),hash.end());
        answer.sdp = sdp(false);
        answer.fingerprint = Bytes(32,0x22);
        if (fault==1) answer.offer_hash[0]^=1;
        if (fault==2) answer.fingerprint[0]^=1;
        send_record(answer);
        if (fault==1 || fault==2 || interrupt==3) return;
        auto signal = make(Op::candidate);
        signal.epoch = 2;
        signal.candidate = bytes(candidate(2));
        send_record(signal);
        signal.op = Op::gathered;
        send_record(signal);
        event({RtcEvent::connected,{},candidate(1),candidate(fault==3 ? 3 : 2)});
        if (fault==3 || interrupt==4) return;
        CHECK(rtc->probes.size()==1);
        auto probe = d::decode(rtc->probes[0],Role::host).value();
        CHECK(probe.op == Op::probe && crypto::same(probe.digest,digest));
        auto challenge = make(Op::probe);
        challenge.epoch = 2;
        challenge.token = Bytes(32,77);
        event({RtcEvent::probe,sign(challenge)});
        CHECK(rtc->probes.size()==2 && d::decode(rtc->probes.back(),Role::host)->token==challenge.token);
        if (interrupt==5) return;
        signal.op = Op::direct_ready;
        send_record(signal);
        if (interrupt==6) return;
        if (fault==4) { advance(1500); h.tick(); return; }
        challenge.op = Op::echo_probe;
        challenge.token = probe.token;
        event({RtcEvent::probe,sign(challenge,fault==5)});
    }
    void clear(Record barrier, bool wrong = false) {
        barrier.role = Role::viewer;
        barrier.op = Op::clear;
        if (wrong) ++barrier.next_epoch;
        h.binary(Lane::media,wrap(sign(barrier)));
    }
    void direct() {
        start();
        screen();
        setup();
        auto b = read(Op::barrier);
        CHECK(h.frozen() && freezes == 1 && b.next_epoch == 2 && !h.record_room());
        clear(b);
        const auto open = read(Op::open);
        CHECK(open.route == d::direct && open.epoch == 2 && open.first == 1);
        epoch = 2;
        auto copies = make(Op::copy_from);
        copies.index = index+1;
        send_record(copies);
    }
    PictureId frame(int n, int length=100) {
        CHECK(h.reserve_capture());
        h.source_acquired();
        std::array<std::uint8_t,16> nonce{};
        nonce.fill(static_cast<std::uint8_t>(n));
        auto id = h.send_console_picture({1,1}, Bytes(length,42),nonce,at.monotonic+500,[](auto&){return true;});
        CHECK(id && static_cast<int>(c::detail::sequence_of(id->id)) == n);
        return id->id;
    }
    Bytes proof(PictureId id, bool key=false, int dwell=0, std::uint32_t seq=1, std::uint32_t elapsed=0,
                std::string_view action=R"({"type":"key","key":"a","vk":65,"down":true})") {
        c::Message m;
        m.op = key ? c::Op::input : c::Op::ack;
        m.generation = m.mapping = 1;
        m.frame = id;
        if (key) {
            m.input_sequence = seq;
            m.elapsed_ms = elapsed;
            m.body = bytes(action);
        }
        const auto body = c::encode(m,c::Direction::viewer_to_host).value();
        Bytes wire{'F','V','I','2',0,0,static_cast<std::uint8_t>(dwell>>8),static_cast<std::uint8_t>(dwell)};
        wire.insert(wire.end(),body.begin(),body.end());
        wire.resize(wire.size()+64);
        crypto::Signature sig{};
        CHECK(crypto::sign(sig, c::SignedText(digest,wire).view(),viewer.signing.secret));
        std::copy(sig.begin(),sig.end(),wire.end()-64);
        return wire;
    }
    Bytes ack(PictureId id, bool recovered = false) {
        auto r = make(Op::ack);
        r.pause = pause;
        r.lease = local;
        r.recovery = recovered ? 1 : 0;
        r.proof = proof(id);
        return wrap(d::encode(r).value());
    }
    void painted(PictureId id, bool recovered = false) { h.binary(Lane::media,ack(id,recovered)); }
    Bytes notice(int skew=0) {
        auto r = make(Op::stop,Role::authority);
        r.challenge = Bytes(32,3);
        r.started = static_cast<std::uint64_t>(at.wall + skew);
        r.deadline = r.started + 3000;
        return sign(r);
    }
    void terminate(int delay=0,int verdict=0,bool clean=true,Bytes original={},int skew=0) {
        ++stops;
        auto wire = notice(skew);
        h.binary(Lane::control,wire);
        h.binary(Lane::control,wire);
        CHECK(cleanup == 1 && !h.record_room() && !h.reserve_capture());
        advance(delay);
        h.cleaned_up(clean);
        h.tick();
        if (!original.empty()) {
            CHECK(receipts.empty() && h.awaiting_originals() && !h.unsettled());
            const auto before = applied;
            h.binary(Lane::media, original);
            CHECK(applied == before);
        }
        if (!clean || delay>=2500 || h.unsettled() || h.awaiting_originals()) {
            CHECK(receipts.empty());
            advance(8000);
            h.tick();
            CHECK(h.end() && !h.end()->confirmed);
            return;
        }
        CHECK(receipts.size()==1);
        auto received = d::decode(receipts.front(),Role::host).value();
        CHECK(received.op == Op::host_stopped && received.settled == delay);
        auto end = make(Op::ended,Role::authority);
        end.challenge = received.challenge;
        end.evidence = receipts.front();
        received.role = Role::viewer;
        received.op = Op::viewer_stopped;
        const auto other = sign(received,verdict==1);
        end.evidence.insert(end.evidence.end(),other.begin(),other.end());
        end.reason = 1;
        if (verdict==2) { end.evidence.clear(); end.reason=2; }
        if (verdict==3 || verdict==4) advance((verdict==3 ? 3000 : 2999)-delay);
        end.ended = static_cast<std::uint64_t>(at.wall + skew);
        h.binary(Lane::control,sign(end));
        CHECK(h.end() && h.end()->confirmed == (verdict==0 || verdict==4));
        CHECK(closes == 2 && cleanup==1);
    }
};
// Replay the three v2 first-picture shapes. Neither a provisioned RTC
// factory nor the new verifier can put FC03 into an existing v2 grant.
struct StalledCleanup {
    static inline std::promise<void> release, finished;
    static inline std::atomic<bool> retired{};
    bool start(const RtcProfile&) { return true; }
    bool answer(View) { return true; }
    bool candidate(std::string_view, std::string_view) { return true; }
    std::optional<RtcEvent> next() { return {}; }
    std::size_t buffered() { return 0; }
    bool send(View, bool) { return true; }
    void retire() { retired = true; }
    bool destroy() { release.get_future().wait(); finished.set_value(); return true; }
};
void hung_cleanup() {
    auto owner = std::async(std::launch::async, [] {
        RtcOwner<StalledCleanup> port;
        port.close();
        port.close();
        return !port.settled() && !port.send({}, false);
    });
    const auto returned = owner.wait_for(std::chrono::seconds(2));
    StalledCleanup::release.set_value();
    CHECK(returned == std::future_status::ready && owner.get() && StalledCleanup::retired);
    CHECK(StalledCleanup::finished.get_future().wait_for(std::chrono::seconds(2)) == std::future_status::ready);
}

void legacy_routes() {
    const auto before=trials;
    for (int version=0;version<3;++version) {
        Pair p(Payload::console);
        p.start();
        CHECK(!p.h.v3() && p.h.send_switch(1));
        const auto read = [&] { return c::decode(p.receive(RecordKind::frame),c::Direction::host_to_viewer).value(); };
        CHECK(read().op==c::Op::screen_switch);
        c::Message display;
        display.op=c::Op::screen;
        display.kind=c::ScreenKind::ordinary;
        display.generation=display.mapping=1;
        display.coverage=c::Coverage::local_verified;
        display.width=800;
        display.height=600;
        display.control=true;
        CHECK(p.h.send_screen(display) && read().op==c::Op::screen);
        Bytes jpeg{0xff,0xd8};
        for (int n=0; n<version; ++n) {
            jpeg.insert(jpeg.end(),{0xff,0xfe,0,10});
            const auto comment=bytes(n==0 ? "FC02-Q=1" : "FC02-M=1");
            jpeg.insert(jpeg.end(),comment.begin(),comment.end());
        }
        jpeg.insert(jpeg.end(),{0xff,0xd9});
        std::array<std::uint8_t,16> nonce{};
        nonce.fill(9);
        const auto frame=p.h.send_console_picture({1,1},jpeg,nonce,p.at.monotonic+500,[](auto&){return true;});
        CHECK(frame && !p.h.record_room());
        const auto sent=read();
        CHECK(sent.op==c::Op::frame && sent.frame==frame->id && crypto::same(jpeg,sent.body));
        p.h.binary(Lane::media,p.wrap(p.proof(frame->id)));
        p.h.tick();
        CHECK(p.applied==std::vector<int>{1} && p.h.record_room() && p.media.empty() && trials==before);
        const auto digest=to_base64url(p.digest);
        const auto control = [&](std::string body) {
            p.h.text(Lane::control,sign_envelope(body,p.authority.signing.secret).value());
        };
        control("{\"type\":\"frontera-stop-v2\",\"digest\":\""+digest+"\",\"challenge\":\""+token(88)+
            "\",\"deadlineMs\":"+std::to_string(p.at.wall+3000)+"}");
        CHECK(p.cleanup==1);
        p.h.cleaned_up(true);
        const auto receipt=open_envelope(p.last,p.signing);
        CHECK(receipt && receipt->fields.text("type") && *receipt->fields.text("type")=="frontera-stopped-v2" && p.receipts.empty());
        control("{\"type\":\"frontera-ended-v2\",\"digest\":\""+digest+"\",\"reason\":\"stop_confirmed\",\"confirmed\":true,\"endedMs\":"+
            std::to_string(p.at.wall)+"}");
        CHECK(p.h.end() && p.h.end()->confirmed && trials==before);
    }
    Pair mismatch(Payload::console);
    mismatch.start(false,2);
    CHECK(mismatch.cleanup==1 && trials==before);
}

void race() {
    Pair p;
    p.direct();
    PictureId a{},b{},last{};
    for (int n=1; n<=13; ++n) {
        if (n>1) p.advance(100);
        auto id = p.frame(n,1000);
        if (n==11) a=id;
        if (n==12) b=id;
        if (n==13) last=id;
        if (n==11) {
            const auto ack = p.ack(a);
            auto damaged = ack;
            damaged.back()^=1;
            p.copy(damaged);
            CHECK(p.applied.empty());
            p.copy(ack);
            p.copy(ack);
            p.h.binary(Lane::media,ack);
            CHECK(p.applied == std::vector<int>{11});
        }
    }
    CHECK(rtc->frames.size()==26);
    for (auto& wire : rtc->frames) {
        auto piece = d::decode(wire,Role::host).value();
        const auto context = d::piece_context(piece).value();
        Bytes plain(piece.sealed.size()-16);
        CHECK(crypto_aead_xchacha20poly1305_ietf_decrypt(plain.data(),nullptr,nullptr,piece.sealed.data(),piece.sealed.size(),
            context.aad.data(),context.aad.size(),context.nonce.data(),p.pictures.data())==0);
        CHECK(piece.epoch==2 && piece.lease==1 && piece.count==2);
        ++pieces;
    }
    const auto key = p.wrap(p.proof(a,true,150),RecordKind::input);
    const auto ack = p.ack(last);
    p.copy(ack); // ahead of key, never retained
    CHECK(p.applied.size()==1);
    p.copy(key);
    p.copy(ack);
    p.h.binary(Lane::media,key);
    p.h.binary(Lane::media,ack);
    p.painted(b); // late 12 after 13
    p.h.binary(Lane::media,p.wrap(p.proof(a,true),RecordKind::input));
    CHECK(p.applied == std::vector<int>({11,-11,13}));
    ++races;
    ++p.local;
    p.renew_host();
    CHECK(p.granted_count == 1);
    ++p.remote;
    const auto next = p.wrap(bytes(p.lease(false)),RecordKind::lease);
    p.copy(next);
    p.copy(next);
    p.h.binary(Lane::media,next);
    CHECK(p.granted_count==2);
    p.known();
    p.advance(100);
    p.frame(14);
    CHECK(d::decode(rtc->frames.back(),Role::host)->lease==2);
    p.terminate();
}
void recovery() {
    for (int delay : {999,1000}) {
        Pair p;
        p.start(false);
        p.screen();
        auto old = p.frame(1);
        p.read(Op::wss_frame);
        p.advance(1500);
        p.h.tick();
        auto f = p.read(Op::pause);
        CHECK(p.h.paused() && f.pause == 1);
        p.painted(old);
        CHECK(p.applied.empty());
        auto request = p.make(Op::pause_request);
        request.request = 1;
        p.send_record(request);
        auto newer = p.read(Op::pause);
        CHECK(newer.request==1 && newer.pause==2);
        p.pause = newer.pause;
        p.renew();
        auto a = p.frame(2);
        CHECK(p.read(Op::wss_frame).pause==2);
        p.painted(a);
        p.advance(100);
        auto b = p.frame(3);
        CHECK(crypto::same(p.read(Op::wss_frame).echo,a));
        p.advance(delay-100);
        p.painted(b,true);
        CHECK(p.h.paused()==(delay==1000));
        if (delay<1000) CHECK(crypto::same(p.read(Op::resume).echo,a));
        p.terminate();
    }
}
void failures() {
    {
        Pair p;
        p.start(false);
        p.screen();
        auto end = p.make(Op::ended,Role::authority);
        end.challenge = Bytes(32,4);
        end.reason = 7;
        end.ended = p.at.wall;
        p.h.binary(Lane::control,p.sign(end));
        CHECK(p.h.end() && p.h.end()->signed_end && !p.h.end()->confirmed && p.h.end()->reason=="lane_dropped");
        CHECK(p.cleanup==1 && p.receipts.empty());
    }
    const auto profile = profile_for_test();
    CHECK(profile.qualified() && candidate_ok(profile,candidate(2),false,""));
    CHECK(!candidate_ok(profile,candidate(3),false,""));
    auto selected = candidate(2);
    selected.replace(selected.size()-4, 4, "prflx");
    CHECK(!candidate_ok(profile,selected,false,""));
    CHECK(candidate_ok(profile,selected,false,"",true));
    auto offer = text(sdp(true));
    offer.insert(offer.find("trickle"), "ice2 ");
    CHECK(description(bytes(offer),true).has_value());
    CHECK(!RtcProfile{}.qualified());
    for (auto s : {"1 TCP 123 ", "2 UDP 123 ", "1 udp 0 "})
        CHECK(!candidate_ok(profile,std::string("candidate:1 ")+s+address(2)+" 52123 typ host",false,""));
    for (auto s : {" raddr invalid.local rport 7"," tcptype active"," ufrag wrong"," generation 1"})
        CHECK(!candidate_ok(profile,candidate(2)+s,false,""));
    CHECK(!candidate_ok(profile,"candidate:1 1 UDP 123 invalid.local 52123 typ host",false,""));
    CHECK(!candidate_ok(profile,candidate(1),false,""));
    CHECK(!candidate_ok(profile,candidate(255),false,""));
    for (auto s : {"a=candidate:x\r\n","m=video 9\r\n","a=mid:0\r\n","a=setup:active\r\n","x\r\n"})
        CHECK(!description(bytes(text(sdp(true))+s),true));
    for (int n=1;n<=3;++n) { Pair p; p.start(true,n); }
    for (int n=1;n<=5;++n) {
        Pair p;
        p.start();
        const auto count = trials;
        p.screen();
        p.setup(n);
        CHECK(p.read(Op::abandon).epoch == 2);
        p.h.tick();
        CHECK(p.h.phase()==TransportPhase::active && !p.h.frozen() && count+1==trials);
        p.terminate();
    }
    for (int n=0;n<5;++n) {
        Pair p;
        p.start();
        p.screen();
        p.setup();
        auto barrier = p.read(Op::barrier);
        if (n==0) {
            p.event({RtcEvent::failed});
            p.clear(barrier);
            p.h.tick();
            CHECK(p.read(Op::abandon).epoch==2 && p.read(Op::open).epoch==3);
        } else if (n==1) p.clear(barrier,true);
        else if (n==2) { p.release=false; p.clear(barrier); p.advance(2500); p.h.tick(); }
        else if (n==3) {
            p.h.tick();
            for (int k=0;k<3;++k) { p.advance(3000); p.renew(); }
            p.advance(3000);
            p.h.tick();
        }
        if (n>0 && n<4) CHECK(p.cleanup==1 && p.h.unsettled());
        else p.terminate();
    }
    for (int n=0;n<5;++n) {
        Pair p;
        p.direct();
        auto id = p.frame(1);
        if (n==0 || n==1) {
            if (!n) p.event({RtcEvent::failed});
            else { p.advance(1500); p.h.tick(); }
            p.read(Op::abandon);
            auto b = p.read(Op::barrier);
            CHECK(crypto::same(b.highest,id));
            p.clear(b);
            p.h.tick();
            auto open = p.read(Op::open);
            CHECK(open.epoch == 3 && open.first == 2 && open.route==d::wss);
            p.terminate();
        } else {
            if (n==2) p.h.closed(Lane::media);
            if (n==3) { auto wire=p.ack(id); p.copy(wire); wire.back()^=1; p.h.binary(Lane::media,wire); }
            if (n==4) p.h.binary(Lane::control,p.ack(id));
            CHECK(p.cleanup==1 && !p.h.record_room());
        }
    }
}
void bounds() {
    PictureWindow w;
    w.reset(0);
    CHECK(w.budget()==33436 && !w.room(0,16384,1098) && w.budget()==13414);
    CHECK(!w.room(0,4096,1098) && w.room(0,4095,1098));
    w.reduce();
    CHECK(w.budget()==6608);
    std::array<std::uint8_t,16> nonce{};
    nonce.fill(7);
    PictureId id{};
    for (unsigned n=1;n<=129;++n) {
        id = picture_id_of(n,nonce).value();
        w.issued({{1,0,n,1,{},100},id,100,true});
    }
    CHECK(w.outstanding()==128);
    auto forged = id;
    forged.back()^=1;
    CHECK(w.accept(forged,0,120)==PictureWindow::Result::invalid);
    CHECK(w.accept(id,0,120)==PictureWindow::Result::accepted);
    w.acquired(100);
    CHECK(w.input_until(id,120,25)==370 && !w.input_until(id,120,26));
    CHECK(w.input_until(id,1099,0)==1349 && !w.input_until(id,1100,0));
    CHECK(!w.input_until(id,4100,4000));
    w.issued({{1,0,130,1,{},100},id,100,false});
    w.expire(12100);
    CHECK(w.outstanding()==0);
    Pair p;
    p.direct();
    rtc->backlog=16384;
    p.frame(1);
    CHECK(!p.h.reserve_capture());
    p.advance(100);
    p.frame(2);
    CHECK(rtc->frames.empty());
    rtc->backlog=0;
    p.advance(500);
    p.h.tick();
    CHECK(rtc->frames.empty());
    p.terminate();
}
void interrupt_paths() {
    for (int n=1; n<=8; ++n) {
        Pair p;
        p.start(true,0,n);
        if (n<=3) {
            p.h.stop();
            CHECK(p.h.end() && !p.h.end()->confirmed && p.cleanup==1);
        } else p.terminate();
    }
    for (int n=1; n<=6; ++n) {
        Pair p;
        p.start();
        p.screen();
        p.setup(0,n);
        p.terminate();
    }
    for (int stage=0; stage<6; ++stage) {
        Pair p;
        p.direct();
        if (stage==0) CHECK(p.h.reserve_capture());
        if (stage==1) { rtc->backlog=16384; p.frame(1); CHECK(rtc->frames.empty()); }
        if (stage==2) { p.frame(1); p.h.pause_direct(); }
        if (stage==3) { auto id=p.frame(1); p.copy(p.ack(id)); CHECK(p.applied.size()==1); }
        if (stage==4) { auto id=p.frame(1); p.painted(id); p.h.pause_direct(); p.pause=1; p.advance(100); p.painted(p.frame(2)); }
        if (stage==5) { p.frame(1); p.event({RtcEvent::failed}); CHECK(p.h.frozen()); }
        p.terminate();
        CHECK(p.h.end()->confirmed == (stage!=3 && stage!=5));
    }
    for (const int timeout : {2499,2500}) {
        Pair p;
        p.direct();
        rtc->done=false;
        p.h.binary(Lane::control,p.notice());
        p.h.cleaned_up(true);
        CHECK(rtc->closed && p.receipts.empty() && !p.h.record_room());
        p.advance(timeout);
        rtc->done=true;
        p.h.tick();
        CHECK(p.receipts.empty()==(timeout==2500));
    }
    for (int n=0;n<8;++n) {
        Pair p;
        p.start(false);
        p.screen();
        auto id=p.frame(1);
        p.read(Op::wss_frame);
        if (n==0) { // Reordered mandatory records are fatal even when both authenticate.
            p.ack(id);
            p.painted(id);
        } else if (n==1) {
            auto wire=p.ack(id);
            p.h.binary(Lane::media,wire);
            p.h.binary(Lane::media,wire);
        } else if (n==2) {
            auto wrong=id;
            wrong.back()^=1;
            p.painted(wrong);
        } else if (n==3) {
            auto r=p.make(Op::ack);
            r.lease=1;
            r.proof=p.proof(id);
            r.proof.back()^=1;
            p.send_record(r);
        } else if (n==4) {
            p.h.text(Lane::control,"{\"type\":\"challenge\",\"nonce\":\""+token(1)+"\"}");
        } else if (n==5) {
            auto r=p.make(Op::lease_seen);
            r.lease=2;
            p.send_record(r);
        } else if (n==6) {
            p.advance(10000);
            p.h.binary(Lane::media,p.ack(id));
        } else {
            p.painted(id);
            for (int k=0;k<3;++k) { p.advance(3000); p.renew(); if (!k) p.read(Op::pause); }
            p.advance(3000);
            p.h.tick();
        }
        CHECK(p.cleanup==1 && !p.h.record_room());
    }
    for (int n=0;n<2;++n) {
        Pair p;
        p.direct();
        p.frame(1);
        p.advance(100);
        const auto next = p.frame(2);
        if (!n) p.painted(next);
        CHECK(!p.h.send_switch(2));
        const auto barrier=p.read(Op::barrier);
        CHECK(barrier.route==d::wss && barrier.next_epoch==3 && !p.h.record_room());
        p.clear(barrier);
        p.h.tick();
        CHECK(p.cleared_count==1 && p.h.send_switch(2));
        p.terminate();
    }
}

// Exercise the actual helper signature verifier, queue and dispatch checks. The only desk
// here records counts, with no connection to Windows or a session.
namespace sc = frontera::secure_console;
struct PlayedDesk final : sc::InputDesk {
    using Stage = sc::InputStage;
    std::function<void(Stage)> hook;
    int actions{}, releases{};
    sc::Pixel pointer{};
    bool enter(sc::Desktop desktop) override { return desktop==sc::Desktop::standard; }
    bool settled(const sc::InputPermit&) override { return true; }
    std::unique_ptr<sc::Keyboard> keyboard() override { return {}; }
    bool reachable(bool) override { return true; }
    bool modifiers_down(bool) override { return false; }
    bool is_down(const sc::Stroke&) override { return false; }
    std::optional<sc::Pixel> cursor() override { return pointer; }
    std::size_t send(std::span<const sc::Stroke> strokes) override {
        if (strokes.front().up) ++releases; else ++actions;
        if (strokes.front().kind==sc::Stroke::Kind::move) pointer = {strokes.front().x,strokes.front().y};
        return strokes.size();
    }
    void reached(Stage stage) override { if (hook) hook(stage); }
};

int helper_cases{};
void helper_inputs() {
    using Stage = sc::InputStage;
    using Outcome = sc::InputOutcome;
    const auto stages = std::array{Stage::queued,Stage::before_validation,Stage::after_validation,Stage::before_delivery,Stage::after_delivery};
    for (int test=0; test<16; ++test) {
        Pair p;
        p.digest.fill(5);
        std::atomic<std::uint64_t> now{200000}, contacts{};
        auto desk = std::make_unique<PlayedDesk>();
        auto* sink = desk.get();
        auto input = sc::console_input([&]{return std::move(desk);},[]{return nullptr;},[&]{return now.load();},sc::signed_by);
        sc::InputPermit permit;
        permit.stamp={1,1};
        permit.session=permit.helper=permit.context=1;
        permit.control=true;
        permit.kind=c::ScreenKind::ordinary;
        permit.desktop=sc::Desktop::standard;
        permit.layout.width=800;
        permit.layout.height=600;
        permit.until=410000;
        permit.manifest=p.digest;
        permit.viewer=p.viewer.signing.open;
        permit.panel_proof=[] {return std::optional<std::uint64_t>(0);};
        permit.interruptions=[&]{return contacts.load();};
        input->permit(permit);
        sc::InputPicture image;
        image.ref.stamp=permit.stamp;
        image.ref.desktop=permit.desktop;
        image.ref.context=image.ref.session=image.ref.helper=1;
        image.ref.layout=permit.layout;
        image.nonce.fill(1);
        image.began_at=100000;
        image.unbroken=[] {return true;};
        input->published(image);
        const auto id=picture_id_of(1,image.nonce).value();
        auto ack=p.proof(id);
        auto damaged=ack;
        damaged.back()^=1;
        CHECK(!input->painted({damaged}));
        auto wrong=id;
        wrong.back()^=1;
        CHECK(!input->painted({p.proof(wrong)}));
        CHECK(input->painted({ack}) && !input->painted({ack}));
        const auto result = [&] {
            for (int n=0;n<1000000;++n) {
                if (auto answer=input->completed()) return answer->outcome;
                std::this_thread::yield();
            }
            throw std::runtime_error("missing helper result");
        };
        bool met=false;
        sink->hook = [&](Stage stage) {
            if (met) return;
            if (test<5 && stage==stages[test]) { met=true; input->stop(); }
            if (test>=5 && stage==Stage::before_delivery) {
                met=true;
                if (test==5 || test==6) now=test==5 ? 219999 : 220000;
                if (test==7) ++contacts;
                if (test==8) { auto later=permit; later.until=700000; input->permit(later); now=410000; }
                if (test==9) input->suspend();
                if (test==10 || test==15) {
                    auto changed=permit;
                    ++changed.layout.left;
                    input->permit(changed);
                    if (test==15) input->permit(permit);
                }
            }
        };
        if (test<=10 || test==15) {
            CHECK(input->dispatch({1,p.proof(id,true),200000,test==5 || test==6 ? 220000u : 600000u}));
            const bool delivered=test==4 || test==5;
            CHECK(result()==(delivered ? Outcome::delivered : Outcome::refused));
            CHECK(met && sink->actions==static_cast<int>(delivered));
        } else if (test==11) {
            // The expired number is spent. Duplicate and reversed elapsed times
            // do not type. The next in-order signed event can still arrive.
            for (auto seq : {1u,1u,2u,3u,5u}) {
                auto message=p.proof(id,true,0,seq,seq==2 ? 9 : 10);
                CHECK(input->dispatch({seq,message,200000,seq==1 && !met ? 200000u : 450000u})==(seq==3));
                CHECK(result()==(seq==3 ? Outcome::delivered : Outcome::refused));
                met=true;
            }
            CHECK(input->ended() && sink->actions==1);
        } else if (test==12) {
            CHECK(input->dispatch({1,p.proof(id,true,0,1,0,R"({"type":"move","x":32000,"y":32000})"),200000}));
            CHECK(result()==Outcome::delivered);
            CHECK(input->dispatch({2,p.proof(id,true,0,2,1,R"({"type":"button","button":0,"down":true})"),200000}));
            CHECK(result()==Outcome::delivered && input->account().held==1);
            input->suspend();
            for (int n=0;n<1000000 && !input->account().inputs_released;++n) std::this_thread::yield();
            CHECK(input->account().inputs_released && sink->releases==1);
            CHECK(!input->dispatch({3,p.proof(id,true,0,3,2),200000}) && result()==Outcome::refused);
        } else {
            now=test==13 ? 4100000 : 1100000;
            permit.until=now+250000;
            input->permit(permit);
            image.nonce.fill(2);
            image.began_at=now-1;
            input->published(image);
            CHECK(!input->dispatch({1,p.proof(id,true,test==13 ? 4000 : 0),now}));
            CHECK(result()==Outcome::refused && !sink->actions);
        }
        input->stop();
        CHECK(!input->dispatch({9,p.proof(id,true),now}) && result()==Outcome::refused);
        ++helper_cases;
    }
}

void corrected_paths() {
    {
        Pair absent;
        absent.start(true,0,0,false);
        const auto before = trials;
        absent.screen();
        CHECK(before == trials && absent.h.record_room());
        absent.terminate();
        Pair malformed;
        malformed.start(true,4);
    }
    for (int skew : {-500, 500, 2000}) {
        Pair p;
        p.start(false);
        p.terminate(0, 0, true, {}, skew);
    }
    for (int skew : {-3000, 2001, 3000}) {
        Pair p;
        p.start(false);
        p.h.binary(Lane::control,p.notice(skew));
        p.h.cleaned_up(true);
        CHECK(p.receipts.empty());
    }
    for (bool corrupt : {false,true}) {
        Pair p;
        p.direct();
        auto ack = p.ack(p.frame(1));
        p.copy(ack);
        CHECK(p.applied == std::vector<int>{1});
        p.h.stop();
        if (corrupt) ack.back() ^= 1;
        p.terminate(1,0,true,ack);
        CHECK(p.h.end()->confirmed == !corrupt);
    }
    for (bool direct : {false,true}) {
        Pair p;
        if (direct) p.direct();
        else { p.start(false); p.screen(); }
        p.frame(1);
        if (!direct) p.read(Op::wss_frame);
        auto hidden = p.make(Op::visibility);
        hidden.flags = 1;
        p.send_record(hidden);
        CHECK(p.read(Op::pause).pause == 1 && p.h.paused() && !p.h.record_room());
        p.h.tick();
        for (int i=0;i<5;++i) { p.advance(3000); p.renew(); p.h.tick(); }
        CHECK(p.h.phase() == TransportPhase::active && p.h.direct_route() == direct);
        hidden.flags = 0;
        p.send_record(hidden);
        CHECK(p.read(Op::pause).pause == 2 && p.h.needs_whole());
        p.known();
        p.pause = 2;
        p.frame(2);
        if (!direct) CHECK(p.read(Op::wss_frame).pause == 2);
        p.terminate();
    }
    {
        Pair p;
        p.start(false);
        p.screen();
        const auto base = p.frame(1);
        p.read(Op::wss_frame);
        p.painted(base);
        p.advance(100);
        CHECK(p.h.reserve_capture());
        std::array<std::uint8_t,16> nonce{};
        nonce.fill(2);
        const auto frame = p.h.send_console_tiles({1,1}, {{0,c::TileFormat::png,{1,2}}}, base,nonce,p.at.monotonic+500,[](auto&){return true;});
        CHECK(frame && !p.h.record_room());
        const auto tile = p.read(Op::wss_frame);
        const auto inner = c::decode(tile.picture,c::Direction::host_to_viewer);
        CHECK(inner && inner->op==c::Op::tiles && inner->base==base && crypto::same(tile.echo,base));
        p.painted(frame->id);
        p.terminate();
    }
    {
        Pair p;
        p.direct();
        const auto id = p.frame(1);
        p.painted(id);
        p.event({RtcEvent::failed});
        p.read(Op::abandon);
        p.read(Op::barrier);
        p.h.binary(Lane::media,p.wrap(p.proof(id,true),RecordKind::input));
        CHECK(p.h.frozen() && !p.h.input_cutoff() && p.applied == std::vector<int>{1});
        p.h.input_refused(1);
        CHECK(p.read(Op::input_refused).request == 1);
    }
}

void termination() {
    for (int n=0;n<=9;++n) {
        Pair p;
        p.start();
        if (n==1) p.screen();
        if (n==2) { p.screen(); p.setup(); }
        if (n==3) { p.screen(); p.h.pause_direct(); }
        if (n==4) { p.screen(); CHECK(p.h.reserve_capture()); }
        p.terminate(n==5 ? 2499 : n==6 ? 2500 : 0,n>=7 ? n-6 : 0);
    }
    for (int n=0;n<=7;++n) {
        Pair p;
        p.start(false);
        p.screen();
        if (n==0) { p.terminate(0,4); continue; }
        if (n==1) { p.terminate(0,0,false); continue; }
        if (n==2) { p.h.closed(Lane::control); }
        if (n==3) { p.advance(10000); p.h.tick(); }
        if (n==4) { --p.at.wall; p.h.tick(); }
        if (n==5) { p.h.stop(); p.advance(7999); p.h.tick(); CHECK(!p.h.end()); p.advance(1); p.h.tick(); CHECK(p.h.end()); }
        if (n==6) { p.h.stop(); p.advance(500); p.h.binary(Lane::control,p.notice()); p.advance(2000); p.h.cleaned_up(true); CHECK(p.receipts.empty()); }
        if (n==7) { p.h.binary(Lane::control,p.notice()); p.advance(1); p.h.binary(Lane::control,p.notice()); CHECK(p.h.end()); }
        CHECK(p.cleanup==1 && !p.h.record_room() && (!p.h.end() || !p.h.end()->confirmed));
    }
    for (auto kind : {c::ScreenKind::locked,c::ScreenKind::sign_in,c::ScreenKind::uac}) {
        Pair p;
        p.start();
        const auto before=trials;
        p.screen(kind);
        p.frame(1);
        CHECK(trials==before && !p.h.record_room());
        p.terminate();
    }
}
} // namespace
int main(int argc, char** argv) try {
    CHECK(crypto::ready());
    // Pass only synthetic public keys and signed wire bytes to the independent Agent verifier.
    if (argc==2 && std::string_view(argv[1])=="--evidence") {
        for (int code=0;code<=4;++code) {
            Pair p;
            p.start(false);
            p.screen();
            const auto local=p.lease(true), remote=p.lease(false);
            p.terminate(0,code);
            for (const auto& row : p.evidence_text) CHECK(!row.empty());
            std::cout << code << ' ' << to_base64url(p.authority.signing.open) << ' '
                      << to_base64url(p.host) << ' ' << to_base64url(p.signing) << ' '
                      << to_base64url(bytes(p.evidence_text[0])) << ' ' << p.evidence_text[1] << ' '
                      << p.evidence_text[2] << ' ' << to_base64url(bytes(local)) << ' '
                      << to_base64url(bytes(remote)) << ' ' << p.h.end()->confirmed << '\n';
        }
        return 0;
    }
    CHECK(argc==1);
    CHECK(!socket_queue_full(0, socket_queue_bytes / 32, 32));
    CHECK(socket_queue_full(0, socket_queue_bytes / 32 + 1, 32));
    CHECK(socket_queue_full(socket_queue_bytes - 1, 1, 32));
    CHECK(socket_queue_full(socket_queue_bytes + 1, 0, 32));
    hung_cleanup();
    legacy_routes();
    helper_inputs();
    race();
    recovery();
    failures();
    bounds();
    interrupt_paths();
    corrected_paths();
    termination();
    std::cout << checks << " checks, " << sessions << " starts, " << trials << " trials, " << pieces << " authenticated pieces, "
              << races << " ordered race, " << helper_cases << " helper cases, " << grants << " grants, " << stops << " Stop scenarios\n";
    return 0;
} catch (const std::exception& e) { std::cerr << e.what() << " at start " << sessions << " after " << checks << " checks\n"; return 1; }
