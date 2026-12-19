// Tests for turning one picture into a JPEG that fits: size, quality steps, ownership, hung calls, and a whole attempt with the
// real state machine, the real connection logic and a viewer played by the test. Drawn pictures only.

#include "../../../native/staff_console_encoder.hpp"
#include "../../../native/staff_peer_transport.hpp"

#include <wincodec.h>
#include <wrl/client.h>

#include <atomic>
#include <iostream>
#include <random>
#include <stdexcept>

using namespace frontera;
using namespace frontera::staff_peer;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

enum class Kind { flat, text, busy, noise };
Picture draw(std::uint32_t width, std::uint32_t height, Kind kind, int seed = 0) {
    Picture picture;
    check(picture.reserve(width, height), "a picture is drawn");
    auto pixels = picture.pixels();
    std::mt19937 random(static_cast<unsigned>(seed));
    for (std::uint32_t y = 0; y < height; ++y)
        for (std::uint32_t x = 0; x < width; ++x) {
            auto* pixel = pixels.data() + (std::size_t{y} * width + x) * 4;
            const bool ink = kind == Kind::text && y % 18 > 5 && y % 18 < 15 && (x * 7 + y / 18 * 13) % 11 < 4 && x % 97 < 80;
            const auto value = kind == Kind::noise ? random() : kind == Kind::busy ? (x * x / 91 + y * 3 + seed) * 2'654'435'761u >> 8 : 0u;
            pixel[0] = kind == Kind::flat ? 120 : kind == Kind::text ? (ink ? 20 : 245) : static_cast<std::uint8_t>(value);
            pixel[1] = kind == Kind::flat ? 60 : kind == Kind::text ? (ink ? 20 : 245) : static_cast<std::uint8_t>(value >> 8);
            pixel[2] = kind == Kind::flat ? 30 : kind == Kind::text ? (ink ? 20 : 245) : static_cast<std::uint8_t>(value >> 16);
            pixel[3] = static_cast<std::uint8_t>(random()); // Never used, so it may be anything.
        }
    return picture;
}

struct Decoded { UINT width = 0, height = 0; std::vector<std::uint8_t> bgr; };
Decoded decode(std::span<const std::uint8_t> jpeg) {
    using Microsoft::WRL::ComPtr;
    ComPtr<IWICImagingFactory> factory;
    ComPtr<IWICStream> stream;
    ComPtr<IWICBitmapDecoder> decoder;
    ComPtr<IWICBitmapFrameDecode> frame;
    ComPtr<IWICFormatConverter> converter;
    Decoded out;
    std::vector<std::uint8_t> copy(jpeg.begin(), jpeg.end());
    const bool read = SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))) && SUCCEEDED(factory->CreateStream(&stream)) &&
                      SUCCEEDED(stream->InitializeFromMemory(copy.data(), static_cast<DWORD>(copy.size()))) && SUCCEEDED(factory->CreateDecoderFromStream(stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &decoder)) &&
                      SUCCEEDED(decoder->GetFrame(0, &frame)) && SUCCEEDED(frame->GetSize(&out.width, &out.height)) && SUCCEEDED(factory->CreateFormatConverter(&converter)) &&
                      SUCCEEDED(converter->Initialize(frame.Get(), GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, nullptr, 0, WICBitmapPaletteTypeCustom));
    if (!read) throw std::runtime_error("A JPEG could not be read");
    out.bgr.resize(std::size_t{out.width} * out.height * 3);
    if (FAILED(converter->CopyPixels(nullptr, out.width * 3, static_cast<UINT>(out.bgr.size()), out.bgr.data()))) throw std::runtime_error("A JPEG could not be read");
    return out;
}

constexpr auto always = [] { return true; };

void sizes() {
    const std::size_t rooms[] = {32 * 1024 - 73, 40 * 1024 - 73, 48 * 1024 - 73};
    for (const auto& [width, height] : {std::pair{1920u, 1080u}, {1280u, 800u}, {1080u, 1920u}})
        for (const auto kind : {Kind::flat, Kind::text, Kind::busy, Kind::noise})
            for (const auto room : rooms) {
                const auto picture = draw(width, height, kind);
                const auto began = GetTickCount64();
                const auto made = encode_picture(picture, room, always);
                const auto spent = GetTickCount64() - began;
                if (!made.jpeg) { check(kind == Kind::noise && made.steps == 9, "only pure noise may not fit at all"); continue; }
                check(made.jpeg.size() <= room && made.steps >= 1 && made.steps <= 9, "a picture fits its room");
                const auto& step = jpeg_steps[made.steps - 1];
                check(made.width == static_cast<std::uint32_t>(width * step.scale) && made.height == static_cast<std::uint32_t>(height * step.scale), "at one of the known sizes");
                const auto back = decode(made.jpeg.view());
                check(back.width == made.width && back.height == made.height, "and can be read");
                // Even a plain full HD picture takes 33 KB at full size, so the smallest room makes it step down.
                if (kind == Kind::flat) check((made.steps == 1 || (made.steps <= 3 && room < 33 * 1024 && width * height > 1'100'000)) && std::abs(back.bgr[0] - 120) < 4 && std::abs(back.bgr[1] - 60) < 4 && std::abs(back.bgr[2] - 30) < 4, "a simple screen keeps its full size and its colors: step " + std::to_string(made.steps) + ", " + std::to_string(back.bgr[0]) + " " + std::to_string(back.bgr[1]) + " " + std::to_string(back.bgr[2]));
                check(spent < 2'000, "in time");
                if (width == 1920) std::cout << "1920x1080 " << (kind == Kind::flat ? "plain" : kind == Kind::text ? "text" : kind == Kind::busy ? "busy" : "noise") << " in " << room / 1024 + 1 << " KiB: " << made.width << "x" << made.height << ", " << made.jpeg.size() << " bytes, " << spent << " ms\n";
            }
    // The first step that fits is the one used.
    const auto picture = draw(1280, 800, Kind::text);
    int last = 10;
    std::size_t before = 0;
    for (std::size_t room = 8 * 1024; room <= 256 * 1024; room *= 2) {
        const auto made = encode_picture(picture, room, always);
        const int steps = made.jpeg ? made.steps : 10;
        check(steps <= last && (!made.jpeg || made.jpeg.size() >= before / 8), "more room never gives a worse picture");
        last = steps;
        before = made.jpeg.size();
    }
    check(last <= 3 && encode_picture(draw(1280, 800, Kind::flat), 40 * 1024 - 73, always).steps == 1, "and enough room gives a good one, not step " + std::to_string(last));
    const auto tiny = encode_picture(draw(1, 1, Kind::flat), 4'096, always);
    check(tiny.jpeg && tiny.width == 1 && tiny.height == 1, "one pixel is a picture too");
    check(!encode_picture({}, 4'096, always).jpeg && !encode_picture(picture, 0, always).jpeg && !encode_picture(picture, max_host_media_bytes + 1, always).jpeg, "nothing comes from nothing, or from an impossible room");

    for (int allowed = 0; allowed < 12; ++allowed) { // It asks before every step, and stops at once.
        int asked = 0;
        const auto stopped = encode_picture(draw(640, 400, Kind::noise), 2'000, [&] { return asked++ < allowed; });
        check(!stopped.jpeg && asked <= allowed + 1, "a picture nobody wants any more is dropped at the next step");
    }
}

CaptureRef reference(std::uint32_t number, std::uint32_t generation = 1) {
    return {{"attempt", "connection", "binding", 1, 2'000'000}, 2, 5, secure_console::Desktop::winlogon, {generation, 1}, 1, {1, 0, 1, L"monitor", 0, 0, 640, 400, 1, 96}, number, GetTickCount64()};
}

EncodedPicture wait(PictureEncoder& encoder) {
    for (const auto until = GetTickCount64() + 10'000; GetTickCount64() < until; Sleep(0)) if (auto done = encoder.finished()) return std::move(*done);
    throw std::runtime_error("A picture was never encoded");
}

void ownership() {
    std::atomic<std::uint32_t> generation{1};
    PictureEncoder encoder([&](const CaptureRef& ref) { return ref.stamp.generation == generation; });
    const auto soon = [] { return GetTickCount64() + 2'000; };
    check(!encoder.begin(reference(1), {}, 40'000, soon()), "nothing is encoded without a picture");
    check(encoder.begin(reference(1), draw(640, 400, Kind::text), 40'000, soon()) && !encoder.begin(reference(2), draw(8, 8, Kind::flat), 40'000, soon()), "one picture at a time");
    const auto first = wait(encoder);
    check(first.jpeg && first.ref.number == 1 && !encoder.finished() && encoder.given_back(0), "it is handed over once");
    check(encoder.begin(reference(2), draw(640, 400, Kind::text), 40'000, GetTickCount64()) && !wait(encoder).jpeg, "a picture whose time is over is dropped, whatever was renewed");
    generation = 2;
    check(encoder.begin(reference(3), draw(640, 400, Kind::text), 40'000, soon()) && !wait(encoder).jpeg, "so is one of an earlier screen");
    for (int round = 0; round < 100; ++round) { // The screen changes somewhere in the middle.
        const auto own = generation.load();
        check(encoder.begin(reference(4 + round, own), draw(640, 400, Kind::busy, round), 20'000, soon()), "a picture begins");
        for (int spin = 0; spin < round * 400; ++spin) YieldProcessor();
        generation = own + 1;
        const auto done = wait(encoder);
        check(!done.jpeg || done.ref.stamp.generation == own, "a picture never changes its screen");
    }
    encoder.stop();
    check(encoder.given_back(1'000) && !encoder.begin(reference(999), draw(8, 8, Kind::flat), 40'000, soon()) && !encoder.finished(), "nothing works after a Stop");
}

// A codec that hangs. The Stop returns at once, says what is still out, and the owner is never asked again after it has gone.
void hangs() {
    for (const bool late : {true, false}) {
        struct Hung { HANDLE in = CreateEventW(nullptr, TRUE, FALSE, nullptr), out = CreateEventW(nullptr, TRUE, FALSE, nullptr); std::atomic<bool> gone{false}; std::atomic<int> asked_late{0}, over{0}; };
        const auto hung = std::make_shared<Hung>();
        auto encoder = std::make_unique<PictureEncoder>([hung](const CaptureRef&) { if (hung->gone) ++hung->asked_late; return true; },
            [hung](const Picture& picture, std::size_t room, const std::function<bool()>& wanted) {
                SetEvent(hung->in);
                WaitForSingleObject(hung->out, INFINITE);
                auto made = encode_picture(picture, room, wanted);
                ++hung->over;
                return made;
            });
        check(encoder->begin(reference(1), draw(320, 200, Kind::text), 40'000, GetTickCount64() + 60'000) && WaitForSingleObject(hung->in, 5'000) == WAIT_OBJECT_0, "a codec hangs");
        const auto began = GetTickCount64();
        encoder->stop();
        check(GetTickCount64() - began < 100 && !encoder->given_back(50) && !encoder->finished(), "a Stop does not wait for it, and does not call it clean");
        if (late) { SetEvent(hung->out); check(encoder->given_back(2'000) && !encoder->finished(), "a late result is thrown away"); }
        encoder.reset();
        hung->gone = true;
        check(GetTickCount64() - began < 3'000, "nor does closing");
        SetEvent(hung->out);
        for (int turn = 0; turn < 400 && !hung->over; ++turn) Sleep(5);
        Sleep(20);
        check(hung->over == 1 && !hung->asked_late, "and nobody is asked afterwards");
    }
}

// ---- A whole attempt: state machine, encoder and connection on one side, a careful viewer on the other.

struct Port final : TransportPort {
    Clock time{5'000, 1'700'000'000'000};
    std::vector<Bytes> media;
    std::size_t waiting = 0;
    int jump_at = 0; // At this question the clock has reached `jump_to`. Every question counts, also the one for the buffer.
    double jump_to = 0;
    void asked() { if (jump_at && !--jump_at) pass(jump_to - time.monotonic); }
    Clock now() override { asked(); return time; }
    bool connect(Lane, const SocketAddress&, std::string_view, std::string_view) override { return true; }
    bool send(Lane lane, bool text, Bytes data) override { if (lane == Lane::media && !text) media.push_back(std::move(data)); else if (lane == Lane::control) last_text.assign(data.begin(), data.end()); return true; }
    std::size_t buffered(Lane lane) override { asked(); return lane == Lane::media ? waiting : 0; }
    void close(Lane) override {}
    void pass(double ms) { time.monotonic += ms; time.wall += static_cast<std::int64_t>(ms); }
    std::string last_text;
};

struct Owner final : TransportObserver {
    std::function<bool(const staff_console::Message&)> take = [](const staff_console::Message&) { return true; };
    std::vector<staff_console::Message> got;
    bool evidence(Evidence, std::string_view) override { return true; }
    bool granted(const TransportGrant&) override { return true; }
    bool painted(std::int64_t) override { throw std::runtime_error("A console picture was reported as a plain one"); }
    bool input(View) override { throw std::runtime_error("Console input was reported as plain input"); }
    bool console(const staff_console::Message& message) override { got.push_back(message); return take(message); }
    void clean_up() override {}
    void ended(const TransportEnd& end) override { reason = end.reason; }
    std::string reason;
};

} // namespace

namespace frontera::staff_peer::crypto { bool viewer_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& host); }

namespace {

std::string token(std::uint8_t fill, std::size_t size = 32) { return to_base64url(Bytes(size, fill)); }
View view_of(std::string_view text) { return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}; }

struct Session {
    Port port;
    Owner owner;
    crypto::SigningPair authority, viewer_signing;
    crypto::KeyPair viewer;
    std::unique_ptr<PeerTransport> host;
    TransportScope scope;
    std::string digest;
    RecordSender to_host;
    RecordReceiver from_host;
    std::size_t read = 1; // The stream's header was first.
    std::int64_t host_lease = 0, viewer_lease = 0, nonces = 0;

    explicit Session(Payload payload = Payload::console) {
        crypto::make(authority); crypto::make(viewer); crypto::make(viewer_signing);
        scope = {token(1, 16), token(2), "https://viewer.example.com", fixed_host_origin, "wss://relay.example.net", to_base64url(authority.open), port.time.wall + 600'000};
        host = std::make_unique<PeerTransport>(std::move(*HostKeys::make()), port, owner, payload);
        check(host->start(scope, {scope, token(3), token(4)}), "a connection starts");
        host->opened(Lane::control);
        host->opened(Lane::media);
        const auto body = "{\"type\":\"frontera-manifest-v2\",\"sid\":\"" + scope.session + "\",\"binding\":\"" + scope.binding + "\",\"purpose\":\"staff\",\"viewerOrigin\":\"" + scope.viewer_origin + "\",\"hostOrigin\":\"" +
            scope.host_origin + "\",\"viewerKx\":\"" + to_base64url(viewer.open) + "\",\"hostKx\":\"" + host->exchange_key() + "\",\"viewerSign\":\"" + to_base64url(viewer_signing.open) + "\",\"hostSign\":\"" +
            host->signing_key() + "\",\"hardExpiryMs\":" + std::to_string(scope.hard_expiry) + "}";
        host->text(Lane::control, *sign_envelope(body, authority.secret));
        const auto manifest = crypto::sha256(view_of(body));
        digest = to_base64url(manifest);
        renew_host();
        host->text(Lane::control, "{\"type\":\"ready\"}");
        crypto::Secret<32> receive, send;
        crypto::Key key{};
        const auto own = from_base64url(host->exchange_key(), 32);
        std::copy(own->begin(), own->end(), key.begin());
        crypto::viewer_keys(receive, send, viewer, key);
        crypto::StreamHeader header{}, theirs{};
        std::copy(port.media.at(0).begin(), port.media.at(0).end(), theirs.begin());
        check(from_host.start(theirs, receive, manifest, StreamDirection::host_to_viewer, max_host_media_bytes) && to_host.start(header, send, manifest, StreamDirection::viewer_to_host, max_viewer_media_bytes), "streams");
        host->binary(Lane::media, header);
        renew_viewer(RecordKind::ready);
        check(host->phase() == TransportPhase::active, "both sides are ready");
        messages();
    }
    std::string lease(const char* role, std::int64_t sequence, const std::string& nonce) {
        return *sign_envelope("{\"type\":\"frontera-lease-v2\",\"digest\":\"" + digest + "\",\"role\":\"" + role + "\",\"seq\":" + std::to_string(sequence) + ",\"nonce\":\"" + nonce + "\",\"ttlMs\":3000,\"expiresMs\":" +
            std::to_string(port.time.wall + 3'000) + "}", authority.secret);
    }
    std::string nonce() { Bytes bytes(32, 9); ++nonces; for (int at = 0; at < 8; ++at) bytes[at] = static_cast<std::uint8_t>(nonces >> (8 * at) & 0xFF); return to_base64url(bytes); }
    double renewed = 0;
    void renew_host() { renewed = port.time.monotonic; const auto own = nonce(); host->text(Lane::control, "{\"type\":\"challenge\",\"nonce\":\"" + own + "\"}"); host->text(Lane::control, lease("host", ++host_lease, own)); }
    void record(RecordKind kind, View plain) { host->binary(Lane::media, *to_host.seal(kind, viewer_lease, plain)); }
    void renew_viewer(RecordKind kind = RecordKind::lease) { ++viewer_lease; record(kind, view_of(lease("viewer", viewer_lease, nonce()))); }
    void pass(double ms) { for (double left = ms; left > 0; left -= 1'000) { port.pass(std::min(left, 1'000.0)); host->tick(); if (host->phase() == TransportPhase::active) { renew_host(); renew_viewer(); } } }
    std::optional<staff_console::FrameRef> show(staff_console::Stamp stamp, View jpeg) { return host->send_console_picture(stamp, jpeg, port.time.monotonic + 2'000, [](const staff_console::FrameRef&) { return true; }); }
    void answer(const staff_console::Message& message) { record(message.op == staff_console::Op::input ? RecordKind::input : RecordKind::frame_ack, *staff_console::encode(message, staff_console::Direction::viewer_to_host)); }
    std::vector<staff_console::Message> messages() {
        std::vector<staff_console::Message> list;
        for (; read < port.media.size(); ++read) {
            const auto record = from_host.open(port.media[read]);
            check(record.has_value(), "the viewer reads every record");
            if (record->kind != RecordKind::frame) continue;
            const auto message = staff_console::decode(record->payload, staff_console::Direction::host_to_viewer);
            check(message.has_value(), "and every console message");
            list.push_back(*message);
        }
        return list;
    }
};

staff_console::Message message(staff_console::Op op, staff_console::Stamp stamp, const staff_console::FrameId& frame = {}) {
    staff_console::Message made;
    made.op = op;
    made.generation = stamp.generation;
    made.mapping = stamp.mapping;
    made.frame = frame;
    if (op == staff_console::Op::screen) { made.kind = staff_console::ScreenKind::sign_in; made.coverage = staff_console::Coverage::milepost_only; made.width = 640; made.height = 400; }
    if (op == staff_console::Op::input) { const std::string_view text = "{\"type\":\"release\"}"; made.input_sequence = 1; made.body.assign(text.begin(), text.end()); }
    return made;
}

void records() {
    using staff_console::Op;
    Session it;
    const Bytes jpeg(3'000, 7);
    check(!it.host->send_picture(jpeg) && !it.show({1, 1}, jpeg) && !it.host->send_screen(message(Op::screen, {1, 1})), "nothing is shown before a switch");
    check(it.host->send_switch(1) && !it.host->send_switch(1) && !it.show({1, 0}, jpeg), "a switch counts up");
    check(it.host->send_screen(message(Op::screen, {1, 1})) && !it.host->send_screen(message(Op::screen, {1, 2})), "a screen is announced once");
    check(it.host->picture_room() == 40 * 1024 - 73, "a picture has the budget less 73 bytes");
    const auto first = it.show({1, 1}, jpeg);
    check(first && !it.host->picture_room() && !it.show({1, 1}, jpeg), "one picture at a time");
    auto sent = it.messages();
    check(sent.size() == 3 && sent[2].op == Op::frame && sent[2].frame == first->id && sent[2].body == jpeg && *picture_sequence(first->id) == 1, "with one identifier, in one record");
    check(it.port.media.back().size() == jpeg.size() + 73, "and exactly the counted size");
    it.answer(message(Op::ack, {1, 1}, first->id));
    check(it.owner.got.size() == 1 && it.owner.got[0].op == Op::ack && it.host->picture_room() > 0, "the answer makes room");
    it.answer(message(Op::input, {1, 1}, first->id));
    check(it.owner.got.size() == 2 && it.owner.got[1].op == Op::input, "input is passed on with its picture");

    // A switch overtakes the answer to a picture. The late answer proves and settles nothing. Then comes the receipt.
    const auto second = it.show({1, 1}, jpeg);
    check(second && it.host->send_switch(2), "a switch with a picture on its way");
    it.answer(message(Op::ack, {1, 1}, second->id));
    it.answer(message(Op::input, {1, 1}, second->id));
    check(it.owner.got.size() == 2 && it.host->phase() == TransportPhase::active, "a late answer is nobody's answer, and so is a late key");
    it.answer(message(Op::cleared, {1, 1}, second->id));
    check(it.owner.got.size() == 3 && it.owner.got[2].op == Op::cleared, "the receipt is passed on");
    check(it.host->send_screen(message(Op::screen, {2, 2})) && !it.show({1, 1}, jpeg) && it.show({2, 2}, jpeg), "a picture of the old screen can never be sent");
    it.answer(message(Op::cleared, {1, 1}, second->id));
    check(it.owner.reason.empty() && it.host->phase() == TransportPhase::stopping, "a receipt counts once");

    // Answers that match nothing that was sent.
    const std::vector<std::pair<std::string, std::function<void(Session&, const staff_console::FrameRef&)>>> faults{
        {"another number", [](Session& s, const auto& ref) { auto id = ref.id; id[20] ^= 1; s.answer(message(Op::ack, ref.stamp, id)); }},
        {"another screen", [](Session& s, const auto& ref) { s.answer(message(Op::ack, {ref.stamp.generation, 9}, ref.id)); }},
        {"a receipt without a switch", [](Session& s, const auto& ref) { s.answer(message(Op::cleared, ref.stamp, ref.id)); }},
        {"input in an answer record", [](Session& s, const auto& ref) { s.record(RecordKind::frame_ack, *staff_console::encode(message(Op::input, ref.stamp, ref.id), staff_console::Direction::viewer_to_host)); }},
        {"an answer in an input record", [](Session& s, const auto& ref) { s.record(RecordKind::input, *staff_console::encode(message(Op::ack, ref.stamp, ref.id), staff_console::Direction::viewer_to_host)); }},
        {"a plain answer", [](Session& s, const auto& ref) { s.record(RecordKind::frame_ack, ref.id); }},
        {"input before a picture was painted", [](Session& s, const auto& ref) { s.answer(message(Op::input, ref.stamp, ref.id)); }},
        {"input for a screen that does not exist yet", [](Session& s, const auto& ref) { s.answer(message(Op::input, {ref.stamp.generation + 1, 1}, ref.id)); }},
        {"a picture from the viewer", [](Session& s, const auto&) { s.record(RecordKind::frame, Bytes(50, 1)); }}};
    for (const auto& [what, act] : faults) {
        Session one;
        one.host->send_switch(1);
        one.host->send_screen(message(Op::screen, {1, 1}));
        act(one, *one.show({1, 1}, jpeg));
        check(one.host->phase() == TransportPhase::stopping && one.owner.got.empty(), what + " ends the connection");
    }
    { // The very first picture, its answer and a click all cross the first switch. The new screen goes on, and waits for its own.
        Session crossed;
        crossed.host->send_switch(1);
        crossed.host->send_screen(message(Op::screen, {1, 1}));
        const auto old = crossed.show({1, 1}, jpeg);
        crossed.host->send_switch(2);
        crossed.answer(message(Op::ack, {1, 1}, old->id));
        crossed.answer(message(Op::input, {1, 1}, old->id));
        crossed.host->send_screen(message(Op::screen, {2, 2}));
        crossed.answer(message(Op::input, {1, 1}, old->id));
        check(crossed.owner.got.empty() && crossed.host->phase() == TransportPhase::active, "nothing that crossed the first switch counts or ends anything");
        const auto own = crossed.show({2, 2}, jpeg);
        auto wrong = crossed.host->phase() == TransportPhase::active;
        crossed.answer(message(Op::input, {2, 2}, own->id));
        check(wrong && crossed.owner.got.empty() && crossed.host->phase() == TransportPhase::stopping, "but a key on the new screen before its picture was painted still ends it");
    }
    { // Who decides, and when.
        Session own;
        own.host->send_switch(1);
        own.host->send_screen(message(Op::screen, {1, 1}));
        own.messages();
        int asked = 0;
        const auto yes = [&](const staff_console::FrameRef&) { ++asked; return true; };
        const auto until = own.port.time.monotonic + 2'000;
        check(!own.host->send_console_picture({1, 1}, jpeg, until, [&](const staff_console::FrameRef&) { ++asked; return false; }) && asked == 1 && own.messages().empty(), "a refused picture is not sent");
        own.pass(1'999);
        check(own.host->phase() == TransportPhase::active, "the leases are live");
        const auto shown = own.host->send_console_picture({1, 1}, jpeg, until, yes);
        check(shown && asked == 2 && own.messages().size() == 1 && *picture_sequence(shown->id) == 1, "a picture counts until it is two seconds old");
        own.answer(message(Op::ack, {1, 1}, shown->id));
        own.port.pass(1);
        check(!own.host->send_console_picture({1, 1}, jpeg, until, yes) && asked == 2 && own.messages().empty() && own.host->phase() == TransportPhase::active, "and then nobody is even asked");
        Session late;
        late.host->send_switch(1);
        late.host->send_screen(message(Op::screen, {1, 1}));
        late.messages();
        check(!late.host->send_console_picture({1, 1}, jpeg, late.port.time.monotonic + 5, [&](const staff_console::FrameRef&) { late.port.pass(5); return true; }) && late.messages().empty() &&
              late.host->phase() == TransportPhase::stopping, "a picture that was accepted and could not be sent any more ends the attempt");
        int questions = 0;
        for (int at = 1; at < 200; ++at) { // Two seconds pass at each single point between the acceptance and the send.
            Session slow;
            slow.host->send_switch(1);
            slow.host->send_screen(message(Op::screen, {1, 1}));
            slow.pass(1'000);
            const auto before = slow.port.media.size();
            const auto by = slow.port.time.monotonic + 900;
            const bool gone = slow.host->send_console_picture({1, 1}, jpeg, by, [&](const staff_console::FrameRef&) { slow.port.jump_at = at; slow.port.jump_to = by; return true; }).has_value();
            if (slow.port.time.monotonic < by) { check(gone && slow.port.media.size() == before + 1, "nothing was late, so it is sent"); break; }
            // The last question is for the time it was sent at. Before that, nothing may leave any more.
            const bool sent_before = slow.port.media.size() == before + 1;
            check(gone == sent_before && (gone ? slow.host->phase() == TransportPhase::active : slow.host->phase() == TransportPhase::stopping), "a picture is either sent in time or ends the attempt");
            if (gone) check(slow.port.jump_at == 0 && questions >= 6, "only after the last decision");
            else ++questions;
        }
        check(questions >= 6, "every point was tried: " + std::to_string(questions));
        Session stopped;
        stopped.host->send_switch(1);
        stopped.host->send_screen(message(Op::screen, {1, 1}));
        stopped.messages();
        check(!stopped.host->send_console_picture({1, 1}, jpeg, stopped.port.time.monotonic + 2'000, [&](const staff_console::FrameRef&) { stopped.host->stop(); return true; }) && stopped.messages().empty(), "and a Stop in between wins");
    }
    Session plain(Payload::pictures);
    check(!plain.host->send_switch(1) && plain.host->send_picture(jpeg), "plain pictures work as before, without console messages");
}

void limits() {
    using staff_console::Op;
    const Bytes jpeg(3'000, 7);
    const auto ends = [&](const char* what, double ms, const std::function<void(Session&)>& until) {
        for (const double offset : {-1.0, 0.0}) {
            Session it;
            until(it);
            it.pass(ms + offset);
            check((it.host->phase() == TransportPhase::active) == (offset < 0), std::string(what) + " is limited to the millisecond");
        }
    };
    const auto shown = [&](Session& it) { it.host->send_switch(1); it.host->send_screen(message(Op::screen, {1, 1})); it.answer(message(Op::ack, {1, 1}, it.show({1, 1}, jpeg)->id)); };
    ends("a screen without a picture", first_frame_ms, [&](Session& it) { it.host->send_switch(1); it.host->send_screen(message(Op::screen, {1, 1})); });
    ends("a picture without an answer", outstanding_frame_ms, [&](Session& it) { it.host->send_switch(1); it.host->send_screen(message(Op::screen, {1, 1})); it.show({1, 1}, jpeg); });
    ends("a picture nobody replaced", visible_frame_ms, shown);
    Session between;
    shown(between);
    between.host->send_switch(2);
    between.pass(60'000);
    check(between.host->phase() == TransportPhase::active, "between screens only the leases count");
    between.host->send_screen(message(Op::screen, {2, 2}));
    between.pass(first_frame_ms);
    check(between.host->phase() == TransportPhase::stopping, "and a new screen starts its own time");
}

// The state machine decides, the encoder fits the picture, the connection carries it, and the viewer answers. Screens change in
// the middle of everything. Nothing of an old screen is ever painted after the switch, and every debt is paid by a real receipt.
void attempts() {
    using staff_console::Op;
    int shown = 0, cleared = 0, dropped = 0, late = 0, old = 0;
    for (int round = 0; round < 60; ++round) {
        Session it;
        std::atomic<std::uint32_t> current{0};
        PictureEncoder encoder([&](const CaptureRef& ref) { return ref.stamp.generation == current; });
        const staff_console::Scope scope{"attempt", "connection", "binding", 1, 2'000'000'000'000};
        const auto now = [&] { return static_cast<staff_console::Time>(it.port.time.monotonic); };
        staff_console::ConsoleState state(scope, now(), now() + 500'000);
        state.authority(now(), scope, true, true);
        it.owner.take = [&](const staff_console::Message& got) {
            const staff_console::FrameRef frame{{got.generation, got.mapping}, got.frame};
            if (got.op == Op::ack) check(state.ack(now(), frame), "an answer that the connection passes on is a real one");
            if (got.op == Op::cleared) cleared += state.cleared(now(), frame);
            return true;
        };
        staff_console::Observation seen{true, 2, staff_console::Lock::locked, 1, false, staff_console::Desktop::winlogon, false, 1, 5, 1, 640, 400, staff_console::Coverage::milepost_only};
        std::uint32_t viewer_generation = 0;
        std::optional<staff_console::FrameRef> received;
        const auto viewer = [&](bool paints) { // Reads everything, in order.
            for (const auto& got : it.messages()) {
                const staff_console::Stamp stamp{got.generation, got.mapping};
                if (got.op == Op::screen_switch) {
                    viewer_generation = got.generation;
                    if (received) it.answer(message(Op::cleared, received->stamp, received->id));
                    received.reset();
                } else if (got.op == Op::frame) {
                    check(got.generation == viewer_generation, "a picture only ever comes for the screen that the viewer was told");
                    const auto picture = decode(got.body);
                    check(picture.bgr[0] / 16 == static_cast<int>(got.generation % 16), "and it shows that screen");
                    received = staff_console::FrameRef{stamp, got.frame};
                    if (paints) { it.answer(message(Op::ack, stamp, got.frame)); ++shown; }
                }
            }
        };
        std::uint32_t announced = 0, number = 0;
        for (int step = 0; step < 12; ++step) {
            seen.context = static_cast<std::uint32_t>(step + 1); // Another sign-in page.
            state.observe(now(), scope, seen);
            current = state.stamp().generation;
            if (announced != current) { check(it.host->send_switch(current), "the switch goes first"); announced = current; }
            const bool slow = (round + step) % 3 == 0; // The viewer reads the switch before it has answered the last picture, or after.
            if (slow) { it.port.pass(40); viewer(false); } else viewer(true);
            for (const auto kind : {staff_console::Owed::helper, staff_console::Owed::peer}) state.settle(now(), scope, current - 1, kind, true);
            if (!state.screen(now())) { check(false, "the new screen opens once everything was given back"); }
            auto screen = message(Op::screen, state.stamp());
            check(it.host->send_screen(screen), "and is announced");
            const auto begun = it.port.time.monotonic;
            const auto capture = state.begin_capture(now(), state.stamp());
            auto ref = reference(++number, current);
            ref.stamp = state.stamp();
            Picture drawn;
            drawn.reserve(640, 400);
            std::fill(drawn.pixels().begin(), drawn.pixels().end(), static_cast<std::uint8_t>(current % 16 * 16 + 8));
            check(encoder.begin(ref, std::move(drawn), it.host->picture_room(), GetTickCount64() + 2'000), "a picture is encoded");
            if ((round + step) % 4 == 1) current = 0; // The screen is gone before the encoder is done.
            auto done = wait(encoder);
            state.end_capture(now(), scope, capture, static_cast<bool>(done.jpeg));
            it.port.pass(30);
            if (done.jpeg && (round + step) % 5) {
                const bool aged = (round * 12 + step) % 17 == 3; // The encoder took two seconds. The leases are still live.
                if (aged) { it.pass(1'900); state.tick(now()); }
                const auto accept = [&](const staff_console::FrameRef& frame) { return state.frame(now(), scope, capture, frame); };
                if (aged) {
                    const auto before = it.port.media.size();
                    check(!it.host->send_console_picture(ref.stamp, done.jpeg.view(), begun + 5'000, [&](const auto& frame) { it.port.pass(begun + 2'000 - it.port.time.monotonic); return accept(frame); }) &&
                          !it.host->send_console_picture(ref.stamp, done.jpeg.view(), begun + 2'000, accept) && it.port.media.size() == before, "an old picture is refused by its owner and by the connection");
                    state.return_capture(now(), scope, capture);
                    ++old;
                    continue;
                }
                check(it.host->send_console_picture(ref.stamp, done.jpeg.view(), begun + 2'000, accept).has_value(), "the same picture counts on both sides");
                if ((round + step) % 2) viewer(true); else ++late; // Otherwise it is still on its way when the screen changes.
            } else { ++dropped; if (done.jpeg) state.return_capture(now(), scope, capture); }
            if (it.port.time.monotonic - it.renewed >= 1'000) { it.renew_host(); it.renew_viewer(); }
            it.port.pass(270);
            check(state.reason() == staff_console::End::none && it.host->phase() == TransportPhase::active, "the attempt goes on: round " + std::to_string(round) + " step " + std::to_string(step) + ", state " + std::to_string(static_cast<int>(state.reason())) + ", connection " + it.owner.reason + " " + std::to_string(static_cast<int>(it.host->phase())));
        }
    }
    check(shown > 100 && cleared > 50 && dropped > 50 && late > 100 && old > 10, "every path was taken: " + std::to_string(shown) + ", " + std::to_string(cleared) + ", " + std::to_string(dropped) + ", " + std::to_string(late) + ", " + std::to_string(old));
}

} // namespace

int main() {
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) || !crypto::ready()) return 1;
    try {
        sizes();
        ownership();
        hangs();
        records();
        limits();
        attempts();
        std::cout << "Frontera console pictures (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera console pictures (native) failed: " << error.what() << '\n';
        return 1;
    }
}
