#pragma once

// For tests: the relay's authority and a careful viewer, around one real PeerTransport. Nothing leaves this process.

#include "../../../native/staff_peer_transport.hpp"

#define NOMINMAX
#include <windows.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace frontera::staff_peer::crypto { bool viewer_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& host); }

namespace frontera::staff_peer::testing {

inline void need(bool passed, const char* what) { if (!passed) throw std::runtime_error(what); }

struct Decoded { UINT width = 0, height = 0; std::vector<std::uint8_t> bgr; };
inline Decoded decode_jpeg(std::span<const std::uint8_t> jpeg) {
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

struct Port final : TransportPort {
    Clock time{5'000, 1'700'000'000'000};
    std::vector<Bytes> media;
    std::vector<double> sent_at, leaves_by; // For each of them.
    std::size_t waiting = 0;
    int jump_at = 0; // At this question the clock has reached `jump_to`. Every question counts, also the one for the buffer.
    double jump_to = 0;
    void asked() { if (jump_at && !--jump_at) pass(jump_to - time.monotonic); }
    std::int64_t pc_offset = 0; // Only this PC. The relay still signs with time.wall.
    Clock sample() override { asked(); return {time.monotonic, time.wall + pc_offset}; }
    bool connect(Lane, const SocketAddress&, std::string_view, std::string_view) override { return true; }
    bool send(Lane lane, bool text, Bytes data, double until) override { if (time.monotonic >= until) return false; if (lane == Lane::media && !text) { media.push_back(std::move(data)); sent_at.push_back(time.monotonic); leaves_by.push_back(until); } else if (lane == Lane::control) last_text.assign(data.begin(), data.end()); return true; }
    std::size_t buffered(Lane lane) override { asked(); return lane == Lane::media ? waiting : 0; }
    void close(Lane) override {}
    void pass(double ms) { time.monotonic += ms; time.wall += static_cast<std::int64_t>(ms); }
    std::string last_text;
};

inline std::string token(std::uint8_t fill, std::size_t size = 32) { return to_base64url(Bytes(size, fill)); }
inline View view_of(std::string_view text) { return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}; }

struct Relay {
    Port& port;
    PeerTransport* host = nullptr;
    crypto::SigningPair authority, viewer_signing;
    crypto::KeyPair viewer;
    TransportScope scope;
    std::string digest;
    RecordSender to_host;
    RecordReceiver from_host;
    std::size_t read = 1; // The stream's header was first.
    crypto::Digest manifest{};
    std::uint32_t painted_ms = 0; // What the viewer says about the age of its picture, with the next event.
    std::uint8_t nonces_of_pictures = 0;
    std::int64_t host_lease = 0, viewer_lease = 0, nonces = 0;

    bool console;

    std::int64_t ttl; // Of every lease.
    std::function<void(std::function<void()>)> by_media; // How the viewer's records reach the host. At once, unless a test has a line of its own.

    explicit Relay(Port& to, bool screens = true) : port(to), console(screens), ttl(screens ? staff_console::timing::lease_ms : max_lease_ms) {
        crypto::make(authority); crypto::make(viewer); crypto::make(viewer_signing);
        scope = {token(1, 16), token(2), "https://viewer.example.com", fixed_host_origin, "wss://relay.example.net", to_base64url(authority.open), port.time.wall + 600'000};
    }
    // Takes a started connection to the point where both sides are ready.
    void join(PeerTransport& started) {
        host = &started;
        host->opened(Lane::control);
        host->opened(Lane::media);
        const auto body = "{\"type\":\"frontera-manifest-v2\",\"sid\":\"" + scope.session + "\",\"binding\":\"" + scope.binding + "\",\"purpose\":\"staff\",\"viewerOrigin\":\"" + scope.viewer_origin + "\",\"hostOrigin\":\"" +
            scope.host_origin + "\",\"viewerKx\":\"" + to_base64url(viewer.open) + "\",\"hostKx\":\"" + host->exchange_key() + "\",\"viewerSign\":\"" + to_base64url(viewer_signing.open) + "\",\"hostSign\":\"" +
            host->signing_key() + "\",\"hardExpiryMs\":" + std::to_string(scope.hard_expiry) + (console ? ",\"payload\":\"frontera_console_v2\"}" : "}");
        host->text(Lane::control, *sign_envelope(body, authority.secret));
        manifest = crypto::sha256(view_of(body));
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
        need(from_host.start(theirs, receive, manifest, StreamDirection::host_to_viewer, max_host_media_bytes) && to_host.start(header, send, manifest, StreamDirection::viewer_to_host, max_viewer_media_bytes), "streams");
        host->binary(Lane::media, header);
        renew_viewer(RecordKind::ready);
        need(host->phase() == TransportPhase::active, "both sides are ready");
    }
    std::string lease(const char* role, std::int64_t sequence, const std::string& nonce) {
        return *sign_envelope("{\"type\":\"frontera-lease-v2\",\"digest\":\"" + digest + "\",\"role\":\"" + role + "\",\"seq\":" + std::to_string(sequence) + ",\"nonce\":\"" + nonce + "\",\"ttlMs\":" + std::to_string(ttl) + ",\"expiresMs\":" +
            std::to_string(port.time.wall + ttl) + "}", authority.secret);
    }
    std::string nonce() { Bytes bytes(32, 9); ++nonces; for (int at = 0; at < 8; ++at) bytes[at] = static_cast<std::uint8_t>(nonces >> (8 * at) & 0xFF); return to_base64url(bytes); }
    double renewed = 0;
    void renew_host() { renewed = port.time.monotonic; const auto own = nonce(); host->text(Lane::control, "{\"type\":\"challenge\",\"nonce\":\"" + own + "\"}"); if (joining_or_active()) host->text(Lane::control, lease("host", ++host_lease, own)); } // Only a question that was answered gets a lease.
    bool joining_or_active() const { return host->phase() == TransportPhase::joining || host->phase() == TransportPhase::active; }
    void record(RecordKind kind, View plain) {
        auto packet = *to_host.seal(kind, viewer_lease, plain);
        if (by_media) by_media([this, packet = std::move(packet)] { host->binary(Lane::media, packet); });
        else host->binary(Lane::media, packet);
    }
    void renew_viewer(RecordKind kind = RecordKind::lease) { ++viewer_lease; record(kind, view_of(lease("viewer", viewer_lease, nonce()))); }
    void pass(double ms) { for (double left = ms; left > 0; left -= 1'000) { port.pass(std::min(left, 1'000.0)); host->tick(); if (host->phase() == TransportPhase::active) { renew_host(); renew_viewer(); } } }
    std::optional<staff_console::FrameRef> show(staff_console::Stamp stamp, View jpeg) { return host->send_console_picture(stamp, jpeg, nonce_of_picture(), port.time.monotonic + 2'000, [](const staff_console::FrameRef&) { return true; }); }
    std::array<std::uint8_t, 16> nonce_of_picture() { std::array<std::uint8_t, 16> made{}; made.fill(static_cast<std::uint8_t>(++nonces_of_pictures ? nonces_of_pictures : ++nonces_of_pictures)); return made; }
    Bytes sign(const staff_console::Message& message, const crypto::SigningPair* by = nullptr) {
        const auto inner = *staff_console::encode(message, staff_console::Direction::viewer_to_host);
        Bytes proof(staff_console::proof_magic.begin(), staff_console::proof_magic.end());
        staff_console::detail::write32(proof, message.op == staff_console::Op::input ? painted_ms : 0);
        proof.insert(proof.end(), inner.begin(), inner.end());
        proof.resize(proof.size() + staff_console::signature_bytes);
        crypto::Signature signature{};
        need(crypto::sign(signature, staff_console::SignedText(manifest, proof).view(), (by ? *by : viewer_signing).secret), "the viewer signs");
        std::copy(signature.begin(), signature.end(), proof.end() - staff_console::signature_bytes);
        return proof;
    }
    void answer(const staff_console::Message& message) { record(message.op == staff_console::Op::input ? RecordKind::input : RecordKind::frame_ack, sign(message)); }
    std::vector<staff_console::Message> messages(std::size_t arrived = static_cast<std::size_t>(-1)) { // So many packets have arrived.
        std::vector<staff_console::Message> list;
        for (; read < std::min(arrived, port.media.size()); ++read) {
            const auto record = from_host.open(port.media[read]);
            need(record.has_value(), "the viewer reads every record");
            if (record->kind != RecordKind::frame) continue;
            const auto message = staff_console::decode(record->payload, staff_console::Direction::host_to_viewer);
            need(message.has_value(), "and every console message");
            list.push_back(*message);
        }
        return list;
    }
    std::string stop_notice(std::int64_t life = 2'500) const {
        return *sign_envelope("{\"type\":\"frontera-stop-v2\",\"digest\":\"" + digest + "\",\"challenge\":\"" + token(8) + "\",\"deadlineMs\":" + std::to_string(port.time.wall + life) + "}", authority.secret);
    }
    std::string ended_notice(const std::string& reason, bool confirmed) const {
        return *sign_envelope("{\"type\":\"frontera-ended-v2\",\"digest\":\"" + digest + "\",\"reason\":\"" + reason + "\",\"confirmed\":" + (confirmed ? "true" : "false") + ",\"endedMs\":" + std::to_string(port.time.wall) + "}", authority.secret);
    }
    bool stopped_signed() const { // The host's last word on the control lane is its signed "everything came back".
        crypto::Key key{};
        const auto own = from_base64url(host->signing_key(), 32);
        std::copy(own->begin(), own->end(), key.begin());
        const auto envelope = open_envelope(port.last_text, key);
        return envelope && envelope->fields.text("type") && *envelope->fields.text("type") == "frontera-stopped-v2" && *envelope->fields.text("challenge") == token(8) && *envelope->fields.text("digest") == digest;
    }
};

} // namespace frontera::staff_peer::testing
