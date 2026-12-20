#pragma once

// The host's side of Frontera's v2 connection records: strict JSON, signed authority messages and encrypted media records.
// web/src/tunnel-records.ts is the reference, and transport_vectors.txt holds both to the same answers. Nothing here knows the
// time, a socket or a screen.

#include "staff_peer_crypto.hpp"

#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace frontera::staff_peer {

inline constexpr std::size_t max_host_media_bytes = 262'144, max_viewer_media_bytes = 16'384;
inline constexpr std::size_t max_wire_bytes = 8'192, max_body_bytes = 4'096, max_evidence_bytes = 2'048;
inline constexpr std::size_t max_json_depth = 32, frame_id_bytes = 24, record_prefix_bytes = 19;
inline constexpr std::int64_t max_safe_integer = 9'007'199'254'740'991;
inline constexpr std::int64_t max_lease_ms = 3'000; // Of every session but one that follows the Windows screen, see staff_console::timing.

// ---- text

struct JsonValue {
    enum class Kind { text, number, boolean, other } kind = Kind::other;
    std::string text;
    double number = 0;
    bool flag = false;
    bool whole = false;
};

// The fields of one object, each name once. Nested values are checked and then forgotten.
class JsonObject {
public:
    // Refuses malformed UTF-8, repeated names at any level, too much nesting and anything after the object.
    static std::optional<JsonObject> parse(std::string_view raw, std::size_t max_bytes);

    bool whole_numbers() const;
    bool exactly(std::initializer_list<std::string_view> names) const;
    const std::string* text(std::string_view name) const;
    std::optional<std::int64_t> positive(std::string_view name) const; // A whole number from 1 to 2^53 - 1.
    std::optional<bool> flag(std::string_view name) const;

private:
    const JsonValue* find(std::string_view name) const;
    std::vector<std::pair<std::string, JsonValue>> fields_;
};

bool valid_utf8(View bytes);
std::string to_base64url(View bytes);
// Only the one canonical spelling, of exactly this many bytes.
std::optional<Bytes> from_base64url(std::string_view text, std::size_t bytes);
std::optional<Bytes> from_base64url_up_to(std::string_view text, std::size_t max_bytes);
std::optional<crypto::Key> key_from(std::string_view text); // Never all zero.

// ---- signed messages

struct Envelope { Bytes body; JsonObject fields; };
std::optional<Envelope> open_envelope(std::string_view raw, const crypto::Key& signer);
std::optional<std::string> sign_envelope(std::string_view body, const crypto::Secret<64>& secret);

struct ServerMessage {
    enum class Kind { invalid, challenge, ready, signed_message } kind = Kind::invalid;
    std::string nonce;
};
ServerMessage read_server_message(std::string_view raw);

// What the Agent verified before it handed the connection over. Every message must agree with it.
struct TransportScope {
    std::string session, binding, viewer_origin, host_origin, socket_target, authority_key;
    std::int64_t hard_expiry = 0;
    bool operator==(const TransportScope&) const = default;
};

struct Manifest {
    crypto::Digest digest{};
    std::string digest_text;
    crypto::Key viewer_exchange{}, viewer_signing{};
    std::string direct_pair{};
};
// A session that follows the Windows screen names that in one more signed field. One kind is never taken for the other.
std::optional<Manifest> read_manifest(const Envelope& envelope, const TransportScope& expected, std::string_view own_exchange, std::string_view own_signing, std::int64_t now, bool console, bool v3 = false);

struct Lease { std::int64_t sequence = 0, ttl_ms = 0, expires = 0; std::string nonce; };
std::optional<Lease> read_lease(const JsonObject& fields, std::string_view digest, std::string_view role, std::int64_t hard_expiry, std::int64_t after, std::int64_t longest = max_lease_ms);

struct StopNotice { std::string challenge; std::int64_t deadline = 0; };
std::optional<StopNotice> read_stop(const JsonObject& fields, std::string_view digest, std::int64_t hard_expiry);

struct EndedNotice { std::string reason; bool confirmed = false; std::int64_t at = 0; };
std::optional<EndedNotice> read_ended(const JsonObject& fields, std::string_view digest);

// ---- encrypted records

enum class RecordKind : std::uint8_t { ready = 1, lease = 2, frame = 3, frame_ack = 4, input = 5 };
enum class StreamDirection : std::uint8_t { viewer_to_host = 1, host_to_viewer = 2 };

struct MediaRecord { // Wiped, because what a viewer sends can be a password.
    RecordKind kind{};
    std::int64_t index = 0, lease = 0;
    Bytes payload;
    MediaRecord() = default;
    MediaRecord(RecordKind of, std::int64_t at, std::int64_t under) : kind(of), index(at), lease(under) {}
    ~MediaRecord() { if (!payload.empty()) crypto::wipe(payload.data(), payload.size()); }
    MediaRecord(MediaRecord&&) = default;
    MediaRecord& operator=(MediaRecord&&) = default;
};

class RecordSender {
public:
    bool start(crypto::StreamHeader& header, const crypto::Secret<32>& key, const crypto::Digest& manifest, StreamDirection direction, std::size_t max_packet);
    static constexpr std::size_t packet_bytes(std::size_t plain) { return record_prefix_bytes + plain + crypto::stream_extra_bytes; }
    std::optional<Bytes> seal(RecordKind kind, std::int64_t lease, View plain);

private:
    crypto::Stream stream_;
    crypto::Digest manifest_{};
    StreamDirection direction_{};
    std::size_t max_packet_ = 0;
    std::int64_t next_ = 0;
};

class RecordReceiver {
public:
    bool start(const crypto::StreamHeader& header, const crypto::Secret<32>& key, const crypto::Digest& manifest, StreamDirection direction, std::size_t max_packet);
    std::int64_t expected() const { return expected_; }
    std::optional<MediaRecord> open(View packet); // Only the next one in order.

private:
    crypto::Stream stream_;
    crypto::Digest manifest_{};
    StreamDirection direction_{};
    std::size_t max_packet_ = 0;
    std::int64_t expected_ = 0;
};

using PictureId = std::array<std::uint8_t, frame_id_bytes>; // A number, then 16 random bytes that are not all zero.
PictureId make_picture_id(std::int64_t sequence);
std::optional<PictureId> picture_id_of(std::int64_t sequence, const std::array<std::uint8_t, 16>& nonce); // With random bytes that somebody else has made.
std::optional<std::int64_t> picture_sequence(View id);

} // namespace frontera::staff_peer
