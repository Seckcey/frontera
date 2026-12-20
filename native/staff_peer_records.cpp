#include "staff_peer_records.hpp"
#include "staff_console_protocol.hpp"
#include "staff_direct_contract.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <iterator>
#include <limits>

namespace frontera::staff_peer {
namespace {

View view_of(std::string_view text) { return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}; }
std::string_view text_of(View bytes) { return {reinterpret_cast<const char*>(bytes.data()), bytes.size()}; }
bool all_zero(View bytes) { return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t byte) { return byte == 0; }); }

void append_utf8(std::string& into, std::uint32_t point) {
    const auto more = [&](int shift) { into.push_back(static_cast<char>(0x80 | (point >> shift & 0x3F))); };
    if (point < 0x80) into.push_back(static_cast<char>(point));
    else if (point < 0x800) { into.push_back(static_cast<char>(0xC0 | point >> 6)); more(0); }
    else if (point < 0x10000) { into.push_back(static_cast<char>(0xE0 | point >> 12)); more(6); more(0); }
    else { into.push_back(static_cast<char>(0xF0 | point >> 18)); more(12); more(6); more(0); }
}

using Fields = std::vector<std::pair<std::string, JsonValue>>;

class JsonReader {
public:
    explicit JsonReader(std::string_view text) : text_(text) {}

    bool whole_object(Fields& fields) {
        space();
        if (!object(&fields, 1)) return false;
        space();
        return at_ == text_.size();
    }

private:
    bool peek(char wanted) const { return at_ < text_.size() && text_[at_] == wanted; }
    bool take(char wanted) { if (!peek(wanted)) return false; ++at_; return true; }
    bool take(std::string_view wanted) { if (!text_.substr(at_).starts_with(wanted)) return false; at_ += wanted.size(); return true; }
    void space() { while (at_ < text_.size() && (text_[at_] == ' ' || text_[at_] == '\t' || text_[at_] == '\n' || text_[at_] == '\r')) ++at_; }
    bool digit() const { return at_ < text_.size() && text_[at_] >= '0' && text_[at_] <= '9'; }
    bool digits() { if (!digit()) return false; while (digit()) ++at_; return true; }

    bool object(Fields* keep, std::size_t depth) {
        if (depth > max_json_depth || !take('{')) return false;
        Fields own;
        Fields& fields = keep ? *keep : own;
        space();
        if (take('}')) return true;
        for (;;) {
            space();
            std::string name;
            if (!string(name) || std::any_of(fields.begin(), fields.end(), [&](const auto& field) { return field.first == name; })) return false;
            space();
            JsonValue value;
            if (!take(':') || !read(value, depth)) return false;
            fields.emplace_back(std::move(name), std::move(value));
            space();
            if (take('}')) return true;
            if (!take(',')) return false;
        }
    }

    bool array(std::size_t depth) {
        if (depth > max_json_depth || !take('[')) return false;
        space();
        if (take(']')) return true;
        for (;;) {
            JsonValue value;
            if (!read(value, depth)) return false;
            space();
            if (take(']')) return true;
            if (!take(',')) return false;
        }
    }

    bool read(JsonValue& value, std::size_t depth) {
        space();
        if (peek('{')) return object(nullptr, depth + 1);
        if (peek('[')) return array(depth + 1);
        if (peek('"')) { value.kind = JsonValue::Kind::text; return string(value.text); }
        if (take("true")) { value.kind = JsonValue::Kind::boolean; value.flag = true; return true; }
        if (take("false")) { value.kind = JsonValue::Kind::boolean; return true; }
        if (take("null")) return true;
        const auto from = at_;
        take('-');
        if (!take('0') && !digits()) return false;
        if (digit()) return false; // A zero in front.
        if (take('.') && !digits()) return false;
        if (take('e') || take('E')) { if (!take('+')) take('-'); if (!digits()) return false; }
        value.kind = JsonValue::Kind::number;
        value.whole = text_.substr(from, at_ - from).find_first_not_of("0123456789") == std::string_view::npos;
        const auto parsed = std::from_chars(text_.data() + from, text_.data() + at_, value.number);
        if (parsed.ec != std::errc{}) value.number = std::numeric_limits<double>::infinity(); // Valid JSON, but never a number we use.
        return true;
    }

    std::optional<std::uint32_t> hex4() {
        std::uint32_t value = 0;
        if (text_.size() - at_ < 4) return std::nullopt;
        for (int index = 0; index < 4; ++index) {
            const char c = text_[at_++];
            const int digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (digit < 0) return std::nullopt;
            value = value << 4 | static_cast<std::uint32_t>(digit);
        }
        return value;
    }

    bool string(std::string& into) {
        if (!take('"')) return false;
        while (at_ < text_.size()) {
            const char c = text_[at_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) return false;
            if (c != '\\') { into.push_back(c); continue; }
            if (at_ == text_.size()) return false;
            switch (text_[at_++]) {
            case '"': into.push_back('"'); break;
            case '\\': into.push_back('\\'); break;
            case '/': into.push_back('/'); break;
            case 'b': into.push_back('\b'); break;
            case 'f': into.push_back('\f'); break;
            case 'n': into.push_back('\n'); break;
            case 'r': into.push_back('\r'); break;
            case 't': into.push_back('\t'); break;
            case 'u': {
                auto point = hex4();
                if (!point) return false;
                if (*point >= 0xD800 && *point < 0xDC00 && text_.substr(at_).starts_with("\\u")) {
                    const auto back = at_;
                    at_ += 2;
                    const auto low = hex4();
                    if (!low) return false;
                    if (*low >= 0xDC00 && *low < 0xE000) point = 0x10000 + ((*point - 0xD800) << 10) + (*low - 0xDC00);
                    else at_ = back;
                }
                append_utf8(into, *point); // A lone half keeps its own spelling, so it never equals anything expected.
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    std::string_view text_;
    std::size_t at_ = 0;
};

void write_number(std::uint8_t* into, std::int64_t value) {
    for (int index = 7; index >= 0; --index) { into[index] = static_cast<std::uint8_t>(value & 0xFF); value >>= 8; }
}

std::optional<std::int64_t> read_number(const std::uint8_t* from) {
    std::uint64_t value = 0;
    for (int index = 0; index < 8; ++index) value = value << 8 | from[index];
    if (value > static_cast<std::uint64_t>(max_safe_integer)) return std::nullopt;
    return static_cast<std::int64_t>(value);
}

using Context = std::array<std::uint8_t, 55>;
Context context_of(const crypto::Digest& manifest, StreamDirection direction, RecordKind kind, std::int64_t index, std::int64_t lease) {
    Context context{'F', 'T', 'V', '2', 2};
    std::copy(manifest.begin(), manifest.end(), context.begin() + 5);
    context[37] = static_cast<std::uint8_t>(direction);
    context[38] = static_cast<std::uint8_t>(kind);
    write_number(context.data() + 39, index);
    write_number(context.data() + 47, lease);
    return context;
}

bool is(const JsonObject& fields, std::string_view name, std::string_view expected) {
    const auto* text = fields.text(name);
    return text && *text == expected;
}

} // namespace

bool valid_utf8(View bytes) {
    for (std::size_t at = 0; at < bytes.size();) {
        const auto lead = bytes[at];
        if (lead < 0x80) { ++at; continue; }
        const std::size_t length = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : 2;
        if (lead < 0xC2 || lead > 0xF4 || bytes.size() - at < length) return false;
        std::uint32_t point = lead & (0xFFu >> (length + 1));
        for (std::size_t index = 1; index < length; ++index) {
            if ((bytes[at + index] & 0xC0) != 0x80) return false;
            point = point << 6 | (bytes[at + index] & 0x3Fu);
        }
        if ((length == 3 && point < 0x800) || (length == 4 && (point < 0x10000 || point > 0x10FFFF)) || (point >= 0xD800 && point < 0xE000)) return false;
        at += length;
    }
    return true;
}

std::optional<JsonObject> JsonObject::parse(std::string_view raw, std::size_t max_bytes) {
    if (raw.empty() || raw.size() > max_bytes || !valid_utf8(view_of(raw))) return std::nullopt;
    JsonObject object;
    if (!JsonReader(raw).whole_object(object.fields_)) return std::nullopt;
    return object;
}

const JsonValue* JsonObject::find(std::string_view name) const {
    const auto found = std::find_if(fields_.begin(), fields_.end(), [&](const auto& field) { return field.first == name; });
    return found == fields_.end() ? nullptr : &found->second;
}

bool JsonObject::exactly(std::initializer_list<std::string_view> names) const {
    return fields_.size() == names.size() && std::all_of(names.begin(), names.end(), [&](std::string_view name) { return find(name) != nullptr; });
}

const std::string* JsonObject::text(std::string_view name) const {
    const auto* value = find(name);
    return value && value->kind == JsonValue::Kind::text ? &value->text : nullptr;
}

bool JsonObject::whole_numbers() const {
    return std::all_of(fields_.begin(), fields_.end(), [](const auto& entry) {
        return entry.second.kind != JsonValue::Kind::number || entry.second.whole;
    });
}

std::optional<std::int64_t> JsonObject::positive(std::string_view name) const {
    const auto* value = find(name);
    if (!value || value->kind != JsonValue::Kind::number || !(value->number >= 1) || value->number > static_cast<double>(max_safe_integer) ||
        std::floor(value->number) != value->number) return std::nullopt;
    return static_cast<std::int64_t>(value->number);
}

std::optional<bool> JsonObject::flag(std::string_view name) const {
    const auto* value = find(name);
    return value && value->kind == JsonValue::Kind::boolean ? std::optional(value->flag) : std::nullopt;
}

std::string to_base64url(View bytes) {
    constexpr char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string text;
    std::uint32_t held = 0;
    int bits = 0;
    for (const auto byte : bytes) {
        held = held << 8 | byte;
        for (bits += 8; bits >= 6;) { bits -= 6; text.push_back(digits[held >> bits & 63]); }
    }
    if (bits) text.push_back(digits[held << (6 - bits) & 63]);
    return text;
}

std::optional<Bytes> from_base64url_up_to(std::string_view text, std::size_t max_bytes) {
    if (text.empty() || text.size() % 4 == 1 || text.size() > (max_bytes * 8 + 5) / 6) return std::nullopt;
    Bytes bytes;
    std::uint32_t held = 0;
    int bits = 0;
    for (const char c : text) {
        const int digit = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '-' ? 62 : c == '_' ? 63 : -1;
        if (digit < 0) return std::nullopt;
        held = held << 6 | static_cast<std::uint32_t>(digit);
        if ((bits += 6) >= 8) { bits -= 8; bytes.push_back(static_cast<std::uint8_t>(held >> bits & 0xFF)); }
    }
    if (held & ((1u << bits) - 1) || bytes.empty() || bytes.size() > max_bytes) return std::nullopt; // Leftover bits are another spelling.
    return bytes;
}

std::optional<Bytes> from_base64url(std::string_view text, std::size_t bytes) {
    auto read = from_base64url_up_to(text, bytes);
    if (!read || read->size() != bytes) return std::nullopt;
    return read;
}

std::optional<crypto::Key> key_from(std::string_view text) {
    const auto bytes = from_base64url(text, 32);
    if (!bytes || all_zero(*bytes)) return std::nullopt;
    crypto::Key key{};
    std::copy(bytes->begin(), bytes->end(), key.begin());
    return key;
}

std::optional<Envelope> open_envelope(std::string_view raw, const crypto::Key& signer) {
    const auto outer = JsonObject::parse(raw, max_wire_bytes);
    if (!outer || !outer->exactly({"body", "signature"}) || !outer->text("body") || !outer->text("signature")) return std::nullopt;
    auto body = from_base64url_up_to(*outer->text("body"), max_body_bytes);
    const auto signed_by = from_base64url(*outer->text("signature"), 64);
    if (!body || !signed_by || all_zero(*signed_by)) return std::nullopt;
    crypto::Signature signature{};
    std::copy(signed_by->begin(), signed_by->end(), signature.begin());
    if (!crypto::verify(signature, *body, signer)) return std::nullopt;
    auto fields = JsonObject::parse(text_of(*body), max_body_bytes);
    if (!fields) return std::nullopt;
    return Envelope{std::move(*body), std::move(*fields)};
}

std::optional<std::string> sign_envelope(std::string_view body, const crypto::Secret<64>& secret) {
    crypto::Signature signature{};
    if (!crypto::sign(signature, view_of(body), secret)) return std::nullopt;
    return "{\"body\":\"" + to_base64url(view_of(body)) + "\",\"signature\":\"" + to_base64url(signature) + "\"}";
}

ServerMessage read_server_message(std::string_view raw) {
    using Kind = ServerMessage::Kind;
    const auto fields = JsonObject::parse(raw, max_wire_bytes);
    if (!fields) return {};
    if (fields->exactly({"body", "signature"})) return {fields->text("body") && fields->text("signature") ? Kind::signed_message : Kind::invalid, {}};
    if (fields->exactly({"type"}) && is(*fields, "type", "ready")) return {Kind::ready, {}};
    if (fields->exactly({"type", "nonce"}) && is(*fields, "type", "challenge") && fields->text("nonce") && from_base64url(*fields->text("nonce"), 32))
        return {Kind::challenge, *fields->text("nonce")};
    return {};
}

std::optional<Manifest> read_manifest(const Envelope& envelope, const TransportScope& expected, std::string_view own_exchange, std::string_view own_signing, std::int64_t now, bool console, bool v3) {
    const auto& fields = envelope.fields;
    const auto* pin = fields.text("directPair");
    if (pin && (!v3 || pin->size() != 64 || pin->find_first_not_of('0') == std::string::npos ||
                pin->find_first_not_of("0123456789abcdef") != std::string::npos)) return std::nullopt;
    const bool shape = console ? (pin ? fields.exactly({"type", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin", "viewerKx", "hostKx", "viewerSign", "hostSign", "hardExpiryMs", "payload", "directPair"})
                                      : fields.exactly({"type", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin", "viewerKx", "hostKx", "viewerSign", "hostSign", "hardExpiryMs", "payload"})) && is(fields, "payload", v3 ? direct::payload : staff_console::payload_name)
                               : fields.exactly({"type", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin", "viewerKx", "hostKx", "viewerSign", "hostSign", "hardExpiryMs"});
    if (!shape ||
        !is(fields, "type", "frontera-manifest-v2") || !is(fields, "sid", expected.session) || !is(fields, "binding", expected.binding) || !is(fields, "purpose", "staff") ||
        !is(fields, "viewerOrigin", expected.viewer_origin) || !is(fields, "hostOrigin", expected.host_origin) || expected.viewer_origin == expected.host_origin ||
        fields.positive("hardExpiryMs") != expected.hard_expiry || expected.hard_expiry <= now || !is(fields, "hostKx", own_exchange) || !is(fields, "hostSign", own_signing))
        return std::nullopt;
    const auto* viewer_exchange = fields.text("viewerKx");
    const auto* viewer_signing = fields.text("viewerSign");
    if (!viewer_exchange || !viewer_signing) return std::nullopt;
    const std::string_view keys[] = {*viewer_exchange, own_exchange, *viewer_signing, own_signing, expected.authority_key};
    for (std::size_t left = 0; left < std::size(keys); ++left)
        for (std::size_t right = left + 1; right < std::size(keys); ++right) if (keys[left] == keys[right]) return std::nullopt;
    const auto exchange = key_from(*viewer_exchange), signing = key_from(*viewer_signing);
    if (!exchange || !signing || (v3 && !crypto::valid_signer(*signing))) return std::nullopt;
    const auto digest = crypto::sha256(envelope.body);
    return Manifest{digest, to_base64url(digest), *exchange, *signing, pin ? *pin : std::string{}};
}

std::optional<Lease> read_lease(const JsonObject& fields, std::string_view digest, std::string_view role, std::int64_t hard_expiry, std::int64_t after, std::int64_t longest) {
    const auto sequence = fields.positive("seq"), ttl = fields.positive("ttlMs"), expires = fields.positive("expiresMs");
    if (!fields.exactly({"type", "digest", "role", "seq", "nonce", "ttlMs", "expiresMs"}) || !is(fields, "type", "frontera-lease-v2") || !is(fields, "digest", digest) ||
        !is(fields, "role", role) || !sequence || *sequence <= after || !ttl || *ttl > longest || !expires || *expires > hard_expiry || !fields.text("nonce") ||
        !from_base64url(*fields.text("nonce"), 32)) return std::nullopt;
    return Lease{*sequence, *ttl, *expires, *fields.text("nonce")};
}

std::optional<StopNotice> read_stop(const JsonObject& fields, std::string_view digest, std::int64_t hard_expiry) {
    const auto deadline = fields.positive("deadlineMs");
    if (!fields.exactly({"type", "digest", "challenge", "deadlineMs"}) || !is(fields, "type", "frontera-stop-v2") || !is(fields, "digest", digest) || !deadline ||
        *deadline > hard_expiry || !fields.text("challenge") || !from_base64url(*fields.text("challenge"), 32)) return std::nullopt;
    return StopNotice{*fields.text("challenge"), *deadline};
}

std::optional<EndedNotice> read_ended(const JsonObject& fields, std::string_view digest) {
    constexpr std::string_view reasons[] = {"join_timeout", "progress_timeout", "lease_expired", "hard_expiry", "lane_dropped", "stop_confirmed", "stop_unconfirmed"};
    const auto at = fields.positive("endedMs");
    const auto confirmed = fields.flag("confirmed");
    const auto* reason = fields.text("reason");
    if (!fields.exactly({"type", "digest", "reason", "confirmed", "endedMs"}) || !is(fields, "type", "frontera-ended-v2") || !is(fields, "digest", digest) || !at || !confirmed ||
        !reason || std::find(std::begin(reasons), std::end(reasons), *reason) == std::end(reasons) || (*reason == "stop_confirmed") != *confirmed) return std::nullopt;
    return EndedNotice{*reason, *confirmed, *at};
}

bool RecordSender::start(crypto::StreamHeader& header, const crypto::Secret<32>& key, const crypto::Digest& manifest, StreamDirection direction, std::size_t max_packet) {
    manifest_ = manifest;
    direction_ = direction;
    max_packet_ = max_packet;
    return stream_.start_sending(header, key);
}

std::optional<Bytes> RecordSender::seal(RecordKind kind, std::int64_t lease, View plain) {
    if (lease < 1 || plain.size() > max_packet_ || packet_bytes(plain.size()) > max_packet_ || next_ >= max_safe_integer) return std::nullopt;
    Bytes packet(packet_bytes(plain.size()));
    packet[0] = 2;
    packet[1] = static_cast<std::uint8_t>(direction_);
    packet[2] = static_cast<std::uint8_t>(kind);
    write_number(packet.data() + 3, next_);
    write_number(packet.data() + 11, lease);
    if (!stream_.seal(packet.data() + record_prefix_bytes, plain, context_of(manifest_, direction_, kind, next_, lease))) return std::nullopt;
    ++next_;
    return packet;
}

bool RecordReceiver::start(const crypto::StreamHeader& header, const crypto::Secret<32>& key, const crypto::Digest& manifest, StreamDirection direction, std::size_t max_packet) {
    manifest_ = manifest;
    direction_ = direction;
    max_packet_ = max_packet;
    return stream_.start_receiving(header, key);
}

std::optional<MediaRecord> RecordReceiver::open(View packet) {
    if (packet.size() < record_prefix_bytes + crypto::stream_extra_bytes || packet.size() > max_packet_ || packet[0] != 2 || packet[1] != static_cast<std::uint8_t>(direction_) ||
        packet[2] < 1 || packet[2] > 5) return std::nullopt;
    const auto index = read_number(packet.data() + 3), lease = read_number(packet.data() + 11);
    if (!index || *index >= max_safe_integer || *index != expected_ || !lease || *lease < 1) return std::nullopt;
    MediaRecord record(static_cast<RecordKind>(packet[2]), *index, *lease);
    if (!stream_.open(record.payload, packet.subspan(record_prefix_bytes), context_of(manifest_, direction_, record.kind, *index, *lease))) return std::nullopt;
    ++expected_;
    return record;
}

PictureId make_picture_id(std::int64_t sequence) {
    PictureId id{};
    write_number(id.data(), sequence);
    do crypto::random(std::span(id).subspan(8)); while (all_zero(View(id).subspan(8)));
    return id;
}

std::optional<PictureId> picture_id_of(std::int64_t sequence, const std::array<std::uint8_t, 16>& nonce) {
    if (all_zero(nonce)) return std::nullopt;
    PictureId id{};
    write_number(id.data(), sequence);
    std::copy(nonce.begin(), nonce.end(), id.begin() + 8);
    return id;
}

std::optional<std::int64_t> picture_sequence(View id) {
    if (id.size() != frame_id_bytes || all_zero(id.subspan(8))) return std::nullopt;
    const auto sequence = read_number(id.data());
    if (!sequence || *sequence < 1) return std::nullopt;
    return sequence;
}

} // namespace frontera::staff_peer
