#pragma once

// frontera_console_v1 messages: ASCII "FC01", opcode (1 byte), generation and mapping (4 bytes each),
// then the fields of that message. Integers use network byte order. These messages travel inside the
// existing encrypted records. Nothing sends them yet. The same rules are in
// web/src/staff-console-records.ts and the Agent's FronteraConsoleContract.cs, and all three run the
// shared cases in staff_console_vectors.txt.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace frontera::staff_console {

using Bytes = std::span<const std::uint8_t>;
using FrameId = std::array<std::uint8_t, 24>;

enum class Direction { host_to_viewer, viewer_to_host };
enum class Op : std::uint8_t { screen_switch = 1, screen = 2, frame = 3, ack = 4, input = 5, cleared = 6 };
enum class ScreenKind : std::uint8_t { locked, sign_in, ordinary, uac, unknown };
enum class Coverage : std::uint8_t { none, local_verified, milepost_only };

inline constexpr std::size_t header_bytes = 13;
inline constexpr std::size_t max_input_bytes = 192;
// The existing 262,144-byte host packet less its 19-byte prefix and 17-byte authentication overhead.
inline constexpr std::size_t max_message_bytes = 262'108;
inline constexpr std::uint32_t max_dimension = 16'384;
inline constexpr std::uint64_t max_pixels = 16'777'216; // 64 MiB uncompressed, the existing capture limit.
inline constexpr std::uint64_t max_frame_sequence = 0x1F'FFFF'FFFF'FFFF;

// Stop may be Milepost-only on the lock and sign-in screens. The desktop and a UAC prompt need the local one.
constexpr bool coverage_allows(ScreenKind kind, Coverage coverage) {
    switch (kind) {
    case ScreenKind::locked:
    case ScreenKind::sign_in:
        return coverage == Coverage::local_verified || coverage == Coverage::milepost_only;
    case ScreenKind::ordinary:
    case ScreenKind::uac:
        return coverage == Coverage::local_verified;
    default:
        return false;
    }
}

constexpr bool valid_screen(std::uint32_t width, std::uint32_t height) {
    return width && height && width <= max_dimension && height <= max_dimension && std::uint64_t{width} * height <= max_pixels;
}

struct Message {
    Op op{};
    std::uint32_t generation = 0;
    std::uint32_t mapping = 0;
    ScreenKind kind = ScreenKind::unknown;
    Coverage coverage = Coverage::none;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    FrameId frame{};
    std::uint32_t input_sequence = 0;
    std::uint32_t elapsed_ms = 0;
    std::vector<std::uint8_t> body; // JPEG for a frame, validated JSON for input.
};

namespace detail {

inline std::uint32_t read32(Bytes bytes, std::size_t at) {
    return std::uint32_t{bytes[at]} << 24 | std::uint32_t{bytes[at + 1]} << 16 |
           std::uint32_t{bytes[at + 2]} << 8 | bytes[at + 3];
}

inline void write32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

inline bool valid_frame(const FrameId& id) {
    std::uint64_t sequence = 0;
    for (std::size_t index = 0; index < 8; ++index) sequence = sequence << 8 | id[index];
    return sequence >= 1 && sequence <= max_frame_sequence &&
           std::any_of(id.begin() + 8, id.end(), [](std::uint8_t byte) { return byte != 0; });
}

// Accepts only the exact text the viewer's encoder writes, so two parsers cannot read one input differently.
class InputText {
public:
    explicit InputText(Bytes bytes) : text_(reinterpret_cast<const char*>(bytes.data()), bytes.size()) {}

    bool valid() {
        if (!take("{\"type\":\"")) return false;
        if (take("release\"}")) return text_.empty();
        if (take("move\",\"x\":")) return number(0, 65'535) && take(",\"y\":") && number(0, 65'535) && end();
        if (take("button\",\"button\":")) return number(0, 2) && take(",\"down\":") && boolean() && end();
        if (take("wheel\",\"delta\":")) return number(-480, 480) && last_ != 0 && last_ % 120 == 0 && end();
        return take("key\",\"key\":\"") && key_name() && take("\",\"vk\":") && number(1, 254) && typing_key(last_) &&
               take(",\"down\":") && boolean() && end();
    }

private:
    bool take(std::string_view expected) {
        if (!text_.starts_with(expected)) return false;
        text_.remove_prefix(expected.size());
        return true;
    }
    bool end() { return take("}") && text_.empty(); }
    bool boolean() { return take("true") || take("false"); }
    bool number(int low, int high) {
        const bool negative = take("-");
        std::size_t digits = 0;
        int value = 0;
        while (digits < text_.size() && text_[digits] >= '0' && text_[digits] <= '9' && digits < 6)
            value = value * 10 + (text_[digits++] - '0');
        if (!digits || (text_[0] == '0' && (digits > 1 || negative))) return false;
        text_.remove_prefix(digits);
        last_ = negative ? -value : value;
        return last_ >= low && last_ <= high;
    }
    // One to twelve UTF-16 units of well-formed UTF-8 with no control characters.
    bool key_name() {
        int units = 0;
        while (!text_.empty() && text_[0] != '"') {
            const auto lead = static_cast<std::uint8_t>(text_[0]);
            if (lead < 0x20 || lead == 0x7F) return false;
            if (lead == '\\') {
                if (!take("\\\"") && !take("\\\\")) return false;
                ++units;
            } else if (lead < 0x80) {
                text_.remove_prefix(1);
                ++units;
            } else {
                const std::size_t length = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : 2;
                if (lead < 0xC2 || lead > 0xF4 || text_.size() < length) return false;
                std::uint32_t point = lead & (0xFF >> (length + 1));
                for (std::size_t index = 1; index < length; ++index) {
                    const auto next = static_cast<std::uint8_t>(text_[index]);
                    if ((next & 0xC0) != 0x80) return false;
                    point = point << 6 | (next & 0x3F);
                }
                if ((length == 3 && point < 0x800) || (length == 4 && point < 0x10000) || point > 0x10FFFF ||
                    (point >= 0xD800 && point <= 0xDFFF) || point < 0xA0) return false;
                text_.remove_prefix(length);
                units += length == 4 ? 2 : 1;
            }
            if (units > 12) return false;
        }
        return units > 0;
    }
    static bool typing_key(int key) {
        constexpr int named[] = {8, 13, 16, 32, 35, 36, 37, 38, 39, 40, 46, 186, 187, 188, 189, 190, 191, 192, 219, 220, 221, 222};
        return std::find(std::begin(named), std::end(named), key) != std::end(named) || (key >= 48 && key <= 57) ||
               (key >= 65 && key <= 90) || (key >= 96 && key <= 111);
    }

    std::string_view text_;
    int last_ = 0;
};

inline bool valid(const Message& message, Direction direction) {
    const bool from_host = direction == Direction::host_to_viewer;
    if (!message.generation || (message.op == Op::screen_switch) != (message.mapping == 0)) return false;
    switch (message.op) {
    case Op::screen_switch:
        return from_host;
    case Op::screen:
        return from_host && coverage_allows(message.kind, message.coverage) && valid_screen(message.width, message.height);
    case Op::frame:
        return from_host && valid_frame(message.frame) && !message.body.empty() &&
               header_bytes + message.frame.size() + message.body.size() <= max_message_bytes;
    case Op::ack:
    case Op::cleared: // The viewer dropped this picture and cleared its canvas after a switch. Never proof that it was seen.
        return !from_host && valid_frame(message.frame);
    case Op::input:
        return !from_host && valid_frame(message.frame) && message.input_sequence && !message.body.empty() &&
               message.body.size() <= max_input_bytes && InputText(message.body).valid();
    default:
        return false;
    }
}

} // namespace detail

inline std::optional<Message> decode(Bytes bytes, Direction direction) {
    if (bytes.size() < header_bytes || bytes.size() > max_message_bytes || bytes[0] != 'F' || bytes[1] != 'C' ||
        bytes[2] != '0' || bytes[3] != '1') return std::nullopt;
    Message message;
    message.op = static_cast<Op>(bytes[4]);
    message.generation = detail::read32(bytes, 5);
    message.mapping = detail::read32(bytes, 9);
    auto rest = bytes.subspan(header_bytes);

    const auto take_frame = [&] {
        if (rest.size() < message.frame.size()) return false;
        std::copy_n(rest.begin(), message.frame.size(), message.frame.begin());
        rest = rest.subspan(message.frame.size());
        return true;
    };
    switch (message.op) {
    case Op::screen_switch:
        if (!rest.empty()) return std::nullopt;
        break;
    case Op::screen:
        if (rest.size() != 10) return std::nullopt;
        message.kind = static_cast<ScreenKind>(rest[0]);
        message.coverage = static_cast<Coverage>(rest[1]);
        message.width = detail::read32(rest, 2);
        message.height = detail::read32(rest, 6);
        break;
    case Op::frame:
        if (!take_frame()) return std::nullopt;
        message.body.assign(rest.begin(), rest.end());
        break;
    case Op::ack:
    case Op::cleared:
        if (!take_frame() || !rest.empty()) return std::nullopt;
        break;
    case Op::input:
        if (!take_frame() || rest.size() < 8) return std::nullopt;
        message.input_sequence = detail::read32(rest, 0);
        message.elapsed_ms = detail::read32(rest, 4);
        message.body.assign(rest.begin() + 8, rest.end());
        break;
    default:
        return std::nullopt;
    }
    if (!detail::valid(message, direction)) return std::nullopt;
    return message;
}

inline std::optional<std::vector<std::uint8_t>> encode(const Message& message, Direction direction) {
    if (!detail::valid(message, direction)) return std::nullopt;
    std::vector<std::uint8_t> out{'F', 'C', '0', '1', static_cast<std::uint8_t>(message.op)};
    detail::write32(out, message.generation);
    detail::write32(out, message.mapping);
    if (message.op == Op::screen) {
        out.push_back(static_cast<std::uint8_t>(message.kind));
        out.push_back(static_cast<std::uint8_t>(message.coverage));
        detail::write32(out, message.width);
        detail::write32(out, message.height);
    }
    if (message.op == Op::frame || message.op == Op::ack || message.op == Op::cleared || message.op == Op::input)
        out.insert(out.end(), message.frame.begin(), message.frame.end());
    if (message.op == Op::input) {
        detail::write32(out, message.input_sequence);
        detail::write32(out, message.elapsed_ms);
    }
    if (message.op == Op::frame || message.op == Op::input) out.insert(out.end(), message.body.begin(), message.body.end());
    return out;
}

} // namespace frontera::staff_console
