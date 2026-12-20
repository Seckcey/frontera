#pragma once

// frontera_console_v2 messages: ASCII "FC02", opcode (1 byte), generation and mapping (4 bytes each), then the fields of that
// message. Integers use network byte order. These messages travel inside the existing encrypted records. The same rules are in
// web/src/staff-console-records.ts and the Agent's FronteraConsoleContract.cs, and all three run the shared cases in
// staff_console_vectors.txt, which staff_console_vectors.py writes.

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

inline constexpr std::string_view payload_name = "frontera_console_v2"; // The bootstrap and the signed manifest both name a session by it.
inline constexpr std::string_view message_magic = "FC02";

enum class Direction { host_to_viewer, viewer_to_host };
enum class Op : std::uint8_t {
    screen_switch = 1,
    screen = 2,
    frame = 3, // A whole picture.
    ack = 4,
    input = 5,
    cleared = 6, // The viewer dropped this picture and cleared its canvas after a switch. Never proof that it was seen.
    tiles = 7,   // New parts of the ordinary desktop, over the picture that was acknowledged last. All of them are painted, or none.
    resync = 8,  // The viewer asks for a new screen that begins with a whole picture, and names the last picture it got. It allows
                 // nothing. Only for lock, sign-in and UAC screens after a silent line, and when the picture under tiles is lost.
    paused = 9,  // The host refuses what is typed on this desktop, or takes it again. The viewer cannot see for itself why, see `timing`.
                 // It allows nothing: the host still decides about every event.
    quality = 10, // A preference for the ordinary desktop. Ends at the media peer. Never an acknowledgment or input.
    move_tab = 11, // One vertical step on a painted desktop. The helper checks the signature again.
};
enum class Quality : std::uint8_t { automatic, text, faster };
enum class ScreenKind : std::uint8_t { locked, sign_in, ordinary, uac, unknown };
enum class Coverage : std::uint8_t { none, local_verified, milepost_only };
enum class TileFormat : std::uint8_t { jpeg = 1, png = 2 };

inline constexpr std::size_t header_bytes = 13;
inline constexpr std::size_t max_input_bytes = 192;
inline constexpr std::size_t record_overhead_bytes = 36; // What an encrypted record adds: its 19-byte prefix and 17 bytes of authentication.
inline constexpr std::size_t max_message_bytes = 262'144 - record_overhead_bytes; // Of the existing host packet.
inline constexpr std::uint32_t max_dimension = 16'384;
inline constexpr std::uint64_t max_pixels = 16'777'216; // 64 MiB uncompressed, the existing capture limit.
inline constexpr std::uint64_t max_frame_sequence = 0x1F'FFFF'FFFF'FFFF;

// The grid of an ordinary desktop: 512 x 64 pixels from the top left, row after row. At the right and at the bottom a tile has what
// is left of the screen, without padding. A desktop that is wider or higher than this has no tiles, only whole pictures.
inline constexpr std::uint32_t tile_width = 512, tile_height = 64, max_tiled_width = 3'840, max_tiled_height = 2'160;
inline constexpr std::size_t max_tiles = 272;
// The host keeps the encrypted record of every picture within this, also of a whole one. Tiles above it are refused. Tiles take 99
// bytes of it, and 7 more for each one.
// FC03 wraps the unchanged FC02 whole JPEG. The mandatory secretstream
// adds record_overhead_bytes outside that wrapper. No FC02 feature comments.
inline constexpr std::size_t wss_frame_overhead = 78;
inline constexpr unsigned direct_refresh_ms = 500;
inline constexpr std::size_t max_picture_record_bytes = 245'760, tiles_overhead_bytes = 99, tile_overhead_bytes = 7;
static_assert(tiles_overhead_bytes == record_overhead_bytes + header_bytes + 2 * sizeof(FrameId) + 2);

// Times that more than one part keeps, in milliseconds. Other kinds of session have their own.
//
// Suspended input is a state of its own. Each end suspends it by itself. The viewer does after `slow_ms` without a newly painted
// picture, or without any since the screen was announced. The host does after `slow_ms` without an acknowledged picture or without a
// renewal from the viewer, whichever comes first. The viewer forgets what is held, the host lets go of it, and nothing is ever typed
// later. Generation, mapping, the numbers of the events and the picture under the tiles all stay. So it is not withdrawn permission:
// permission that ends, a covered Stop and another screen still end the generation.
//
// On the ordinary desktop input comes back by itself. The late picture is painted, behind the cover if there is one, and
// acknowledged. The next one has to be begun after the host got that acknowledgment, and painted less than `recovery_ms` after the
// viewer sent it. When this one is acknowledged as well, both leases hold and everything was let go of, the viewer uncovers and
// takes input again. Otherwise it goes on with the next one. Lock, sign-in and UAC screens need a `resync` instead, and a click
// before anything is typed.
//
// The host can notice a silence that the viewer does not: pictures go on, and only the viewer's renewals are missing. So it says on the
// desktop that it has `paused`, as soon as it refuses what is typed, and says so again when that is over. Until then the viewer sends
// nothing, and keeps nothing for later.
namespace timing {

inline constexpr int lease_ms = 10'000;         // The longest signed lease.
inline constexpr int outstanding_ms = 12'000;   // A picture without its acknowledgment ends the attempt after this,
inline constexpr int visible_ms = 12'000;       // a painted picture that no other one follows does,
inline constexpr int first_picture_ms = 12'000; // and a screen without any, from its announcement.
inline constexpr int viewer_settle_ms = 12'000; // After a screen has ended, for the viewer's `cleared`.
inline constexpr int local_settle_ms = 2'500;   // And for input, helper and peer, which do not need the line.
inline constexpr int slow_ms = 1'500;           // Input is suspended.
inline constexpr int covered_ms = 3'000;        // The viewer covers the old picture.
inline constexpr int recovery_ms = 1'000;       // See above.
inline constexpr int refresh_ms = 1'000;        // A desktop at rest still gets a new picture this often.

} // namespace timing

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

// Whether a screen takes keys and clicks. `control` is what the host has announced with it, and a change needs a new screen. A UAC
// prompt can only be answered at the computer, whatever was announced.
constexpr bool takes_input(ScreenKind kind, bool control) {
    return control && (kind == ScreenKind::locked || kind == ScreenKind::sign_in || kind == ScreenKind::ordinary);
}

constexpr bool valid_screen(std::uint32_t width, std::uint32_t height) {
    return width && height && width <= max_dimension && height <= max_dimension && std::uint64_t{width} * height <= max_pixels;
}

struct TileRect {
    std::uint32_t left = 0, top = 0, width = 0, height = 0;
    bool operator==(const TileRect&) const = default;
};

// How many tiles a desktop of this size has. Zero when it gets whole pictures only.
constexpr std::uint32_t tile_count(std::uint32_t width, std::uint32_t height) {
    if (!width || !height || width > max_tiled_width || height > max_tiled_height) return 0;
    return ((width - 1) / tile_width + 1) * ((height - 1) / tile_height + 1);
}
static_assert(tile_count(max_tiled_width, max_tiled_height) == max_tiles);

// Where a tile is on such a desktop. Nothing when there is no such tile.
constexpr std::optional<TileRect> tile_rect(std::uint32_t width, std::uint32_t height, std::uint32_t index) {
    if (index >= tile_count(width, height)) return std::nullopt;
    const std::uint32_t columns = (width - 1) / tile_width + 1;
    const std::uint32_t left = index % columns * tile_width, top = index / columns * tile_height;
    return TileRect{left, top, std::min(tile_width, width - left), std::min(tile_height, height - top)};
}

struct Tile {
    std::uint16_t index = 0;
    TileFormat format{};
    std::vector<std::uint8_t> data; // A whole JPEG or PNG. Nothing here looks into it. The viewer does, before it decodes it.
};

struct Message {
    Op op{};
    std::uint32_t generation = 0;
    std::uint32_t mapping = 0;
    ScreenKind kind = ScreenKind::unknown;
    Coverage coverage = Coverage::none;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    bool control = false; // Of a screen, see takes_input.
    bool paused = false;  // Of that message: now, or no longer.
    FrameId frame{};
    FrameId base{}; // The picture that tiles are laid over.
    std::uint32_t input_sequence = 0;
    std::uint32_t elapsed_ms = 0;
    std::vector<std::uint8_t> body; // JPEG for a frame, validated JSON for input.
    std::vector<Tile> tiles; // In the order of their numbers.
    Quality quality = Quality::automatic;
    bool down = false;
};

namespace detail {

inline std::uint16_t read16(Bytes bytes, std::size_t at) { return static_cast<std::uint16_t>(bytes[at] << 8 | bytes[at + 1]); }

inline std::uint32_t read32(Bytes bytes, std::size_t at) {
    return std::uint32_t{bytes[at]} << 24 | std::uint32_t{bytes[at + 1]} << 16 |
           std::uint32_t{bytes[at + 2]} << 8 | bytes[at + 3];
}

inline void write16(std::vector<std::uint8_t>& out, std::size_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value));
}

inline void write32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}

inline std::uint64_t sequence_of(const FrameId& id) {
    std::uint64_t sequence = 0;
    for (std::size_t index = 0; index < 8; ++index) sequence = sequence << 8 | id[index];
    return sequence;
}

inline bool valid_frame(const FrameId& id) {
    return sequence_of(id) >= 1 && sequence_of(id) <= max_frame_sequence &&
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

inline std::size_t tiles_message_bytes(const std::vector<Tile>& tiles) {
    std::size_t size = tiles_overhead_bytes - record_overhead_bytes;
    for (const auto& tile : tiles) size += tile_overhead_bytes + tile.data.size();
    return size;
}

inline bool valid_tiles(const std::vector<Tile>& tiles) {
    std::size_t next = 0; // The lowest number that may follow.
    for (const auto& tile : tiles) {
        if (tile.index < next || tile.index >= max_tiles || (tile.format != TileFormat::jpeg && tile.format != TileFormat::png) || tile.data.empty()) return false;
        next = std::size_t{tile.index} + 1;
    }
    return !tiles.empty() && tiles_message_bytes(tiles) + record_overhead_bytes <= max_picture_record_bytes;
}

inline bool valid(const Message& message, Direction direction) {
    const bool from_host = direction == Direction::host_to_viewer;
    if (!message.generation || (message.op == Op::screen_switch) != (message.mapping == 0)) return false;
    switch (message.op) {
    case Op::screen_switch:
        return from_host;
    case Op::paused: // Both are right by themselves. Whether it is about what the viewer shows is another question, see pause_fits.
        return from_host;
    case Op::screen:
        return from_host && coverage_allows(message.kind, message.coverage) && valid_screen(message.width, message.height);
    case Op::frame:
        return from_host && valid_frame(message.frame) && !message.body.empty() &&
               header_bytes + message.frame.size() + message.body.size() <= max_message_bytes;
    case Op::tiles:
        return from_host && valid_frame(message.frame) && valid_frame(message.base) &&
               sequence_of(message.frame) > sequence_of(message.base) && valid_tiles(message.tiles);
    case Op::ack:
    case Op::cleared:
    case Op::move_tab:
    case Op::resync:
        return !from_host && valid_frame(message.frame);
    case Op::quality:
        return !from_host && valid_frame(message.frame) && message.quality <= Quality::faster;
    case Op::input:
        return !from_host && valid_frame(message.frame) && message.input_sequence && !message.body.empty() &&
               message.body.size() <= max_input_bytes && InputText(message.body).valid();
    default:
        return false;
    }
}

} // namespace detail

// Whether these tiles belong on what the viewer shows. `acknowledged` is the last picture that it has acknowledged on this screen,
// and zeros before the first one. The host asks this before it sends them, and the viewer before it decodes any of them.
inline bool tiles_fit(const Message& tiles, const Message& screen, const FrameId& acknowledged) {
    return tiles.op == Op::tiles && !tiles.tiles.empty() && screen.op == Op::screen && screen.kind == ScreenKind::ordinary &&
           tiles.generation == screen.generation && tiles.mapping == screen.mapping && tiles.base == acknowledged &&
           tiles.tiles.back().index < tile_count(screen.width, screen.height);
}

// Whether the host means the desktop that the viewer shows. Anything else is ignored, like every word about a screen that is gone.
inline bool pause_fits(const Message& paused, const Message& screen) {
    return paused.op == Op::paused && screen.op == Op::screen && screen.kind == ScreenKind::ordinary && paused.generation == screen.generation && paused.mapping == screen.mapping;
}

inline std::optional<Message> decode(Bytes bytes, Direction direction) {
    if (bytes.size() < header_bytes || bytes.size() > max_message_bytes || !std::equal(message_magic.begin(), message_magic.end(), bytes.begin())) return std::nullopt;
    Message message;
    message.op = static_cast<Op>(bytes[4]);
    message.generation = detail::read32(bytes, 5);
    message.mapping = detail::read32(bytes, 9);
    auto rest = bytes.subspan(header_bytes);

    const auto take = [&](FrameId& id) {
        if (rest.size() < id.size()) return false;
        std::copy_n(rest.begin(), id.size(), id.begin());
        rest = rest.subspan(id.size());
        return true;
    };
    switch (message.op) {
    case Op::screen_switch:
        if (!rest.empty()) return std::nullopt;
        break;
    case Op::screen:
        if (rest.size() != 11 || rest[10] > 1) return std::nullopt;
        message.kind = static_cast<ScreenKind>(rest[0]);
        message.coverage = static_cast<Coverage>(rest[1]);
        message.width = detail::read32(rest, 2);
        message.height = detail::read32(rest, 6);
        message.control = rest[10] == 1;
        break;
    case Op::paused:
        if (rest.size() != 1 || rest[0] > 1) return std::nullopt;
        message.paused = rest[0] == 1;
        break;
    case Op::frame:
        if (!take(message.frame)) return std::nullopt;
        message.body.assign(rest.begin(), rest.end());
        break;
    case Op::tiles: {
        if (!take(message.frame) || !take(message.base) || rest.size() < 2) return std::nullopt;
        const std::size_t count = detail::read16(rest, 0);
        rest = rest.subspan(2);
        if (count > max_tiles) return std::nullopt;
        for (std::size_t at = 0; at < count; ++at) {
            if (rest.size() < tile_overhead_bytes) return std::nullopt;
            const std::size_t size = detail::read32(rest, 3);
            if (size > rest.size() - tile_overhead_bytes) return std::nullopt;
            const auto data = rest.subspan(tile_overhead_bytes, size);
            message.tiles.push_back({detail::read16(rest, 0), static_cast<TileFormat>(rest[2]), {data.begin(), data.end()}});
            rest = rest.subspan(tile_overhead_bytes + size);
        }
        if (!rest.empty()) return std::nullopt;
        break;
    }
    case Op::ack:
    case Op::cleared:
    case Op::resync:
        if (!take(message.frame) || !rest.empty()) return std::nullopt;
        break;
    case Op::move_tab:
        if (!take(message.frame) || rest.size() != 1 || rest.front() > 1) return std::nullopt;
        message.down = rest.front() == 1;
        break;
    case Op::quality:
        if (!take(message.frame) || rest.size() != 1) return std::nullopt;
        message.quality = static_cast<Quality>(rest.front());
        break;
    case Op::input:
        if (!take(message.frame) || rest.size() < 8) return std::nullopt;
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
    std::vector<std::uint8_t> out;
    // All of it at once. Growing would leave parts of the screen behind in memory that nobody wipes.
    if (message.op == Op::tiles) out.reserve(detail::tiles_message_bytes(message.tiles));
    out.insert(out.end(), message_magic.begin(), message_magic.end());
    out.push_back(static_cast<std::uint8_t>(message.op));
    detail::write32(out, message.generation);
    detail::write32(out, message.mapping);
    if (message.op == Op::screen) {
        out.push_back(static_cast<std::uint8_t>(message.kind));
        out.push_back(static_cast<std::uint8_t>(message.coverage));
        detail::write32(out, message.width);
        detail::write32(out, message.height);
        out.push_back(message.control ? 1 : 0);
    }
    if (message.op == Op::paused) out.push_back(message.paused ? 1 : 0);
    if (message.op != Op::screen_switch && message.op != Op::screen && message.op != Op::paused)
        out.insert(out.end(), message.frame.begin(), message.frame.end());
    if (message.op == Op::move_tab) out.push_back(message.down ? 1 : 0);
    if (message.op == Op::quality) out.push_back(static_cast<std::uint8_t>(message.quality));
    if (message.op == Op::tiles) {
        out.insert(out.end(), message.base.begin(), message.base.end());
        detail::write16(out, message.tiles.size());
        for (const auto& tile : message.tiles) {
            detail::write16(out, tile.index);
            out.push_back(static_cast<std::uint8_t>(tile.format));
            detail::write32(out, static_cast<std::uint32_t>(tile.data.size()));
            out.insert(out.end(), tile.data.begin(), tile.data.end());
        }
    }
    if (message.op == Op::input) {
        detail::write32(out, message.input_sequence);
        detail::write32(out, message.elapsed_ms);
    }
    if (message.op == Op::frame || message.op == Op::input) out.insert(out.end(), message.body.begin(), message.body.end());
    return out;
}

} // namespace frontera::staff_console
