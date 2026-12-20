#include "staff_console_cases.hpp"
#include "staff_console_proof.hpp"
#include "staff_console_protocol.hpp"

#include <map>

using namespace frontera::staff_console;
using staff_console_cases::check;

namespace {

std::vector<std::uint8_t> unhex(const std::string& hex) {
    std::vector<std::uint8_t> bytes;
    for (std::size_t at = 0; hex != "-" && at + 1 < hex.size(); at += 2)
        bytes.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(at, 2), nullptr, 16)));
    return bytes;
}

void message(std::istringstream& words, int& accepted, int& refused) {
    std::string name, direction, verdict, hex;
    words >> name >> direction >> verdict >> hex;
    const auto bytes = unhex(hex);
    const auto from = direction == "host" ? Direction::host_to_viewer : Direction::viewer_to_host;
    const auto read = decode(bytes, from);
    check(read.has_value() == (verdict == "ok"), name + " should be " + verdict);
    if (read) {
        check(encode(*read, from) == bytes, name + " should encode to the same bytes");
        ++accepted;
    } else ++refused;
}

void fits(std::istringstream& words) {
    std::string name, verdict, screen, acknowledged, tiles;
    words >> name >> verdict >> screen >> acknowledged >> tiles;
    const auto over = decode(unhex(screen), Direction::host_to_viewer), parts = decode(unhex(tiles), Direction::host_to_viewer);
    check(over && parts, name + " is about two messages that are right by themselves");
    FrameId last{};
    const auto id = unhex(acknowledged);
    check(id.empty() || id.size() == last.size(), name + " names a picture");
    std::copy(id.begin(), id.end(), last.begin());
    check(tiles_fit(*parts, *over, last) == (verdict == "ok"), name + " should be " + verdict);
}

void grid(std::istringstream& words, const std::string& line) {
    std::uint32_t width = 0, height = 0, count = 0;
    words >> width >> height >> count;
    check(tile_count(width, height) == count, line);
    for (std::string place; words >> place;) {
        std::istringstream parts(place);
        std::uint32_t index = 0;
        char mark = 0;
        parts >> index >> mark;
        const auto found = tile_rect(width, height, index);
        if (place.ends_with(":-")) {
            check(!found, line + " has no tile " + place);
            continue;
        }
        TileRect expected;
        parts >> expected.left >> mark >> expected.top >> mark >> expected.width >> mark >> expected.height;
        check(!parts.fail() && found == expected, line + " has the tile " + place);
    }
}

const std::map<std::string, int> times{{"lease", timing::lease_ms}, {"outstanding", timing::outstanding_ms}, {"visible", timing::visible_ms},
    {"first-picture", timing::first_picture_ms}, {"viewer-settlement", timing::viewer_settle_ms}, {"local-settlement", timing::local_settle_ms},
    {"slow", timing::slow_ms}, {"covered", timing::covered_ms}, {"recovery", timing::recovery_ms}, {"refresh", timing::refresh_ms}};

// Every tile of a grid next to the one before it, and all of them together exactly the screen.
void whole_grids() {
    for (const auto& [width, height] : {std::pair{1'920u, 1'080u}, {3'840u, 2'160u}, {1'917u, 1'022u}, {1'080u, 1'920u}, {513u, 65u}}) {
        std::uint64_t area = 0;
        std::uint32_t left = 0, top = 0;
        for (std::uint32_t index = 0; index < tile_count(width, height); ++index) {
            const auto rect = tile_rect(width, height, index);
            check(rect && rect->left == left && rect->top == top && rect->width && rect->height, "the tiles of a grid lie side by side");
            area += std::uint64_t{rect->width} * rect->height;
            left += rect->width;
            if (left == width) { left = 0; top += rect->height; }
        }
        check(!left && top == height && area == std::uint64_t{width} * height, "and cover the screen once");
    }
}

void limits() {
    Message frame;
    frame.op = Op::frame;
    frame.generation = frame.mapping = 1;
    frame.frame[7] = frame.frame[8] = 1;
    frame.body.assign(max_message_bytes - header_bytes - frame.frame.size(), 0xFF);
    const auto largest = encode(frame, Direction::host_to_viewer);
    check(largest && largest->size() == 262'108 && decode(*largest, Direction::host_to_viewer), "the largest picture fits");
    frame.body.push_back(0xFF);
    check(!encode(frame, Direction::host_to_viewer), "a larger picture is refused");
    auto oversized = *largest;
    oversized.push_back(0xFF);
    check(!decode(oversized, Direction::host_to_viewer), "a larger message is refused");

    Message tiles;
    tiles.op = Op::tiles;
    tiles.generation = tiles.mapping = 1;
    tiles.base = tiles.frame = frame.frame;
    tiles.frame[7] = 2;
    tiles.tiles = {{0, TileFormat::png, std::vector<std::uint8_t>(100'000, 0xFF)}, {1, TileFormat::jpeg, std::vector<std::uint8_t>(145'647, 0xFF)}};
    const auto full = encode(tiles, Direction::host_to_viewer);
    check(full && full->size() == 245'724 && full->capacity() == full->size() && full->size() + record_overhead_bytes == max_picture_record_bytes, "the largest tiles fit");
    const auto read = decode(*full, Direction::host_to_viewer);
    check(read && read->tiles.size() == 2 && read->tiles[1].data == tiles.tiles[1].data && read->tiles[1].format == TileFormat::jpeg, "and are read again");
    tiles.tiles[1].data.push_back(0xFF);
    check(!encode(tiles, Direction::host_to_viewer), "one byte more is refused");
    auto longer = *full; // The last tile says so, and it is all there.
    longer.push_back(0xFF);
    const auto length = static_cast<std::uint32_t>(tiles.tiles[1].data.size());
    for (std::size_t at = 0; at < 4; ++at) longer[63 + 7 + 100'000 + 3 + at] = static_cast<std::uint8_t>(length >> (24 - 8 * at));
    check(!decode(longer, Direction::host_to_viewer), "also on the way in");
    tiles.tiles.pop_back();
    tiles.tiles[0].format = static_cast<TileFormat>(3);
    check(!encode(tiles, Direction::host_to_viewer), "and so is another format");
}

// The host only speaks about the desktop that is being shown. Everything else is nothing to the viewer.
void pauses() {
    Message screen, paused;
    screen.op = Op::screen;
    screen.kind = ScreenKind::ordinary;
    screen.generation = paused.generation = 3;
    screen.mapping = paused.mapping = 2;
    paused.op = Op::paused;
    for (const bool now : {true, false}) {
        paused.paused = now;
        const auto bytes = encode(paused, Direction::host_to_viewer);
        check(bytes && bytes->size() == 14 && bytes->back() == (now ? 1 : 0) && decode(*bytes, Direction::host_to_viewer)->paused == now, "one byte says which of the two it is");
        check(pause_fits(paused, screen), "it is about this desktop");
    }
    for (const auto kind : {ScreenKind::locked, ScreenKind::sign_in, ScreenKind::uac, ScreenKind::unknown}) {
        auto other = screen;
        other.kind = kind;
        check(!pause_fits(paused, other), "another kind of screen begins anew instead");
    }
    for (const auto& [generation, mapping] : {std::pair{2u, 2u}, {4u, 2u}, {3u, 1u}, {3u, 3u}}) {
        auto other = paused;
        other.generation = generation;
        other.mapping = mapping;
        check(!pause_fits(other, screen), "another screen is not meant");
    }
    auto switching = screen;
    switching.op = Op::screen_switch;
    check(!pause_fits(paused, switching) && !pause_fits(screen, screen), "nor is there one between two screens");
}

// What the signature covers is tested with real signatures in lab/signin-proof/safety. This is about the size and the place of things.
void receipts() {
    for (const bool down : {false, true}) {
        Message move;
        move.op = Op::move_tab;
        move.generation = move.mapping = 1;
        move.frame[7] = move.frame[8] = 1;
        move.down = down;
        auto bytes = *encode(move, Direction::viewer_to_host);
        const auto read = decode(bytes, Direction::viewer_to_host);
        check(read && bytes.size() == 38 && bytes[4] == 11 && read->down == down && bytes.back() == (down ? 1 : 0) &&
              !decode(bytes, Direction::host_to_viewer), "only a viewer requests a vertical step");
        bytes.back() = 2;
        check(!decode(bytes, Direction::viewer_to_host), "no third direction");
        bytes.pop_back();
        check(!decode(bytes, Direction::viewer_to_host), "no missing direction");
    }
    for (const auto mode : {Quality::automatic, Quality::text, Quality::faster}) {
        Message choice;
        choice.op = Op::quality;
        choice.generation = choice.mapping = 1;
        choice.frame[7] = choice.frame[8] = 1;
        choice.quality = mode;
        const auto inner = *encode(choice, Direction::viewer_to_host);
        check(inner.size() == 38 && inner[4] == 10 && inner.back() == static_cast<unsigned>(mode) &&
              !decode(inner, Direction::host_to_viewer), "only a viewer can choose a picture quality");
        std::vector<std::uint8_t> proof(proof_magic.begin(), proof_magic.end());
        proof.resize(proof_head_bytes);
        proof.insert(proof.end(), inner.begin(), inner.end());
        proof.resize(proof.size() + signature_bytes);
        const auto read = read_proof(proof);
        check(read && read->message.quality == mode && read->message.frame == choice.frame, "quality is signed over the exact picture");
        proof[7] = 1;
        check(!read_proof(proof), "no elapsed input time");
        proof[7] = 0;
        proof[proof_head_bytes + inner.size() - 1] = 3;
        check(!read_proof(proof), "no other preference");
        proof.pop_back();
        check(!read_proof(proof), "a preference without a value is not an ACK");
    }
    for (const auto op : {Op::ack, Op::cleared, Op::resync}) {
        Message answer;
        answer.op = op;
        answer.generation = answer.mapping = 1;
        answer.frame[7] = answer.frame[8] = 1;
        std::vector<std::uint8_t> proof(proof_magic.begin(), proof_magic.end());
        proof.resize(proof_head_bytes); // No age.
        const auto inner = *encode(answer, Direction::viewer_to_host);
        proof.insert(proof.end(), inner.begin(), inner.end());
        proof.resize(proof.size() + signature_bytes, 7);
        const auto read = read_proof(proof);
        check(proof.size() == 109 && read && read->message.op == op && read->message.frame == answer.frame && !read->painted_ms && read->signature[63] == 7, "a signed receipt has 109 bytes");
        for (const std::size_t at : {std::size_t{3}, std::size_t{7}, std::size_t{11}}) { // FVI1, an age, FC01.
            auto changed = proof;
            changed[at] = at == 7 ? std::uint8_t{1} : std::uint8_t{'1'};
            check(!read_proof(changed), "and nothing else in it is taken");
        }
        proof.push_back(7);
        check(!read_proof(proof), "nor anything after it");
    }
    check(viewer_domain == "frontera-console-viewer-v2" && proof_magic == "FVI2" && message_magic == "FC02", "the names in it");
}

} // namespace

int main(int count, char** values) {
    return staff_console_cases::run(count, values, "Staff console protocol", [](const std::vector<std::string>& lines) {
        int accepted = 0, refused = 0;
        std::map<std::string, int> seen;
        for (const auto& line : lines) {
            if (staff_console_cases::of_trace(line)) continue;
            std::istringstream words(line);
            std::string type;
            words >> type;
            ++seen[type];
            if (type == "message") message(words, accepted, refused);
            else if (type == "fits") fits(words);
            else if (type == "grid") grid(words, line);
            else if (type == "control") {
                int kind = 0, byte = 0;
                std::string verdict;
                words >> kind >> byte >> verdict;
                check(takes_input(static_cast<ScreenKind>(kind), byte != 0) == (verdict == "yes"), line);
            } else if (type == "payload") {
                std::string name;
                words >> name;
                check(name == payload_name, line);
            } else if (type == "time") {
                std::string name;
                int value = 0;
                words >> name >> value;
                check(times.contains(name) && times.at(name) == value, line);
            } else check(false, "Unknown case: " + line);
        }
        check(accepted >= 43 && refused >= 147 && seen["fits"] >= 14 && seen["grid"] >= 15 && seen["control"] == 10 && seen["payload"] == 1 &&
              seen["time"] == static_cast<int>(times.size()), "the shared cases were read");
        whole_grids();
        limits();
        receipts();
        pauses();
    });
}
