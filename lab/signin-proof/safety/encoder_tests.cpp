// Tests for turning one capture into what fits: whole pictures, tiles, time, ownership, hung calls, and a whole attempt with the real
// state machine, the real connection logic and a viewer played by the test. Drawn pictures only.

#include "../../../native/staff_console_encoder.hpp"
#include "fake_viewer.hpp"

#include <bcrypt.h>

#include <atomic>
#include <cmath>
#include <iostream>
#include <random>
#include <set>
#include <stdexcept>

using namespace frontera;
using namespace frontera::staff_peer;
using testing::Port;
using testing::decode_jpeg;
using testing::token;
using testing::view_of;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

enum class Kind { flat, text, busy, noise, photo, checkers };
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
            if (kind == Kind::photo) for (int part = 0; part < 3; ++part) pixel[part] = static_cast<std::uint8_t>(120 + part * 20 + 60 * std::sin((x + seed) / 97.0) * std::cos(y / 61.0) + random() % 9);
            if (kind == Kind::checkers) for (int part = 0; part < 3; ++part) pixel[part] = static_cast<std::uint8_t>((x + y + seed) % 2 ? 255 : part == 2 ? 200 : 0);
            pixel[3] = static_cast<std::uint8_t>(random()); // Never used, so it may be anything.
        }
    return picture;
}

constexpr auto always = [] { return true; };

// ---- What a codec is asked for and how long it takes, without a real clock.

struct Bench {
    struct Try { std::uint32_t width, height; float quality; std::size_t size; Written written; };
    std::vector<Try> tries;
    double time = 0, each = 0; // The clock, and how long each call of the codec takes on it.
    std::function<std::optional<Written>(const Image&)> instead; // What the codec says without being asked. `tries` has only the calls before.
    Encode encode;
    staff_console::Quality quality = staff_console::Quality::automatic;
    bool offer = false, movement = false, independent = false;

    explicit Bench(int at_once = 0) {
        encode = windows_encoder({[this] { return time; }, [this](const Image& image, std::span<std::uint8_t> into, std::size_t& size, const std::function<bool()>& go_on) {
            const auto other = instead ? instead(image) : std::nullopt;
            const auto written = other ? *other : write_image(image, into, size, go_on);
            if (other == Written::too_large) size = into.size() + 1;
            time += each;
            tries.push_back({image.width, image.height, image.quality, size, written});
            return written;
        }, at_once});
    }
    Bench(const Bench&) = delete;
    Bench& operator=(const Bench&) = delete;

    EncodedPicture make(const Picture& picture, std::size_t room, bool tiles = false, std::shared_ptr<const Shown> shown = {}, bool due = false, const std::function<bool()>& wanted = always) {
        tries.clear();
        EncodeTask task;
        if (picture) {
            check(task.picture.reserve(picture.width(), picture.height()), "a picture is copied");
            std::copy(picture.pixels().begin(), picture.pixels().end(), task.picture.pixels().begin());
        }
        task.room = room;
        task.until_ms = GetTickCount64() + 60'000;
        task.tiles = tiles;
        task.independent = independent;
        task.quality = quality;
        task.offer_quality = offer;
        task.offer_move = movement;
        task.due = due;
        task.shown = std::move(shown);
        return encode(task, wanted);
    }
};

constexpr std::size_t least = 32 * 1024, start = 40 * 1024, most = staff_console::max_picture_record_bytes; // What the budget gives.

// Everything in a JPEG in front of its pixels: no metadata, one plain frame, and how much color detail there is.
void inspect_jpeg(std::span<const std::uint8_t> jpeg, std::uint32_t width, std::uint32_t height, int sampling) {
    check(jpeg.size() > 4 && jpeg[0] == 0xFF && jpeg[1] == 0xD8 && jpeg[jpeg.size() - 2] == 0xFF && jpeg[jpeg.size() - 1] == 0xD9, "a JPEG begins and ends as one");
    bool frame = false;
    std::size_t at = 2;
    for (; jpeg[at + 1] != 0xDA; at += 2 + (jpeg[at + 2] << 8 | jpeg[at + 3])) {
        const auto kind = jpeg[at + 1];
        check(at + 20 < jpeg.size() && jpeg[at] == 0xFF, "a JPEG is made of its parts");
        check(kind == 0xE0 || kind == 0xDB || kind == 0xC4 || kind == 0xC0 || kind == 0xDD, "nothing but what a picture needs: " + std::to_string(kind));
        if (kind != 0xC0) continue;
        frame = true;
        check((jpeg[at + 5] << 8 | jpeg[at + 6]) == static_cast<int>(height) && (jpeg[at + 7] << 8 | jpeg[at + 8]) == static_cast<int>(width), "its own size is right");
        check(jpeg[at + 9] == 3 && jpeg[at + 11] == sampling && jpeg[at + 14] == 0x11 && jpeg[at + 17] == 0x11, "with the color detail that was asked for");
    }
    check(frame && at <= 2'048, "and its headers are small");
}

void inspect_png(std::span<const std::uint8_t> png) {
    const std::set<std::string> known{"IHDR", "sRGB", "gAMA", "IDAT", "IEND"};
    std::string last;
    std::size_t at = 8;
    while (at + 12 <= png.size()) {
        last.assign(png.begin() + at + 4, png.begin() + at + 8);
        check(known.contains(last), "a PNG has only the parts that the viewer takes: " + last);
        at += 12 + (std::size_t{png[at]} << 24 | std::size_t{png[at + 1]} << 16 | std::size_t{png[at + 2]} << 8 | png[at + 3]);
    }
    check(at == png.size() && last == "IEND" && png[24] == 8 && png[25] == 2 && !png[28], "eight bits, RGB, in one pass, and nothing behind it");
}

void inspect_whole(const EncodedPicture& made, const Picture& from, std::size_t room) {
    check(made.outcome == Encoding::whole && made.jpeg && made.tiles.empty() && made.jpeg.size() + whole_overhead_bytes <= room, "a whole picture fits its room, outcome " + std::to_string(static_cast<int>(made.outcome)));
    const auto part = [](std::uint32_t side, double scale) { return std::max(1u, static_cast<std::uint32_t>(side * scale + 1e-9)); };
    const bool known = std::any_of(std::begin(jpeg_steps), std::end(jpeg_steps), [&](const JpegStep& step) { return made.width == part(from.width(), step.scale) && made.height == part(from.height(), step.scale); });
    check(made.emergency ? made.width <= 64 && made.height <= 64 && (made.width <= 48 || made.height <= 48) : known, "at one of the known sizes");
    inspect_jpeg(made.jpeg.view(), made.width, made.height, 0x22);
    const auto back = decode_jpeg(made.jpeg.view());
    check(back.width == made.width && back.height == made.height, "and can be read");
}

// The viewer: it lays tiles over what it has, all or none, and can say what is really on its canvas.
struct Canvas {
    std::uint32_t width = 0, height = 0;
    std::vector<std::uint8_t> bgr;
    std::shared_ptr<const Shown> shown;
    int lossless = 0, lossy = 0;

    void take(const EncodedPicture& made, const Picture& from, std::size_t room) {
        const auto count = staff_console::tile_count(from.width(), from.height());
        check(made.after && made.after->width == from.width() && made.after->height == from.height() && made.after->digests.size() == count && made.after->sharp.size() == count, "what the viewer shows then is described");
        if (made.outcome == Encoding::whole) {
            inspect_whole(made, from, room);
            check(std::none_of(made.after->sharp.begin(), made.after->sharp.end(), [](auto one) { return one != 0; }), "a whole picture makes nothing sharp");
            width = from.width();
            height = from.height();
            bgr.assign(std::size_t{width} * height * 3, 0);
            shown = made.after;
            return;
        }
        check(made.outcome == Encoding::tiles && shown && !made.jpeg && !made.tiles.empty(), "tiles come over a picture");
        staff_console::Message message;
        message.op = staff_console::Op::tiles;
        message.generation = message.mapping = 1;
        message.frame[7] = 2;
        message.base[7] = 1;
        message.frame[9] = message.base[9] = 1;
        message.tiles = made.tiles;
        const auto bytes = staff_console::encode(message, staff_console::Direction::host_to_viewer);
        check(bytes && bytes->size() + staff_console::record_overhead_bytes <= room && staff_console::decode(*bytes, staff_console::Direction::host_to_viewer), "they are a valid message that fits its room");
        std::set<std::uint32_t> sent;
        for (const auto& tile : made.tiles) {
            const auto part = staff_console::tile_rect(width, height, tile.index);
            check(part.has_value(), "a tile is on the screen");
            sent.insert(tile.index);
            lay(tile, *part, from);
        }
        for (std::uint32_t index = 0; index < count; ++index) {
            const bool same = made.after->digests[index] == shown->digests[index];
            check(sent.contains(index) ? made.after->sharp[index] == 1 : same && made.after->sharp[index] == shown->sharp[index], "whatever was not sent shows the same as before");
        }
        shown = made.after;
    }

    void lay(const staff_console::Tile& tile, const staff_console::TileRect& part, const Picture& from) {
        const bool png = tile.format == staff_console::TileFormat::png;
        if (png) inspect_png(tile.data); else inspect_jpeg(tile.data, part.width, part.height, 0x11);
        const auto back = decode_jpeg(tile.data);
        check(back.width == part.width && back.height == part.height, "with its real size");
        std::uint64_t off = 0;
        std::vector<std::uint8_t> own;
        for (std::uint32_t y = 0; y < part.height; ++y)
            for (std::uint32_t x = 0; x < part.width; ++x)
                for (int c = 0; c < 3; ++c) {
                    const auto is = back.bgr[(std::size_t{y} * part.width + x) * 3 + c];
                    own.push_back(from.pixels()[(std::size_t{part.top + y} * width + part.left + x) * 4 + c]);
                    off += std::abs(is - own.back());
                    bgr[(std::size_t{part.top + y} * width + part.left + x) * 3 + c] = is;
                }
        check(png ? off == 0 : off < std::uint64_t{part.width} * part.height * 3 * 50, "and the right pixels, exactly those of the screen as a PNG");
        ++(png ? lossless : lossy);
        if (png && tile.data.size() <= small_png_bytes) return;
        std::vector<std::uint8_t> other(200'000); // The other format, for the rule between the two.
        std::size_t size = 0;
        check(write_image({own, part.width, part.height, png ? staff_console::TileFormat::jpeg : staff_console::TileFormat::png, tile_quality, png}, other, size, always) == Written::done, "the other format works as well");
        const double as_png = static_cast<double>(png ? tile.data.size() : size), as_jpeg = static_cast<double>(png ? size : tile.data.size());
        check(png ? as_png <= 1.25 * as_jpeg : as_png > 8'192 && as_png > 1.25 * as_jpeg, "the smaller one is taken, with an advantage for the exact one");
    }

    bool equals(const Picture& from) const {
        for (std::size_t at = 0; at < bgr.size() / 3; ++at) for (int c = 0; c < 3; ++c) if (bgr[at * 3 + c] != from.pixels()[at * 4 + c]) return false;
        return true;
    }
};

// Whole pictures: the ladder, what it remembers, and the last resort.
void sizes() {
    constexpr std::pair<Kind, const char*> kinds[] = {{Kind::flat, "plain"}, {Kind::text, "text"}, {Kind::busy, "busy"}, {Kind::noise, "noise"}, {Kind::photo, "photo"}, {Kind::checkers, "checkers"}};
    for (const auto& [width, height] : {std::pair{1920u, 1080u}, {1280u, 800u}, {1080u, 1920u}, {2560u, 1440u}, {3840u, 2160u}})
        for (const auto& [kind, name] : kinds) {
            const auto picture = draw(width, height, kind);
            for (const auto room : {least, start, most}) {
                Bench bench;
                const auto made = bench.make(picture, room);
                inspect_whole(made, picture, room);
                check(made.steps == static_cast<int>(bench.tries.size()) && made.steps <= whole_tries + 2 && made.after && made.after->digests.size() == 1, "in three tries, or with the last resort after them");
                const auto again = bench.make(picture, room, false, {}, true);
                inspect_whole(again, picture, room);
                check(again.width >= made.width && !again.emergency, "what was learned never makes the next picture worse");
                if (width == 1920) std::cout << "1920x1080 " << name << " in " << room / 1024 << " KiB: " << made.width << "x" << made.height << ", " << made.jpeg.size() << " bytes, " << made.steps << " tries" << (made.emergency ? ", last resort" : "")
                                             << ". Then " << again.width << "x" << again.height << ", " << again.jpeg.size() << " bytes, " << again.steps << " tries\n";
                if (kind == Kind::flat && room >= start && width <= 1920) {
                    const auto back = decode_jpeg(made.jpeg.view());
                    check(made.width == width && std::abs(back.bgr[0] - 120) < 4 && std::abs(back.bgr[1] - 60) < 4 && std::abs(back.bgr[2] - 30) < 4, "a simple screen keeps its full size and its colors");
                }
            }
        }

    const auto text = draw(1920, 1080, Kind::text);
    Bench learned;
    (void)learned.make(text, start);
    check(learned.tries[0].width == 960 && learned.tries[0].quality == 0.50f, "a screen nobody knows begins at half its size");
    for (int turn = 0; turn < 4; ++turn) (void)learned.make(text, start);
    const auto settled = learned.make(text, start);
    check(settled.steps == 1, "and what has fitted once is the first thing tried: " + std::to_string(settled.steps));
    const auto smaller = learned.make(text, least), larger = learned.make(text, most);
    check(smaller.steps <= 2 && smaller.width <= settled.width && larger.width >= settled.width, "also with another room");
    std::uint32_t last = 0;
    for (std::size_t room = 8 * 1024; room <= most; room *= 2) { // Each with nothing remembered.
        Bench own;
        const auto made = own.make(text, room);
        check(made.width >= last, "more room never gives a smaller picture");
        last = made.width;
    }
    for (const auto& [width, height, extra] : {std::tuple{1280u, 800u, true}, {1024u, 768u, true}, {1366u, 768u, false}, {1920u, 1080u, false}}) {
        const auto picture = draw(width, height, Kind::text);
        std::set<float> qualities;
        for (std::size_t room = 20'000; room <= most; room += 9'000) {
            Bench own;
            for (int turn = 0; turn < 3; ++turn) {
                (void)own.make(picture, room);
                for (const auto& one : own.tries) if (one.width == width) qualities.insert(one.quality);
            }
        }
        check(extra == (qualities.contains(0.70f) || qualities.contains(0.55f)), "only small screens have two more steps at their own size");
    }
    { // A picture that is suddenly much harder. Each miss is learned from, and something always comes out.
        const auto easy = draw(1920, 1080, Kind::flat), hard = draw(1920, 1080, Kind::noise);
        Bench own;
        for (int turn = 0; turn < 3; ++turn) (void)own.make(easy, start);
        inspect_whole(own.make(hard, least), hard, least);
        (void)own.make(easy, start);
        check(own.make(easy, start).width == 1920, "and back again");
    }

    // Every shape, also the longest ones, in the smallest room. Also on a PC so slow that the first try takes all the time there is.
    for (const auto& [width, height] : {std::pair{1u, 1u}, {2u, 1u}, {1u, 3u}, {7u, 5u}, {63u, 49u}, {16'384u, 1u}, {1u, 16'384u}, {16'384u, 1'024u}, {1'024u, 16'384u}, {4'096u, 4'096u}, {3'841u, 2'160u}, {641u, 2'161u}})
        for (const auto kind : {Kind::noise, Kind::checkers}) {
            const auto picture = draw(width, height, kind);
            Bench own, slow;
            inspect_whole(own.make(picture, least, true), picture, least); // Without anything shown, tiles have nothing to lie on.
            slow.each = 400;
            inspect_whole(slow.make(picture, least), picture, least);
            check(slow.tries.size() <= 3, "a slow PC makes one try and the last resort");
        }
    const auto noise = draw(1280, 800, Kind::noise);
    for (const bool upright : {false, true}) {
        const auto picture = upright ? draw(800, 1280, Kind::noise) : draw(1280, 800, Kind::noise);
        Bench misses;
        misses.instead = [&](const Image&) { return misses.tries.size() < 3 ? std::optional(Written::too_large) : std::nullopt; };
        const auto rescued = misses.make(picture, least);
        inspect_whole(rescued, picture, least);
        check(!rescued.emergency && rescued.steps == 4 && rescued.width == picture.width() / 16, "after three misses comes the smallest step");
        Bench worst;
        worst.instead = [&](const Image& image) { return image.width * image.height > 64 * 48 ? std::optional(Written::too_large) : std::nullopt; };
        const auto resort = worst.make(picture, least);
        inspect_whole(resort, picture, least);
        check(resort.emergency && resort.steps == 5 && resort.width == (upright ? 40u : 64u) && resort.height == (upright ? 64u : 40u) && resort.jpeg.size() < 4'096, "then the last resort, which is tiny and says what it is");
    }

    const auto tiny = encode_picture(draw(1, 1, Kind::flat), 4'096, always);
    check(tiny.jpeg && tiny.width == 1 && tiny.height == 1, "one pixel is a picture too");
    check(encode_picture({}, 4'096, always).outcome == Encoding::invalid_capture && encode_picture(noise, 0, always).outcome == Encoding::oversize && encode_picture(noise, max_host_media_bytes + 1, always).outcome == Encoding::oversize &&
          encode_picture(noise, 300, always).outcome == Encoding::oversize && !encode_picture(noise, 300, always).jpeg, "nothing comes from nothing, or from an impossible room");
}

// A preference can change detail and work, never what has to be delivered.
void preferences() {
    using staff_console::Quality;
    const auto picture = draw(1024, 64, Kind::text);
    Bench bench;
    const auto automatic = bench.make(picture, start, true);
    bench.offer = true;
    const auto marked = bench.make(picture, start, true);
    const auto jpeg = marked.jpeg.view();
    const std::array<std::uint8_t, 12> offer{255, 254, 0, 10, 'F', 'C', '0', '2', '-', 'Q', '=', '1'};
    const auto at = jpeg.size() >= 6 && jpeg[3] == 0xe0 ? 4u + jpeg[4] * 256u + jpeg[5] : 2u;
    check(marked.outcome == Encoding::whole && jpeg.size() + whole_overhead_bytes <= start && at + offer.size() < jpeg.size() &&
          std::equal(offer.begin(), offer.end(), jpeg.begin() + at) && jpeg[at + offer.size()] == 255 &&
          testing::decode_jpeg(jpeg).bgr == testing::decode_jpeg(automatic.jpeg.view()).bgr,
          "old decoders see identical pixels and the desktop offer fits its budget");
    bench.movement = true;
    const auto both = bench.make(picture, start, true);
    const auto bytes = both.jpeg.view();
    const std::array<std::uint8_t, 12> move{255, 254, 0, 10, 'F', 'C', '0', '2', '-', 'M', '=', '1'};
    check(both.outcome == Encoding::whole && bytes.size() + whole_overhead_bytes <= start && bytes.size() > at + 24 &&
          std::equal(offer.begin(), offer.end(), bytes.begin() + at) && std::equal(move.begin(), move.end(), bytes.begin() + at + 12) &&
          testing::decode_jpeg(bytes).bgr == testing::decode_jpeg(automatic.jpeg.view()).bgr,
          "older viewers still see the quality offer and identical pixels");
    bench.movement = false;
    bench.offer = false;
    bench.quality = Quality::faster;
    const auto still = bench.make(picture, start, true, automatic.after);
    check(still.outcome == Encoding::tiles && still.after->all_sharp(), "Faster restores native detail once motion stops");
    check(bench.make(picture, start, true, still.after).outcome == Encoding::unchanged && bench.tries.empty(), "no extra work after refinement");
    const auto due = bench.make(picture, start, true, still.after, true);
    check(due.outcome == Encoding::tiles && due.tiles.size() == 1, "Faster still refreshes a quiet screen");
    const auto changed = bench.make(draw(1024, 64, Kind::flat), start, true, automatic.after);
    check(changed.outcome == Encoding::tiles && changed.tiles.size() == 2, "Faster never leaves out changed tiles");
    auto moving = draw(1024, 64, Kind::text);
    moving.pixels()[0] ^= 1;
    const auto active = bench.make(moving, start, true, automatic.after);
    check(active.outcome == Encoding::tiles && active.tiles.size() == 1 && active.tiles[0].index == 0 && !active.after->all_sharp(),
          "Faster sends only the changed part during motion");
    const auto quiet = bench.make(moving, start, true, active.after);
    check(quiet.outcome == Encoding::tiles && quiet.tiles.size() == 1 && quiet.tiles[0].index == 1 && quiet.after->all_sharp(),
          "Faster supplies the deferred part on the first still pass");
    const auto busy = bench.make(draw(1920, 1080, Kind::noise), staff_console::max_picture_record_bytes, true);
    check(busy.outcome == Encoding::whole && busy.jpeg.size() + whole_overhead_bytes <= faster_bytes, "Faster caps the whole encrypted record");
    bench.quality = Quality::automatic;
    const auto sharp = bench.make(picture, start, true, automatic.after);
    check(sharp.outcome == Encoding::tiles && sharp.after->all_sharp(), "the default still refines");
    Bench direct;
    direct.independent = true;
    const auto fresh = direct.make(picture, most, true);
    check(fresh.outcome == Encoding::whole && !direct.tries.empty(), "direct starts with a whole picture");
    const auto freshQuality = direct.tries.front().quality;
    const auto rest = direct.make(picture, most, true, fresh.after, true);
    check(rest.outcome == Encoding::whole && rest.tiles.empty() && !direct.tries.empty() &&
          direct.tries.front().quality > freshQuality && rest.jpeg.size() + whole_overhead_bytes <= most,
          "independent quiet refresh sharpens within its existing budget");
    bench.quality = Quality::text;
    check(text_quality(0.93f) == 1.0f && text_quality(1.0f) == 1.0f, "even a higher future step cannot exceed the codec limit");
    const auto whole = bench.make(picture, most);
    check(whole.outcome == Encoding::whole && !bench.tries.empty() && bench.tries.front().quality == text_quality(jpeg_steps[0].quality) &&
          std::all_of(bench.tries.begin(), bench.tries.end(), [](const auto& step) { return step.quality <= 1.0f; }), "Sharper text stays within JPEG quality limits");
    const auto finer = bench.make(picture, start, true, sharp.after);
    check(finer.outcome == Encoding::tiles && finer.tiles.size() == 2 && finer.tiles.front().format == staff_console::TileFormat::png && finer.after->all_sharp(),
          "Sharper text revisits an already refined desktop");
    check(bench.make(picture, start, true, finer.after).outcome == Encoding::unchanged, "only once per choice");
}

// The end of its time, a codec that is broken, and somebody who changes his mind.
void outcomes() {
    const auto text = draw(1920, 1080, Kind::text), noise = draw(1920, 1080, Kind::noise), photo = draw(1920, 1080, Kind::photo);
    Bench bench;
    check(bench.make({}, start).outcome == Encoding::invalid_capture && bench.tries.empty(), "a capture without pixels is none");
    for (const std::size_t room : {std::size_t{0}, std::size_t{1}, whole_overhead_bytes, whole_overhead_bytes + 200}) {
        const auto made = bench.make(text, room);
        check(made.outcome == Encoding::oversize && !made.jpeg && !made.after, "a room that takes nothing is said to be one");
    }
    EncodeTask old;
    old.picture = draw(64, 64, Kind::flat);
    old.room = start;
    old.until_ms = GetTickCount64();
    check(bench.encode(old, always).outcome == Encoding::expired, "a capture whose time is over is not begun");
    EncodedPicture hurried;
    do { // Again if this PC was busy just then.
        old.until_ms = GetTickCount64() + 29;
        hurried = bench.encode(old, always);
    } while (hurried.outcome == Encoding::expired);
    check(hurried.outcome == Encoding::whole && hurried.emergency && hurried.steps == 1, "with hardly any time left only the last resort is made");

    for (const double each : {10.0, 40.0, 60.0, 149.0, 151.0, 1'000.0}) { // How long one call of the codec takes.
        const auto before = std::min<std::size_t>(3, static_cast<std::size_t>(std::ceil(150 / each)));
        Bench slow;
        slow.each = each;
        slow.instead = [&](const Image&) { return slow.tries.size() < before ? std::optional(Written::too_large) : std::nullopt; };
        inspect_whole(slow.make(noise, start), noise, start);
        check(slow.tries.size() > before && slow.tries.size() <= before + 2, "no try begins after 150 ms: " + std::to_string(slow.tries.size()));
    }

    const auto shown = bench.make(text, most, true).after;
    for (const bool tiles : {false, true})
        for (std::size_t broken = 0;; ++broken) {
            Bench own;
            own.instead = [&](const Image&) { return own.tries.size() == broken ? std::optional(Written::failed) : std::nullopt; };
            const auto made = own.make(text, start, tiles, tiles ? shown : nullptr);
            if (own.tries.size() <= broken) { check(broken > 0 && made.outcome == (tiles ? Encoding::tiles : Encoding::whole), "without a fault it works"); break; }
            check(made.outcome == Encoding::codec_error && !made.jpeg && made.tiles.empty() && !made.after && own.tries.size() == broken + 1, "a broken codec is never taken for a picture that does not fit");
        }

    // Nobody wants it any more, at every single question on each way through. Nothing is left, and nothing more is begun.
    const std::vector<std::tuple<const Picture*, std::size_t, bool, bool, Encoding>> ways{
        {&noise, least, false, false, Encoding::whole}, {&text, most, true, true, Encoding::tiles}, {&photo, start, true, false, Encoding::whole}, {&photo, least, true, true, Encoding::whole}};
    for (const auto& [picture, room, tiles, with, expected] : ways) {
        int asked = 0;
        Bench own;
        check(own.make(*picture, room, tiles, with ? shown : nullptr, true, [&] { ++asked; return true; }).outcome == expected, "each way leads where it should");
        const int all = asked;
        check(all > 30, "it asks often: " + std::to_string(all));
        for (int allowed = 0; allowed < all; ++allowed) {
            Bench again;
            asked = 0;
            const auto made = again.make(*picture, room, tiles, with ? shown : nullptr, true, [&] { return asked++ < allowed; });
            check(made.outcome == Encoding::cancelled && !made.jpeg && made.tiles.empty() && !made.after && asked <= allowed + 4, "a picture nobody wants any more is dropped at the next step: " + std::to_string(allowed) + " of " + std::to_string(all) + ", asked " + std::to_string(asked));
        }
    }
}

TileDigest plain_digest(const Picture& picture, const staff_console::TileRect& part) {
    std::vector<std::uint8_t> bytes;
    for (std::uint32_t y = 0; y < part.height; ++y) for (std::uint32_t x = 0; x < part.width; ++x) for (int c = 0; c < 3; ++c) bytes.push_back(picture.pixels()[(std::size_t{part.top + y} * picture.width() + part.left + x) * 4 + c]);
    TileDigest digest{};
    check(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest.data(), static_cast<ULONG>(digest.size())) >= 0, "Windows hashes");
    return digest;
}

// Shows one capture until all of it is sharp, as the media service does. Says how many pictures that took.
int settle(Bench& bench, Canvas& canvas, const Picture& picture, std::size_t room) {
    for (int turn = 0; turn < 400; ++turn) {
        const auto made = bench.make(picture, room, true, canvas.shown);
        if (made.outcome == Encoding::unchanged) {
            check(canvas.shown->all_sharp() && !made.after && made.tiles.empty() && bench.tries.empty(), "nothing is left to send only when all of it is sharp, and then no codec is called");
            return turn;
        }
        canvas.take(made, picture, room);
    }
    throw std::runtime_error("A screen never became sharp");
}

void tiles() {
    int screens = 0; // Every size up to the largest one, with odd edges.
    for (const std::uint32_t width : {1u, 2u, 511u, 512u, 513u, 1'280u, 1'917u, 1'920u, 2'560u, 3'839u, 3'840u})
        for (const std::uint32_t height : {1u, 63u, 64u, 65u, 800u, 1'022u, 1'080u, 1'440u, 2'159u, 2'160u}) {
            const auto picture = draw(width, height, ++screens % 7 ? Kind::text : Kind::photo);
            Bench bench;
            Canvas canvas;
            settle(bench, canvas, picture, most);
            check(canvas.lossy || canvas.equals(picture), "every pixel of the screen arrives");
        }
    check(screens == 110, "all sizes were tried");
    for (const auto& [width, height] : {std::pair{3'841u, 2'160u}, {3'840u, 2'161u}, {2'160u, 3'840u}}) { // Larger ones have whole pictures only.
        const auto picture = draw(width, height, Kind::text);
        Bench bench;
        const auto first = bench.make(picture, most, true);
        check(first.after->digests.size() == 1 && bench.make(picture, most, true, first.after).outcome == Encoding::unchanged && bench.make(picture, most, true, first.after, true).outcome == Encoding::whole, "a screen without a grid is one thing");
    }

    for (const int at_once : {0, 1, 2, 3, 8}) { // The digests are the same ones, however they are made, and the fourth byte of a pixel means nothing.
        auto picture = draw(1'917, 1'022, Kind::busy);
        Bench bench(at_once);
        const auto shown = bench.make(picture, most, true).after;
        for (std::uint32_t index = 0; index < shown->digests.size(); ++index) check(shown->digests[index] == plain_digest(picture, *staff_console::tile_rect(1'917, 1'022, index)), "a digest is that of the pixels");
        for (std::size_t at = 3; at < picture.pixels().size(); at += 4) picture.pixels()[at] ^= 0x55;
        check(bench.make(picture, most, true).after->digests == shown->digests, "and of nothing else");
    }

    for (const auto& [width, height] : {std::pair{1'920u, 1'080u}, {1'917u, 1'022u}}) { // A page at rest. Then one pixel changes in each corner of some tiles.
        auto picture = draw(width, height, Kind::text);
        Bench bench;
        Canvas canvas;
        canvas.take(bench.make(picture, start, true), picture, start);
        const auto second = bench.make(picture, start, true, canvas.shown);
        check(second.outcome == Encoding::tiles, "the sharp parts follow the first picture at once, although nothing has changed");
        canvas.take(second, picture, start);
        std::cout << width << "x" << height << " text: sharp after " << settle(bench, canvas, picture, start) + 2 << " pictures of 40 KiB\n";
        check(canvas.equals(picture) && !canvas.lossy, "text arrives exactly as it is on the screen");
        const auto count = static_cast<std::uint32_t>(canvas.shown->digests.size()), columns = (width - 1) / 512 + 1;
        const auto due = bench.make(picture, start, true, canvas.shown, true);
        check(due.outcome == Encoding::tiles && due.tiles.size() == 1 && due.tiles[0].index == count - 1 && bench.tries.size() == 1, "a screen at rest is proved with one small tile");
        canvas.take(due, picture, start);
        for (const auto index : {0u, columns - 1, count - columns, count - 1, count / 2}) {
            const auto part = *staff_console::tile_rect(width, height, index);
            for (const auto& [x, y] : {std::pair{0u, 0u}, {part.width - 1, 0u}, {0u, part.height - 1}, {part.width - 1, part.height - 1}}) {
                picture.pixels()[(std::size_t{part.top + y} * width + part.left + x) * 4 + (x + y) % 3] ^= 1;
                const auto made = bench.make(picture, least, true, canvas.shown);
                check(made.outcome == Encoding::tiles && made.tiles.size() == 1 && made.tiles[0].index == index, "one changed pixel is one tile");
                canvas.take(made, picture, least);
                check(canvas.equals(picture), "and arrives");
            }
        }
    }

    { // What has changed goes before everything else, and the middle before the edges.
        auto picture = draw(1'920, 1'080, Kind::busy);
        Bench bench;
        Canvas canvas;
        canvas.take(bench.make(picture, most, true), picture, most);
        picture.pixels()[0] ^= 0xFF; // Top left, the last tile that would be refined.
        const auto made = bench.make(picture, most, true, canvas.shown);
        check(made.outcome == Encoding::tiles && made.tiles.size() > 3 && made.tiles.size() < 60 && made.tiles[0].index == 0, "the changed tile goes with the first ones: " + std::to_string(made.tiles.size()));
        canvas.take(made, picture, most);
        const auto away = [](std::uint32_t index) { const auto part = *staff_console::tile_rect(1'920, 1'080, index); return std::hypot(part.left + part.width / 2.0 - 960, part.top + part.height / 2.0 - 540); };
        double farthest = 0, nearest = 1e9;
        for (std::uint32_t index = 1; index < 68; ++index) if (canvas.shown->sharp[index]) farthest = std::max(farthest, away(index)); else nearest = std::min(nearest, away(index));
        check(farthest <= nearest, "and the others are from the middle outwards");
    }

    { // A page that scrolls, then stops. Whole pictures while too much changes, and sharp soon after.
        Bench bench;
        Canvas canvas;
        for (int step = 0; step < 8; ++step) { // Everything is another page each time.
            const auto picture = draw(1'920, 1'080, step % 2 ? Kind::busy : Kind::text, step);
            const auto made = bench.make(picture, start, true, canvas.shown);
            check(made.outcome == Encoding::whole, "more changes than room are a whole picture");
            canvas.take(made, picture, start);
        }
        const auto page = draw(1'920, 1'080, Kind::text);
        settle(bench, canvas, page, start);
        check(canvas.equals(page), "and the page becomes sharp once it rests, also in a small room");
        auto moved = draw(1'920, 1'080, Kind::text);
        std::copy(moved.pixels().begin() + 1'920 * 4 * 9, moved.pixels().end(), moved.pixels().begin()); // Nine rows further.
        const auto made = bench.make(moved, most, true, canvas.shown);
        check(made.outcome == Encoding::tiles && made.tiles.size() >= 60, "with enough room all of a scrolled page goes out sharp at once");
        canvas.take(made, moved, most);
        check(canvas.equals(moved), "with every pixel");
    }

    for (const auto& [kind, name] : {std::pair{Kind::noise, "noise"}, {Kind::checkers, "checkers"}, {Kind::photo, "photo"}}) { // The hard ones.
        const auto picture = draw(1'920, 1'080, kind);
        Bench bench;
        Canvas canvas;
        const int pictures = settle(bench, canvas, picture, most);
        check(kind == Kind::checkers ? !canvas.lossy : canvas.lossy > 0, "noise and photographs go out as JPEG, patterns as they are");
        std::cout << "1920x1080 " << name << ": sharp after " << pictures << " pictures of 240 KiB, " << canvas.lossless << " tiles as PNG, " << canvas.lossy << " as JPEG\n";
        if (kind != Kind::noise) continue; // No single tile of pure noise fits the smallest room.
        const auto first = bench.make(picture, least, true).after;
        check(bench.make(picture, least, true, first).outcome == Encoding::unchanged && bench.make(picture, least, true, first, true).outcome == Encoding::whole, "a tile that fits nowhere never stops the screen");
    }

    { // Time: what has to go out within 80 ms does, or a whole picture. What can wait stops there.
        auto picture = draw(1'920, 1'080, Kind::text);
        Bench bench;
        bench.each = 7;
        Canvas canvas;
        canvas.take(bench.make(picture, start, true), picture, start);
        const auto some = bench.make(picture, most, true, canvas.shown);
        check(some.outcome == Encoding::tiles && some.tiles.size() == 12, "refining stops after 80 ms: " + std::to_string(some.tiles.size()));
        canvas.take(some, picture, most);
        const auto change = [&](std::uint32_t count) { for (std::uint32_t index = 0; index < count; ++index) { const auto part = *staff_console::tile_rect(1'920, 1'080, index); picture.pixels()[(std::size_t{part.top} * 1'920 + part.left) * 4] ^= 1; } };
        change(12);
        const auto just = bench.make(picture, most, true, canvas.shown);
        check(just.outcome == Encoding::tiles && just.tiles.size() == 12, "twelve changes of seven milliseconds are in time");
        canvas.take(just, picture, most);
        change(13);
        const auto late = bench.make(picture, most, true, canvas.shown);
        check(late.outcome == Encoding::whole && late.tiles.empty(), "thirteen are not, and never go out in part");
        canvas.take(late, picture, most);
    }

    { // What the viewer shows is of another size, or of a screen without tiles. Then there is nothing to lay tiles over.
        const auto picture = draw(1'280, 800, Kind::text);
        Bench bench;
        const auto other = bench.make(draw(1'280, 801, Kind::text), most, true).after, whole = bench.make(picture, most).after;
        for (const auto& shown : {std::shared_ptr<const Shown>{}, other, whole, std::shared_ptr<const Shown>(std::make_shared<Shown>())}) check(bench.make(picture, most, true, shown).outcome == Encoding::whole, "then a whole picture comes first");
    }

    { // Lock and sign-in screens: whole pictures, and nothing while nothing changes.
        auto picture = draw(1'920, 1'080, Kind::flat);
        Bench bench;
        const auto first = bench.make(picture, most);
        check(first.after && first.after->digests.size() == 1 && first.after->all_sharp(), "a protected screen is one thing, and sharp at its own size");
        check(bench.make(picture, most, false, first.after).outcome == Encoding::unchanged && bench.tries.empty(), "the same screen is not sent again");
        check(bench.make(picture, most, false, first.after, true).outcome == Encoding::whole, "unless it is due");
        picture.pixels()[picture.pixels().size() - 2] ^= 1;
        const auto next = bench.make(picture, most, false, first.after);
        check(next.outcome == Encoding::whole && next.after->digests != first.after->digests, "or one pixel is another");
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
    const auto dropped = [&](Encoding why) { const auto done = wait(encoder); return done.outcome == why && !done.jpeg && done.tiles.empty() && !done.after; };
    check(!encoder.begin({reference(1), {}, 40'000, soon()}), "nothing is encoded without a picture");
    check(encoder.begin({reference(1), draw(640, 400, Kind::text), 40'000, soon()}) && !encoder.begin({reference(2), draw(8, 8, Kind::flat), 40'000, soon()}), "one picture at a time");
    const auto first = wait(encoder);
    check(first.jpeg && first.ref.number == 1 && !encoder.finished() && encoder.given_back(0), "it is handed over once");
    check(encoder.begin({reference(2), draw(640, 400, Kind::text), 40'000, GetTickCount64()}) && dropped(Encoding::expired), "a picture whose time is over is dropped, whatever was renewed");
    generation = 2;
    check(encoder.begin({reference(3), draw(640, 400, Kind::text), 40'000, soon()}) && dropped(Encoding::cancelled), "so is one of an earlier screen");
    for (int round = 0; round < 100; ++round) { // The screen changes somewhere in the middle.
        const auto own = generation.load();
        check(encoder.begin({reference(4 + round, own), draw(640, 400, Kind::busy, round), 20'000, soon()}), "a picture begins");
        for (int spin = 0; spin < round * 400; ++spin) YieldProcessor();
        generation = own + 1;
        const auto done = wait(encoder);
        check(!done.jpeg || done.ref.stamp.generation == own, "a picture never changes its screen");
    }
    encoder.stop();
    check(encoder.given_back(1'000) && !encoder.begin({reference(999), draw(8, 8, Kind::flat), 40'000, soon()}) && !encoder.finished(), "nothing works after a Stop");
}

// Tiles on the encoder's own thread, and never two pictures in work at once.
void alone() {
    std::atomic<int> working{0}, together{0};
    const auto real = windows_encoder();
    PictureEncoder encoder([](const CaptureRef&) { return true; }, [&](const EncodeTask& task, const std::function<bool()>& wanted) {
        if (++working > 1) ++together;
        auto made = real(task, wanted);
        --working;
        return made;
    });
    std::atomic<bool> over{false}, busy{false};
    std::atomic<int> refused{0};
    std::thread other([&] { // Somebody who pushes in while a picture is in work.
        while (!over) {
            Picture picture;
            if (busy && picture.reserve(8, 8)) refused += !encoder.begin({reference(100'000), std::move(picture), 1, GetTickCount64() + 60'000});
        }
    });
    Canvas canvas;
    for (std::uint32_t number = 1; number <= 40;) {
        const auto changed = [&] { auto picture = draw(640, 400, Kind::text); picture.pixels()[number * 4] ^= 0x80; return picture; };
        if (!encoder.begin({reference(number), changed(), start, GetTickCount64() + 60'000, true, true, canvas.shown})) { (void)encoder.finished(); continue; } // The other one was in time for once.
        busy = true;
        const auto done = wait(encoder);
        busy = false;
        check(done.ref.number == number, "a picture is its own");
        canvas.take(done, changed(), start);
        ++number;
    }
    over = true;
    other.join();
    check(!together && refused > 40 && canvas.lossless >= 14 + 38, "one at a time, whoever asks: " + std::to_string(refused) + ", " + std::to_string(canvas.lossless));
}

// A codec that hangs. The Stop returns at once, says what is still out, and the owner is never asked again after it has gone.
void hangs() {
    for (const bool late : {true, false}) {
        struct Hung { HANDLE in = CreateEventW(nullptr, TRUE, FALSE, nullptr), out = CreateEventW(nullptr, TRUE, FALSE, nullptr); std::atomic<bool> gone{false}; std::atomic<int> asked_late{0}, over{0}; };
        const auto hung = std::make_shared<Hung>();
        auto encoder = std::make_unique<PictureEncoder>([hung](const CaptureRef&) { if (hung->gone) ++hung->asked_late; return true; },
            [hung](const EncodeTask& task, const std::function<bool()>& wanted) {
                SetEvent(hung->in);
                WaitForSingleObject(hung->out, INFINITE);
                auto made = encode_picture(task.picture, task.room, wanted);
                ++hung->over;
                return made;
            });
        check(encoder->begin({reference(1), draw(320, 200, Kind::text), 40'000, GetTickCount64() + 60'000}) && WaitForSingleObject(hung->in, 5'000) == WAIT_OBJECT_0, "a codec hangs");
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

struct Owner final : TransportObserver {
    std::function<bool(const staff_console::Message&)> take = [](const staff_console::Message&) { return true; };
    std::vector<staff_console::Message> got;
    bool evidence(Evidence, std::string_view) override { return true; }
    bool granted(const TransportGrant&) override { return true; }
    bool painted(std::int64_t) override { throw std::runtime_error("A console picture was reported as a plain one"); }
    bool input(View) override { throw std::runtime_error("Console input was reported as plain input"); }
    bool console(const staff_console::Message& message, View proof) override { check(staff_console::read_proof(proof).has_value(), "what the viewer signed comes along"); got.push_back(message); return take(message); }
    void clean_up() override {}
    void ended(const TransportEnd& end) override { reason = end.reason; }
    std::string reason;
};

struct OwnPort { Port own; }; // There before the relay that uses it.
struct Session : OwnPort, testing::Relay {
    Owner owner;
    std::unique_ptr<PeerTransport> connection;

    explicit Session(Payload payload = Payload::console) : Relay(own, payload == Payload::console) {
        connection = std::make_unique<PeerTransport>(std::move(*HostKeys::make()), port, owner, payload);
        check(connection->start(scope, {scope, token(3), token(4)}), "a connection starts");
        join(*connection);
        messages();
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
        {"input in an answer record", [](Session& s, const auto& ref) { s.record(RecordKind::frame_ack, s.sign(message(Op::input, ref.stamp, ref.id))); }},
        {"an answer in an input record", [](Session& s, const auto& ref) { s.record(RecordKind::input, s.sign(message(Op::ack, ref.stamp, ref.id))); }},
        {"an answer that nobody signed", [](Session& s, const auto& ref) { s.record(RecordKind::frame_ack, *staff_console::encode(message(Op::ack, ref.stamp, ref.id), staff_console::Direction::viewer_to_host)); }},
        {"an answer that somebody else signed", [](Session& s, const auto& ref) { crypto::SigningPair other; crypto::make(other); s.record(RecordKind::frame_ack, s.sign(message(Op::ack, ref.stamp, ref.id), &other)); }},
        {"a signature of another answer", [](Session& s, const auto& ref) { auto proof = s.sign(message(Op::ack, ref.stamp, ref.id)); proof.back() ^= 1; s.record(RecordKind::frame_ack, proof); }},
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
        check(!own.host->send_console_picture({1, 1}, jpeg, own.nonce_of_picture(), until, [&](const staff_console::FrameRef&) { ++asked; return false; }) && asked == 1 && own.messages().empty(), "a refused picture is not sent");
        own.pass(1'969);
        check(own.host->phase() == TransportPhase::active, "the leases are live");
        const auto shown = own.host->send_console_picture({1, 1}, jpeg, own.nonce_of_picture(), until, yes);
        check(shown && asked == 2 && own.messages().size() == 1 && *picture_sequence(shown->id) == 1, "a picture is offered until thirty milliseconds before its end");
        own.answer(message(Op::ack, {1, 1}, shown->id));
        own.port.pass(1);
        check(!own.host->send_console_picture({1, 1}, jpeg, own.nonce_of_picture(), until, yes) && asked == 2 && own.messages().empty() && own.host->phase() == TransportPhase::active, "and then nobody is even asked");
        Session late;
        late.host->send_switch(1);
        late.host->send_screen(message(Op::screen, {1, 1}));
        late.messages();
        check(!late.host->send_console_picture({1, 1}, jpeg, late.nonce_of_picture(), late.port.time.monotonic + 40, [&](const staff_console::FrameRef&) { late.port.pass(40); return true; }) && late.messages().empty() &&
              late.host->phase() == TransportPhase::stopping, "a picture that was accepted and could not be sent any more ends the attempt");
        // The PC is busy just when a picture has been accepted. Whatever was left of its time then, the attempt goes on.
        int offered = 0;
        for (int left = 1; left <= 60; ++left) {
            Session busy;
            busy.host->send_switch(1);
            busy.host->send_screen(message(Op::screen, {1, 1}));
            busy.messages();
            bool asked_now = false;
            const bool gone = busy.host->send_console_picture({1, 1}, jpeg, busy.nonce_of_picture(), busy.port.time.monotonic + left, [&](const staff_console::FrameRef&) { busy.port.pass(25); return asked_now = true; }).has_value();
            check(asked_now == (left > 30) && gone == asked_now && busy.messages().size() == (gone ? 1u : 0u) && busy.host->phase() == TransportPhase::active, "with " + std::to_string(left) + " ms left");
            offered += asked_now;
        }
        check(offered == 30, "half of them were offered");
        int questions = 0;
        for (int at = 1; at < 200; ++at) { // Two seconds pass at each single point between the acceptance and the send.
            Session slow;
            slow.host->send_switch(1);
            slow.host->send_screen(message(Op::screen, {1, 1}));
            slow.pass(1'000);
            const auto before = slow.port.media.size();
            const auto by = slow.port.time.monotonic + 900;
            const bool gone = slow.host->send_console_picture({1, 1}, jpeg, slow.nonce_of_picture(), by, [&](const staff_console::FrameRef&) { slow.port.jump_at = at; slow.port.jump_to = by; return true; }).has_value();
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
        check(!stopped.host->send_console_picture({1, 1}, jpeg, stopped.nonce_of_picture(), stopped.port.time.monotonic + 2'000, [&](const staff_console::FrameRef&) { stopped.host->stop(); return true; }) && stopped.messages().empty(), "and a Stop in between wins");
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
    namespace timing = staff_console::timing;
    ends("a screen without a picture", timing::first_picture_ms, [&](Session& it) { it.host->send_switch(1); it.host->send_screen(message(Op::screen, {1, 1})); });
    ends("a picture without an answer", timing::outstanding_ms, [&](Session& it) { it.host->send_switch(1); it.host->send_screen(message(Op::screen, {1, 1})); it.show({1, 1}, jpeg); });
    ends("a picture nobody replaced", timing::visible_ms, shown);
    Session between;
    shown(between);
    between.host->send_switch(2);
    between.pass(60'000);
    check(between.host->phase() == TransportPhase::active, "between screens only the leases count");
    between.host->send_screen(message(Op::screen, {2, 2}));
    between.pass(timing::first_picture_ms);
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
                    const auto picture = decode_jpeg(got.body);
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
            check(encoder.begin({ref, std::move(drawn), it.host->picture_room() + whole_overhead_bytes, GetTickCount64() + 2'000}), "a picture is encoded");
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
                    check(!it.host->send_console_picture(ref.stamp, done.jpeg.view(), it.nonce_of_picture(), begun + 5'000, [&](const auto& frame) { it.port.pass(begun + 2'000 - it.port.time.monotonic); return accept(frame); }) &&
                          !it.host->send_console_picture(ref.stamp, done.jpeg.view(), it.nonce_of_picture(), begun + 2'000, accept) && it.port.media.size() == before, "an old picture is refused by its owner and by the connection");
                    state.return_capture(now(), scope, capture);
                    ++old;
                    continue;
                }
                check(it.host->send_console_picture(ref.stamp, done.jpeg.view(), it.nonce_of_picture(), begun + 2'000, accept).has_value(), "the same picture counts on both sides");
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
        preferences();
        outcomes();
        tiles();
        ownership();
        alone();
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
