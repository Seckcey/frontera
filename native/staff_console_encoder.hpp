#pragma once

// Turns one capture into what fits the connection right now: a JPEG of the whole screen, or the parts of it that the viewer does not
// have yet. One at a time, on a thread of its own, so a call that hangs never holds up a Stop. It takes the pixels, wipes them, and
// gives back only a picture that is still current.

#include "secure_console_capture.hpp"
#include "staff_console_tiles.hpp"
#include "staff_peer_records.hpp"

#include <algorithm>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace frontera::staff_peer {

using secure_console::CaptureRef;
using secure_console::Picture;

// What a whole picture can be, from the best to the smallest. The sizes are about right for screens full of text, and only against each
// other. What a screen really needs is learned while it is shown.
struct JpegStep { double scale; float quality; double size; bool small_screens = false; };
inline constexpr JpegStep jpeg_steps[] = {
    {1, 0.82f, 1000}, {1, 0.70f, 782, true}, {1, 0.65f, 721}, {1, 0.55f, 630, true}, {0.75, 0.70f, 475}, {0.6, 0.65f, 286}, {0.5, 0.70f, 214}, {0.5, 0.50f, 165},
    {0.4, 0.55f, 105}, {0.375, 0.45f, 84}, {0.25, 0.50f, 34}, {0.25, 0.30f, 24}, {0.1875, 0.40f, 15.5}, {0.125, 0.35f, 6.4}, {0.0625, 0.30f, 2.1}};
inline constexpr std::uint32_t small_screen_pixels = 1'280 * 800; // Up to here the steps for small screens count as well.
// The last resort is at most this large, upright for an upright screen. It fits into every room that the budget ever gives.
inline constexpr std::uint32_t emergency_long = 64, emergency_short = 48;
inline constexpr float emergency_quality = 0.30f;
constexpr float text_quality(float quality) { return std::min(1.0f, quality + 0.08f); }

inline constexpr int whole_tries = 3;      // Before the last resort, and not begun or gone on with after `whole_work_ms`.
inline constexpr int whole_work_ms = 150;
inline constexpr int whole_reserve_ms = 60; // Kept back for the last resort, also at the end of the picture's own life.
inline constexpr std::size_t faster_bytes = 48 * 1024;

// Bytes that wipe themselves.
class Jpeg {
public:
    Jpeg() = default;
    explicit Jpeg(std::size_t size) : bytes_(size) {}
    ~Jpeg() { clear(); }
    Jpeg(const Jpeg&) = delete;
    Jpeg& operator=(const Jpeg&) = delete;
    Jpeg(Jpeg&& other) noexcept : bytes_(std::exchange(other.bytes_, {})) {}
    Jpeg& operator=(Jpeg&& other) noexcept { if (this != &other) { clear(); bytes_ = std::exchange(other.bytes_, {}); } return *this; }

    std::vector<std::uint8_t>& raw() { return bytes_; }
    std::span<const std::uint8_t> view() const { return bytes_; }
    std::size_t size() const { return bytes_.size(); }
    explicit operator bool() const { return !bytes_.empty(); }
    void clear() noexcept { if (!bytes_.empty()) SecureZeroMemory(bytes_.data(), bytes_.size()); bytes_.clear(); }

private:
    std::vector<std::uint8_t> bytes_;
};

// What became of a capture. Only a codec error says that something is broken here. Everything else is part of the day.
enum class Encoding : std::uint8_t {
    none,
    whole,           // One JPEG of the whole screen, smaller than the screen if that is what fits.
    tiles,           // Parts at their own size, over the picture that the viewer has acknowledged.
    unchanged,       // The viewer shows exactly this already, and nothing was due.
    oversize,        // Not even the smallest picture fits into this room.
    cancelled,       // Nobody wants it any more.
    expired,         // Its own time was over.
    codec_error,
    invalid_capture,
};

struct EncodeTask {
    CaptureRef ref;
    Picture picture;
    std::size_t room = 0;               // For the whole encrypted record, as the budget counts it.
    std::uint64_t until_ms = 0;         // The end of the picture's own life, on GetTickCount64. No later renewal extends it.
    bool tiles = false;                 // An ordinary desktop, which may go out in parts.
    bool due = false;                   // Something has to go out, also when the viewer shows exactly this already.
    std::shared_ptr<const Shown> shown; // What the viewer has acknowledged on this screen. Null: only a whole picture can follow.
    staff_console::Quality quality = staff_console::Quality::automatic;
    bool offer_quality = false;         // Only the first whole picture of an ordinary desktop.
    bool independent = false;            // FC03 direct pictures. WSS can refine an acknowledged whole.
    bool offer_move = false;            // Additionally requires control.
};

inline constexpr std::size_t whole_overhead_bytes = staff_console::record_overhead_bytes + staff_console::header_bytes + sizeof(staff_console::FrameId);

struct EncodedPicture {
    CaptureRef ref;
    Encoding outcome = Encoding::none;
    Jpeg jpeg;                              // whole
    std::uint32_t width = 0, height = 0;    // Of the JPEG.
    std::vector<staff_console::Tile> tiles; // tiles, in the order of their numbers
    std::shared_ptr<const Shown> after;     // whole, tiles: what the viewer shows once it has painted this.
    bool emergency = false;                 // whole: only the last resort has fitted.
    int steps = 0;                          // How many tries it took.
    std::uint32_t took_ms = 0;

    EncodedPicture() = default;
    EncodedPicture(EncodedPicture&&) noexcept = default;
    EncodedPicture& operator=(EncodedPicture&& other) noexcept {
        if (this != &other) {
            wipe();
            ref = other.ref;
            outcome = other.outcome;
            jpeg = std::move(other.jpeg);
            width = other.width;
            height = other.height;
            tiles = std::exchange(other.tiles, {});
            after = std::move(other.after);
            emergency = other.emergency;
            steps = other.steps;
            took_ms = other.took_ms;
        }
        return *this;
    }
    ~EncodedPicture() { wipe(); }

    void wipe() noexcept {
        jpeg.clear();
        for (auto& tile : tiles) if (!tile.data.empty()) SecureZeroMemory(tile.data.data(), tile.data.size());
        tiles.clear();
        after.reset();
    }
};

// Nothing but a JPEG of the whole screen, without anything remembered. The room is for the JPEG alone.
EncodedPicture encode_picture(const Picture& picture, std::size_t room, const std::function<bool()>& wanted);

// Three bytes a pixel, blue first, row after row without gaps.
struct Image {
    std::span<const std::uint8_t> pixels;
    std::uint32_t width = 0, height = 0;
    staff_console::TileFormat format{};
    float quality = 0;        // Of a JPEG.
    bool full_color = false;  // JPEG 4:4:4 instead of 4:2:0.
};
enum class Written { done, too_large, stopped, failed };
// Fills `into` and never goes beyond it. `size` is what the whole result needs, also when it was too large.
Written write_image(const Image& image, std::span<std::uint8_t> into, std::size_t& size, const std::function<bool()>& go_on);

struct EncoderCalls { // Tests replace one to make it slow, or to make it fail.
    std::function<double()> clock; // Milliseconds that only go forward.
    std::function<Written(const Image&, std::span<std::uint8_t>, std::size_t&, const std::function<bool()>&)> write = write_image;
    int hashes_at_once = 0;        // 0: what is fastest on this PC. See the encoder.
};

// One whole try. It asks between its steps whether the picture is still wanted, and may remember things from one to the next.
using Encode = std::function<EncodedPicture(const EncodeTask&, const std::function<bool()>& wanted)>;
Encode windows_encoder(EncoderCalls calls = {});

class PictureEncoder {
public:
    // Says whether this picture still belongs to the current screen and may still be sent. Never asked once this object is gone.
    using Current = std::function<bool(const CaptureRef&)>;

    explicit PictureEncoder(Current current, Encode encode = windows_encoder());
    ~PictureEncoder();
    PictureEncoder(const PictureEncoder&) = delete;
    PictureEncoder& operator=(const PictureEncoder&) = delete;

    bool begin(EncodeTask task);
    std::optional<EncodedPicture> finished(); // Once for each picture. Then the next one may begin.

    void stop();
    bool given_back(std::uint32_t wait_ms); // True once nothing is held here. Never true while a call hangs.

private:
    struct Shared;
    static void run(std::shared_ptr<Shared> shared);

    std::shared_ptr<Shared> shared_;
    std::thread thread_;
};

} // namespace frontera::staff_peer
