#pragma once

// Turns one capture into what fits the connection right now: a JPEG of the whole screen, or the parts of it that the viewer does not
// have yet. One at a time, on a thread of its own, so a call that hangs never holds up a Stop. It takes the pixels, wipes them, and
// gives back only a picture that is still current.

#include "secure_console_capture.hpp"
#include "staff_console_tiles.hpp"
#include "staff_peer_records.hpp"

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

// The browser host's own steps, from web/src/staff-tunnel-host-production-encoder.ts. The first result that fits is used.
struct JpegStep { double scale; float quality; };
inline constexpr JpegStep jpeg_steps[] = {{1, 0.72f}, {1, 0.50f}, {0.8, 0.50f}, {0.75, 0.32f}, {0.6, 0.28f}, {0.5, 0.31f}, {0.4, 0.35f}, {0.375, 0.30f}, {0.25, 0.30f}};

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

// One whole try with nothing but a JPEG of the whole screen. The room is for the JPEG alone.
EncodedPicture encode_picture(const Picture& picture, std::size_t room, const std::function<bool()>& wanted);

// One whole try. It asks between its steps whether the picture is still wanted, and may remember things from one to the next.
using Encode = std::function<EncodedPicture(const EncodeTask&, const std::function<bool()>& wanted)>;
Encode windows_encoder();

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
