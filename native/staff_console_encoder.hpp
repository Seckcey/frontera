#pragma once

// Turns one picture into a JPEG that fits what the connection can carry right now. One at a time, on a thread of its own, so a
// call that hangs never holds up a Stop. It takes the pixels, wipes them, and gives back only a picture that is still current.

#include "secure_console_capture.hpp"
#include "staff_peer_records.hpp"

#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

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

struct EncodedPicture {
    CaptureRef ref;
    Jpeg jpeg; // Empty when nothing fitted, or when it was no longer wanted.
    std::uint32_t width = 0, height = 0;
    int steps = 0;
};

// One whole try, for the thread below and for tests. Asks before every step whether the picture is still wanted.
EncodedPicture encode_picture(const Picture& picture, std::size_t room, const std::function<bool()>& wanted);

class PictureEncoder {
public:
    // Says whether this picture still belongs to the current screen and may still be sent. Never asked once this object is gone.
    using Current = std::function<bool(const CaptureRef&)>;
    using Encode = std::function<EncodedPicture(const Picture&, std::size_t, const std::function<bool()>&)>;

    explicit PictureEncoder(Current current, Encode encode = encode_picture);
    ~PictureEncoder();
    PictureEncoder(const PictureEncoder&) = delete;
    PictureEncoder& operator=(const PictureEncoder&) = delete;

    // `until_ms` is the end of the picture's own life, on GetTickCount64. No later renewal extends it.
    bool begin(const CaptureRef& ref, Picture picture, std::size_t room, std::uint64_t until_ms);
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
