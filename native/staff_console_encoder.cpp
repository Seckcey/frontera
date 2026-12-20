#include "staff_console_encoder.hpp"

#include <bcrypt.h>
#include <intrin.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <numeric>
#include <utility>

namespace frontera::staff_peer {
namespace {

using Microsoft::WRL::ComPtr;
using staff_console::TileFormat;
using staff_console::TileRect;
using Scratch = Jpeg; // Wipes itself, whatever is in it.

constexpr std::size_t tile_bytes = std::size_t{staff_console::tile_width} * staff_console::tile_height * 3;
constexpr std::size_t tile_room = 128 * 1024; // No PNG of one tile is larger, not even of pure noise.
constexpr std::uint32_t rows_at_once = 64;    // Of long work. In between it can be given up.
constexpr double no_end = std::numeric_limits<double>::infinity();

// A JPEG comment, inside the authenticated picture. Old viewers skip it. The matching viewer never
// sends op 10 to a peer that did not put this exact offer in the first desktop picture.
constexpr std::array<std::uint8_t, 12> quality_offer{0xff, 0xfe, 0, 10, 'F', 'C', '0', '2', '-', 'Q', '=', '1'};

constexpr std::array<std::uint8_t, 12> move_offer{0xff, 0xfe, 0, 10, 'F', 'C', '0', '2', '-', 'M', '=', '1'};

void advertise(std::vector<std::uint8_t>& jpeg, bool movement) {
    if (jpeg.size() < 6 || jpeg[0] != 0xff || jpeg[1] != 0xd8 || jpeg[2] != 0xff) return;
    std::size_t at = 2;
    if (jpeg[3] == 0xe0) { // Leave the JFIF APP0 segment first.
        at = 4u + 256u * jpeg[4] + jpeg[5];
        if (at < 6 || at >= jpeg.size() || jpeg[at] != 0xff) return;
    }
    jpeg.insert(jpeg.begin() + at, quality_offer.begin(), quality_offer.end());
    if (movement) jpeg.insert(jpeg.begin() + at + quality_offer.size(), move_offer.begin(), move_offer.end());
}

double steady_ms() {
    LARGE_INTEGER at{}, second{};
    QueryPerformanceCounter(&at);
    QueryPerformanceFrequency(&second);
    return static_cast<double>(at.QuadPart) * 1'000 / static_cast<double>(second.QuadPart);
}

// Memory of a fixed size for a codec to write into. It takes everything and keeps what fits, because a codec that cannot write says
// only that something went wrong. So a result that is too large is never taken for a broken codec, and its size is known.
class Memory final : public IStream {
public:
    explicit Memory(std::span<std::uint8_t> bytes) : bytes_(bytes) {}
    std::size_t size() const { return static_cast<std::size_t>(end_); }

    IFACEMETHODIMP QueryInterface(REFIID id, void** out) override {
        if (!out) return E_POINTER;
        *out = id == __uuidof(IUnknown) || id == __uuidof(ISequentialStream) || id == __uuidof(IStream) ? this : nullptr;
        return *out ? S_OK : E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return 2; } // It lives longer than the codec, which is gone before the call ends.
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP Read(void*, ULONG, ULONG*) override { return E_NOTIMPL; }
    IFACEMETHODIMP Write(const void* from, ULONG count, ULONG* written) override {
        if (at_ < bytes_.size()) std::copy_n(static_cast<const std::uint8_t*>(from), std::min<std::uint64_t>(count, bytes_.size() - at_), bytes_.data() + at_);
        at_ += count;
        end_ = std::max(end_, at_);
        if (written) *written = count;
        return S_OK;
    }
    IFACEMETHODIMP Seek(LARGE_INTEGER by, DWORD from, ULARGE_INTEGER* now) override {
        const auto to = by.QuadPart + (from == STREAM_SEEK_CUR ? static_cast<std::int64_t>(at_) : from == STREAM_SEEK_END ? static_cast<std::int64_t>(end_) : 0);
        if (to < 0) return STG_E_INVALIDFUNCTION;
        at_ = static_cast<std::uint64_t>(to);
        if (now) now->QuadPart = at_;
        return S_OK;
    }
    IFACEMETHODIMP SetSize(ULARGE_INTEGER) override { return S_OK; }
    IFACEMETHODIMP CopyTo(IStream*, ULARGE_INTEGER, ULARGE_INTEGER*, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    IFACEMETHODIMP Commit(DWORD) override { return S_OK; }
    IFACEMETHODIMP Revert() override { return E_NOTIMPL; }
    IFACEMETHODIMP LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP Stat(STATSTG* out, DWORD) override {
        if (!out) return E_POINTER;
        *out = {};
        out->type = STGTY_STREAM;
        out->cbSize.QuadPart = end_;
        return S_OK;
    }
    IFACEMETHODIMP Clone(IStream**) override { return E_NOTIMPL; }

private:
    std::span<std::uint8_t> bytes_;
    std::uint64_t at_ = 0, end_ = 0;
};

// Whether the codec wrote what it was asked for: its size, eight bits, full or half color detail, and for a PNG plain RGB in one pass.
bool as_asked(const Image& image, std::span<const std::uint8_t> bytes) {
    const auto two = [&](std::size_t at) { return std::uint32_t{bytes[at]} << 8 | bytes[at + 1]; };
    if (image.format == TileFormat::png) {
        constexpr std::uint8_t start[] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'};
        return bytes.size() > 33 && std::equal(std::begin(start), std::end(start), bytes.begin()) && (two(16) << 16 | two(18)) == image.width && (two(20) << 16 | two(22)) == image.height &&
               bytes[24] == 8 && bytes[25] == 2 && !bytes[26] && !bytes[27] && !bytes[28];
    }
    if (bytes.size() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 || bytes[bytes.size() - 2] != 0xFF || bytes[bytes.size() - 1] != 0xD9) return false;
    for (std::size_t at = 2; at + 19 <= bytes.size() && bytes[at] == 0xFF; at += 2 + two(at + 2)) // 0xC0 is the frame of a plain (baseline) JPEG.
        if (bytes[at + 1] == 0xC0)
            return bytes[at + 4] == 8 && two(at + 5) == image.height && two(at + 7) == image.width && bytes[at + 9] == 3 && bytes[at + 11] == (image.full_color ? 0x11 : 0x22) &&
                   bytes[at + 14] == 0x11 && bytes[at + 17] == 0x11;
    return false;
}

// Three bytes a pixel, shrunk by averaging every source pixel that falls into a new one. Small text stays readable that way.
bool shrink(const Picture& from, std::uint32_t width, std::uint32_t height, Scratch& into, const std::function<bool()>& go_on) {
    const auto pixels = from.pixels();
    into = Scratch(std::size_t{width} * height * 3);
    auto* target = into.raw().data();
    const std::uint64_t wide = from.width(), high = from.height();
    for (std::uint64_t y = 0; y < height; ++y) {
        if (y % rows_at_once == 0 && !go_on()) return false;
        if (width == wide && height == high) {
            for (auto* pixel = pixels.data() + y * wide * 4, *end = pixel + wide * 4; pixel < end; pixel += 4, target += 3) { target[0] = pixel[0]; target[1] = pixel[1]; target[2] = pixel[2]; }
            continue;
        }
        const auto top = y * high / height, bottom = std::max(top + 1, (y + 1) * high / height);
        for (std::uint64_t x = 0; x < width; ++x, target += 3) {
            const auto left = x * wide / width, right = std::max(left + 1, (x + 1) * wide / width);
            std::uint32_t sum[3] = {};
            for (auto row = top; row < bottom; ++row)
                for (auto* pixel = pixels.data() + (row * wide + left) * 4, *end = pixel + (right - left) * 4; pixel < end; pixel += 4)
                    for (int part = 0; part < 3; ++part) sum[part] += pixel[part];
            const auto count = static_cast<std::uint32_t>((bottom - top) * (right - left));
            for (int part = 0; part < 3; ++part) target[part] = static_cast<std::uint8_t>((sum[part] + count / 2) / count);
        }
    }
    return true;
}

// One part of a screen without gaps, and without the fourth byte, which means nothing and may change by itself.
void cut(const Picture& from, const TileRect& part, std::uint8_t* into) {
    const auto pixels = from.pixels();
    for (std::uint32_t row = 0; row < part.height; ++row)
        for (auto* pixel = pixels.data() + (std::size_t{part.top + row} * from.width() + part.left) * 4, *end = pixel + std::size_t{part.width} * 4; pixel < end; pixel += 4, into += 3) {
            into[0] = pixel[0];
            into[1] = pixel[1];
            into[2] = pixel[2];
        }
}

// Windows has one way to hash several things at once, with the wide registers that every PC of the last ten years has, and uses the
// processor's own SHA instructions only for one thing at a time. With them, one at a time is the fastest.
int fastest_hashes_at_once() {
    int about[4] = {};
    __cpuid(about, 0);
    if (about[0] < 7) return 8;
    __cpuidex(about, 7, 0);
    return about[1] & (1 << 29) ? 1 : 8;
}

// Digests of all parts of a screen. Nearly every picture shows nothing new, and then this is all that happens.
class Digests {
public:
    explicit Digests(int at_once) : at_once_(std::clamp(at_once, 1, 8)) {
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_MULTI_FLAG) < 0) algorithm_ = nullptr;
        else if (BCryptCreateMultiHash(algorithm_, &hash_, static_cast<ULONG>(at_once_), nullptr, 0, nullptr, 0, BCRYPT_HASH_REUSABLE_FLAG) < 0) hash_ = nullptr;
    }
    ~Digests() {
        if (hash_) BCryptDestroyHash(hash_);
        if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_, 0);
    }
    Digests(const Digests&) = delete;
    Digests& operator=(const Digests&) = delete;

    // One digest for each tile. Without tiles, one of all of them, over the same grid, which then may go on for any size.
    bool read(const Picture& picture, bool tiles, std::vector<TileDigest>& into, const std::function<bool()>& go_on) {
        const auto columns = (picture.width() - 1) / staff_console::tile_width + 1, rows = (picture.height() - 1) / staff_console::tile_height + 1;
        const std::size_t count = std::size_t{columns} * rows;
        Scratch pixels(tile_bytes * at_once_);
        Shown all; // It wipes them.
        all.digests.resize(count);
        for (std::size_t first = 0; first < count; first += at_once_) {
            if (!hash_ || !go_on()) return false;
            const auto now = std::min<std::size_t>(at_once_, count - first);
            BCRYPT_MULTI_HASH_OPERATION work[16];
            for (std::size_t at = 0; at < now; ++at) {
                const auto index = static_cast<std::uint32_t>(first + at), left = index % columns * staff_console::tile_width, top = index / columns * staff_console::tile_height;
                const TileRect part{left, top, std::min(staff_console::tile_width, picture.width() - left), std::min(staff_console::tile_height, picture.height() - top)};
                auto* const own = pixels.raw().data() + at * tile_bytes;
                cut(picture, part, own);
                work[at] = {static_cast<ULONG>(at), BCRYPT_HASH_OPERATION_HASH_DATA, own, part.width * part.height * 3};
                work[now + at] = {static_cast<ULONG>(at), BCRYPT_HASH_OPERATION_FINISH_HASH, all.digests[index].data(), static_cast<ULONG>(sizeof(TileDigest))};
            }
            if (BCryptProcessMultiOperations(hash_, BCRYPT_OPERATION_TYPE_HASH, work, static_cast<ULONG>(now * 2 * sizeof(work[0])), 0) < 0) return false;
        }
        if (tiles) { into.swap(all.digests); return true; }
        into.resize(1);
        return BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, all.digests[0].data(), static_cast<ULONG>(count * sizeof(TileDigest)), into[0].data(), static_cast<ULONG>(sizeof(TileDigest))) >= 0;
    }

private:
    int at_once_;
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
};

class WindowsEncoder {
public:
    explicit WindowsEncoder(EncoderCalls calls) : calls_(std::move(calls)), digests_(calls_.hashes_at_once ? calls_.hashes_at_once : fastest_hashes_at_once()) {
        if (!calls_.clock) calls_.clock = steady_ms;
    }

    EncodedPicture encode(const EncodeTask& task, const std::function<bool()>& wanted) {
        EncodedPicture result;
        const auto tick = GetTickCount64();
        if (!task.picture) result.outcome = Encoding::invalid_capture;
        else if (tick >= task.until_ms) result.outcome = Encoding::expired;
        if (result.outcome != Encoding::none) return result;
        const double until = calls_.clock() + static_cast<double>(task.until_ms - tick);
        const auto& picture = task.picture;
        const std::size_t count = task.tiles && !task.independent ? staff_console::tile_count(picture.width(), picture.height()) : 0;

        const auto after = std::make_shared<Shown>();
        after->width = picture.width();
        after->height = picture.height();
        if (!digests_.read(picture, count != 0, after->digests, wanted)) {
            result.outcome = wanted() ? Encoding::codec_error : Encoding::cancelled;
            return result;
        }
        after->sharp.assign(after->digests.size(), 0);
        const auto* const shown = task.shown && task.shown->width == after->width && task.shown->height == after->height && task.shown->digests.size() == after->digests.size() &&
                                  task.shown->sharp.size() == after->sharp.size() ? task.shown.get() : nullptr;
        const auto room = std::min(task.room, task.quality == staff_console::Quality::faster ? faster_bytes : staff_console::max_picture_record_bytes);
        if (shown && !count && !task.due && shown->digests == after->digests) result.outcome = Encoding::unchanged;
        if (shown && count) tiles(task, *shown, room, until, wanted, *after, result);
        if (result.outcome == Encoding::none) {
            const bool offer = !task.independent && task.offer_quality && !shown;
            const auto comments = offer ? quality_offer.size() + (task.offer_move ? move_offer.size() : 0) : 0;
            const auto overhead = whole_overhead_bytes + comments;
            // A quiet direct refresh has no tile base. Spend its existing
            // budget on the text profile only when the source is unchanged.
            const bool still = task.independent && task.due && task.quality == staff_console::Quality::automatic &&
                               shown && shown->digests == after->digests;
            whole(picture, room > overhead ? room - overhead : 0, until, wanted, result,
                  still ? staff_console::Quality::text : task.quality, comments);
            if (offer && result.outcome == Encoding::whole) advertise(result.jpeg.raw(), task.offer_move);
            if (!count) after->sharp[0] = result.width == picture.width() && result.height == picture.height();
        }
        if (result.outcome == Encoding::whole || result.outcome == Encoding::tiles) result.after = after;
        return result;
    }

    // The room is for the JPEG alone.
    void whole(const Picture& picture, std::size_t room, double until, const std::function<bool()>& wanted, EncodedPicture& result,
               staff_console::Quality preference = staff_console::Quality::automatic, std::size_t comments = 0) {
        result.outcome = Encoding::oversize;
        if (!room) return;
        if (width_ != picture.width() || height_ != picture.height()) { // Another screen. This guess is for a screen without much on it.
            width_ = picture.width();
            height_ = picture.height();
            for (std::size_t step = 0; step < steps; ++step) needs_[step] = jpeg_steps[step].size * width_ * height_ / 9'000;
        }
        const bool small_screen = std::uint64_t{width_} * height_ <= small_screen_pixels;
        std::array<bool, steps> tried{};
        std::size_t best = steps; // The one that `result` holds.
        double end = std::min(calls_.clock() + whole_work_ms, until - whole_reserve_ms);
        const auto go_on = [&] { return wanted() && calls_.clock() < end; };

        const auto attempt = [&](std::uint32_t width, std::uint32_t height, float quality, std::size_t& size) {
            Scratch pixels;
            Jpeg jpeg(room + comments); // Leave space for the comment without reallocating picture bytes.
            ++result.steps;
            if (!shrink(picture, width, height, pixels, go_on)) return Written::stopped;
            const bool text = preference == staff_console::Quality::text && quality >= 0.65f;
            const auto written = calls_.write({pixels.view(), width, height, TileFormat::jpeg, text ? text_quality(quality) : quality, text},
                                              std::span(jpeg.raw()).first(room), size, go_on);
            if (written != Written::done) return written;
            SecureZeroMemory(jpeg.raw().data() + size, room - size);
            jpeg.raw().resize(size);
            result.outcome = Encoding::whole;
            result.jpeg = std::move(jpeg);
            result.width = width;
            result.height = height;
            return written;
        };
        const auto attempt_step = [&](std::size_t step) {
            std::size_t size = 0;
            const auto written = attempt(part_of(width_, jpeg_steps[step].scale), part_of(height_, jpeg_steps[step].scale), jpeg_steps[step].quality, size);
            if (written != Written::done && written != Written::too_large) return written;
            tried[step] = true;
            if (written == Written::done) best = step;
            const auto off = static_cast<double>(size) / needs_[step]; // Then the steps not tried yet are off by about as much.
            for (std::size_t other = 0; other < steps; ++other) if (!tried[other]) needs_[other] *= off;
            needs_[step] = static_cast<double>(size);
            return written;
        };

        Written last = Written::done;
        for (int tries = 0; tries < whole_tries && go_on(); ++tries) {
            // The best step that should fit, and better than what is there already. More careful after each miss.
            std::size_t next = 0;
            const double caution = 1 + 0.1 * (result.steps - (best < steps ? 1 : 0));
            while (next < best && (tried[next] || (jpeg_steps[next].small_screens && !small_screen) || needs_[next] * caution > static_cast<double>(room))) ++next;
            if (next == best) break;
            last = attempt_step(next);
            if (last == Written::failed || last == Written::stopped) break;
        }
        if (best == steps && last != Written::failed && wanted()) { // The smallest step with half of what was kept back, then the last resort with the rest.
            end = std::min(calls_.clock() + whole_reserve_ms / 2, until - whole_reserve_ms / 2);
            if (!tried[steps - 1] && go_on()) last = attempt_step(steps - 1);
            if (best == steps && last != Written::failed && wanted()) {
                end = no_end;
                const bool upright = height_ > width_;
                const double fit = std::min({1.0, static_cast<double>(upright ? emergency_short : emergency_long) / width_, static_cast<double>(upright ? emergency_long : emergency_short) / height_});
                std::size_t size = 0;
                last = attempt(part_of(width_, fit), part_of(height_, fit), emergency_quality, size);
                result.emergency = last == Written::done;
            }
        }
        if (!wanted()) result.outcome = Encoding::cancelled;
        else if (last == Written::failed) result.outcome = Encoding::codec_error;
        if (result.outcome != Encoding::whole) result.jpeg.clear();
    }

private:
    static constexpr std::size_t steps = std::size(jpeg_steps);
    static std::uint32_t part_of(std::uint32_t side, double scale) { return std::max(1u, static_cast<std::uint32_t>(std::floor(side * scale + 1e-9))); }

    // Leaves the outcome open when a whole picture has to go out instead.
    void tiles(const EncodeTask& task, const Shown& shown, std::size_t room, double until, const std::function<bool()>& wanted, Shown& after, EncodedPicture& result) {
        const auto& picture = task.picture;
        const std::size_t count = after.digests.size();
        std::vector<std::uint16_t> order(count); // From the middle of the screen outwards.
        std::iota(order.begin(), order.end(), std::uint16_t{0});
        const auto away = [&](std::uint16_t index) {
            const auto part = *staff_console::tile_rect(picture.width(), picture.height(), index);
            const auto x = std::int64_t{2} * part.left + part.width - picture.width(), y = std::int64_t{2} * part.top + part.height - picture.height();
            return x * x + y * y;
        };
        std::stable_sort(order.begin(), order.end(), [&](std::uint16_t one, std::uint16_t other) { return away(one) < away(other); });

        const bool text = task.quality == staff_console::Quality::text, fast = task.quality == staff_console::Quality::faster;
        const std::uint8_t detail = text ? 2 : 1;
        const double end = std::min(calls_.clock() + (fast ? 30 : tile_work_ms), until - whole_reserve_ms);
        std::size_t used = staff_console::tiles_overhead_bytes;
        Scratch pixels(tile_bytes), png(tile_room), jpeg(tile_room);
        enum class Added { yes, no_room, no_time, over };
        const auto add = [&](std::uint16_t index) {
            if (!wanted()) { result.outcome = Encoding::cancelled; return Added::over; }
            if (calls_.clock() >= end) return Added::no_time;
            const auto part = *staff_console::tile_rect(picture.width(), picture.height(), index);
            cut(picture, part, pixels.raw().data());
            Image image{pixels.view().first(std::size_t{part.width} * part.height * 3), part.width, part.height, TileFormat::png};
            std::size_t size = 0, other = 0;
            auto written = calls_.write(image, png.raw(), size, wanted);
            const auto* bytes = &png;
            if (written == Written::done && size > (text ? 2 * small_png_bytes : small_png_bytes)) {
                image.format = TileFormat::jpeg;
                image.quality = text ? 0.92f : tile_quality;
                image.full_color = true;
                written = calls_.write(image, jpeg.raw(), other, wanted);
                if (written == Written::too_large) written = Written::done; // Then the PNG is the smaller one by far.
                if (written == Written::done && static_cast<double>(size) > (text ? 2.0 : png_over_jpeg) * static_cast<double>(other)) { bytes = &jpeg; size = other; }
                else image.format = TileFormat::png;
            }
            if (written != Written::done) {
                result.outcome = written == Written::stopped ? Encoding::cancelled : Encoding::codec_error;
                return Added::over;
            }
            if (used + staff_console::tile_overhead_bytes + size > room) return Added::no_room;
            used += staff_console::tile_overhead_bytes + size;
            const auto data = bytes->view().first(size);
            result.tiles.push_back({index, image.format, {data.begin(), data.end()}});
            after.sharp[index] = detail;
            return Added::yes;
        };

        // What has changed goes out together, or the viewer would show a screen that never was.
        for (const auto index : order) {
            if (after.digests[index] == shown.digests[index]) { after.sharp[index] = shown.sharp[index]; continue; }
            const auto added = add(index);
            if (added == Added::yes) continue;
            result.wipe(); // Nothing, or a whole picture.
            std::fill(after.sharp.begin(), after.sharp.end(), std::uint8_t{0});
            return;
        }
        const bool changing = !result.tiles.empty();
        for (const auto index : order) { // Faster defers optional work until the desktop is still.
            if (fast && changing) break;
            if (after.sharp[index] >= detail) continue;
            const auto added = add(index);
            if (added == Added::over) return result.wipe();
            if (added == Added::no_time || (added == Added::no_room && !result.tiles.empty())) break; // The next picture goes on from here.
        }
        if (result.tiles.empty() && task.due) // The smallest proof that the screen is still the same. The last tile is never larger than another.
            for (auto index = static_cast<int>(count); index-- > 0;) {
                const auto added = add(static_cast<std::uint16_t>(index));
                if (added == Added::over) return result.wipe();
                if (added != Added::no_room) break;
            }
        if (result.tiles.empty()) {
            if (!task.due) result.outcome = Encoding::unchanged;
            else std::fill(after.sharp.begin(), after.sharp.end(), std::uint8_t{0});
            return;
        }
        std::sort(result.tiles.begin(), result.tiles.end(), [](const auto& one, const auto& other) { return one.index < other.index; });
        result.outcome = Encoding::tiles;
    }

    EncoderCalls calls_;
    Digests digests_;
    std::uint32_t width_ = 0, height_ = 0; // Of the screen that `needs_` is about.
    std::array<double, steps> needs_{};    // How many bytes each step takes, as far as is known. No pixels, only sizes.
};

} // namespace

Written write_image(const Image& image, std::span<std::uint8_t> into, std::size_t& size, const std::function<bool()>& go_on) {
    const bool png = image.format == TileFormat::png;
    Memory memory(into); // Before the codec, so it goes after it.
    ComPtr<IWICImagingFactory> factory;
    ComPtr<IWICBitmapEncoder> encoder;
    ComPtr<IWICBitmapFrameEncode> frame;
    ComPtr<IPropertyBag2> options;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))) ||
        FAILED(factory->CreateEncoder(png ? GUID_ContainerFormatPng : GUID_ContainerFormatJpeg, nullptr, &encoder)) || FAILED(encoder->Initialize(&memory, WICBitmapEncoderNoCache)) ||
        FAILED(encoder->CreateNewFrame(&frame, &options))) return Written::failed;
    wchar_t names[2][24] = {L"ImageQuality", L"JpegYCrCbSubsampling"};
    PROPBAG2 settings[2]{};
    VARIANT values[2]{};
    values[0].vt = VT_R4;
    values[0].fltVal = image.quality;
    values[1].vt = VT_UI1;
    values[1].bVal = static_cast<BYTE>(image.full_color ? WICJpegYCrCbSubsampling444 : WICJpegYCrCbSubsampling420); // As browsers do.
    if (png) { // Text is smallest without a filter, by a tenth to a third, and no slower.
        wcscpy_s(names[0], L"InterlaceOption");
        wcscpy_s(names[1], L"FilterOption");
        values[0].vt = VT_BOOL;
        values[0].boolVal = VARIANT_FALSE;
        values[1].bVal = WICPngFilterNone;
    }
    settings[0].pstrName = names[0];
    settings[1].pstrName = names[1];
    auto format = GUID_WICPixelFormat24bppBGR;
    if (FAILED(options->Write(2, settings, values)) || FAILED(frame->Initialize(options.Get())) || FAILED(frame->SetSize(image.width, image.height)) || FAILED(frame->SetPixelFormat(&format)) ||
        format != GUID_WICPixelFormat24bppBGR) return Written::failed;
    const std::size_t row = std::size_t{image.width} * 3;
    for (std::uint32_t y = 0; y < image.height; y += rows_at_once) {
        if (!go_on()) return Written::stopped;
        const auto rows = std::min(rows_at_once, image.height - y);
        if (FAILED(frame->WritePixels(rows, static_cast<UINT>(row), static_cast<UINT>(row * rows), const_cast<BYTE*>(image.pixels.data() + row * y)))) return Written::failed;
    }
    if (FAILED(frame->Commit()) || FAILED(encoder->Commit())) return Written::failed;
    size = memory.size();
    if (size > into.size()) return Written::too_large;
    return as_asked(image, into.first(size)) ? Written::done : Written::failed;
}

EncodedPicture encode_picture(const Picture& picture, std::size_t room, const std::function<bool()>& wanted) {
    EncodedPicture result;
    if (!picture || room > max_host_media_bytes) result.outcome = picture ? Encoding::oversize : Encoding::invalid_capture;
    else WindowsEncoder(EncoderCalls{}).whole(picture, room, no_end, wanted, result);
    return result;
}

Encode windows_encoder(EncoderCalls calls) {
    const auto encoder = std::make_shared<WindowsEncoder>(std::move(calls));
    return [encoder](const EncodeTask& task, const std::function<bool()>& wanted) { return encoder->encode(task, wanted); };
}

struct PictureEncoder::Shared {
    Encode encode;
    std::mutex owner; // Held while the owner is asked, and to let go of it.
    Current current;
    std::mutex lock;
    std::condition_variable changed;
    enum class Phase { idle, wanted, working, done } phase = Phase::idle;
    EncodeTask task;
    bool stopping = false, thread_over = false;
    EncodedPicture result;

    bool wanted(const CaptureRef& about, std::uint64_t until) {
        if (GetTickCount64() >= until || cancelled()) return false;
        const std::scoped_lock held(owner);
        return current && current(about);
    }
    bool cancelled() {
        const std::scoped_lock held(lock);
        return stopping;
    }
    void give_back() {
        task = {};
        result = {};
        phase = Phase::idle;
        changed.notify_all();
    }
};

PictureEncoder::PictureEncoder(Current current, Encode encode) : shared_(std::make_shared<Shared>()) {
    shared_->current = std::move(current);
    shared_->encode = std::move(encode);
    thread_ = std::thread(run, shared_);
}

PictureEncoder::~PictureEncoder() {
    stop();
    {
        const std::scoped_lock held(shared_->owner);
        shared_->current = nullptr;
    }
    if (given_back(500)) thread_.join();
    else thread_.detach(); // Then only the end of this process returns its memory.
}

void PictureEncoder::run(std::shared_ptr<Shared> shared) {
    auto& it = *shared;
    const bool com = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
    for (;;) {
        EncodeTask task;
        {
            std::unique_lock held(it.lock);
            it.changed.wait(held, [&] { return it.stopping || it.phase == Shared::Phase::wanted; });
            if (it.stopping) break;
            it.phase = Shared::Phase::working;
            task = std::exchange(it.task, {});
        }
        const auto wanted = [&] { return it.wanted(task.ref, task.until_ms); };
        const auto began = GetTickCount64();
        EncodedPicture result;
        if (com) result = it.encode(task, wanted); else result.outcome = Encoding::codec_error;
        task.picture.clear();
        if (!wanted()) {
            result.wipe();
            result.outcome = GetTickCount64() >= task.until_ms ? Encoding::expired : Encoding::cancelled;
        }
        result.ref = task.ref;
        result.took_ms = static_cast<std::uint32_t>(GetTickCount64() - began);

        const std::scoped_lock held(it.lock);
        if (it.stopping) break;
        it.result = std::move(result);
        it.phase = Shared::Phase::done;
        it.changed.notify_all();
    }
    {
        const std::scoped_lock held(it.lock);
        it.give_back();
    }
    if (com) CoUninitialize();
    const std::scoped_lock held(it.lock);
    it.thread_over = true;
    it.changed.notify_all();
}

bool PictureEncoder::begin(EncodeTask task) {
    const std::scoped_lock held(shared_->lock);
    if (shared_->stopping || shared_->phase != Shared::Phase::idle || !task.picture || !task.ref.number) return false;
    shared_->task = std::move(task);
    shared_->phase = Shared::Phase::wanted;
    shared_->changed.notify_all();
    return true;
}

std::optional<EncodedPicture> PictureEncoder::finished() {
    const std::scoped_lock held(shared_->lock);
    if (shared_->phase != Shared::Phase::done) return std::nullopt;
    auto result = std::move(shared_->result);
    shared_->give_back();
    return result;
}

void PictureEncoder::stop() {
    const std::scoped_lock held(shared_->lock);
    shared_->stopping = true;
    if (shared_->phase == Shared::Phase::done || shared_->phase == Shared::Phase::wanted) shared_->give_back();
    shared_->changed.notify_all();
}

bool PictureEncoder::given_back(std::uint32_t wait_ms) {
    std::unique_lock held(shared_->lock);
    return shared_->changed.wait_for(held, std::chrono::milliseconds(wait_ms), [&] { return shared_->thread_over || (!shared_->stopping && shared_->phase == Shared::Phase::idle); });
}

} // namespace frontera::staff_peer
