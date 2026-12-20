#include "staff_console_encoder.hpp"

#include <wincodec.h>
#include <wrl/client.h>

#include <algorithm>
#include <cmath>
#include <utility>

namespace frontera::staff_peer {
namespace {

using Microsoft::WRL::ComPtr;

// Three bytes a pixel, shrunk by averaging every source pixel that falls into a new one. Small text stays readable that way.
void shrink(const Picture& from, std::uint32_t width, std::uint32_t height, std::vector<std::uint8_t>& into) {
    const auto pixels = from.pixels();
    into.resize(std::size_t{width} * height * 3);
    auto* target = into.data();
    if (width == from.width() && height == from.height()) {
        for (std::size_t at = 0; at < pixels.size(); at += 4, target += 3) { target[0] = pixels[at]; target[1] = pixels[at + 1]; target[2] = pixels[at + 2]; }
        return;
    }
    const std::uint64_t wide = from.width(), high = from.height();
    for (std::uint64_t y = 0; y < height; ++y) {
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
}

// Writes into exactly the room there is, so a result that is too large fails instead of growing.
bool write_jpeg(IWICImagingFactory* factory, std::vector<std::uint8_t>& pixels, std::uint32_t width, std::uint32_t height, float quality, std::vector<std::uint8_t>& into) {
    ComPtr<IWICStream> stream;
    ComPtr<IWICBitmapEncoder> encoder;
    ComPtr<IWICBitmapFrameEncode> frame;
    ComPtr<IPropertyBag2> options;
    if (FAILED(factory->CreateStream(&stream)) || FAILED(stream->InitializeFromMemory(into.data(), static_cast<DWORD>(into.size()))) ||
        FAILED(factory->CreateEncoder(GUID_ContainerFormatJpeg, nullptr, &encoder)) || FAILED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache)) ||
        FAILED(encoder->CreateNewFrame(&frame, &options))) return false;
    wchar_t names[2][24] = {L"ImageQuality", L"JpegYCrCbSubsampling"};
    PROPBAG2 settings[2]{};
    VARIANT values[2]{};
    settings[0].pstrName = names[0];
    values[0].vt = VT_R4;
    values[0].fltVal = quality;
    settings[1].pstrName = names[1];
    values[1].vt = VT_UI1;
    values[1].bVal = WICJpegYCrCbSubsampling420; // As browsers do.
    auto format = GUID_WICPixelFormat24bppBGR;
    ULARGE_INTEGER end{};
    if (FAILED(options->Write(2, settings, values)) || FAILED(frame->Initialize(options.Get())) || FAILED(frame->SetSize(width, height)) || FAILED(frame->SetPixelFormat(&format)) ||
        format != GUID_WICPixelFormat24bppBGR || FAILED(frame->WritePixels(height, width * 3, static_cast<UINT>(pixels.size()), pixels.data())) || FAILED(frame->Commit()) ||
        FAILED(encoder->Commit()) || FAILED(stream->Seek({}, STREAM_SEEK_CUR, &end)) || end.QuadPart < 4 || end.QuadPart > into.size()) return false;
    const auto size = static_cast<std::size_t>(end.QuadPart);
    if (into[0] != 0xFF || into[1] != 0xD8 || into[size - 2] != 0xFF || into[size - 1] != 0xD9) return false;
    SecureZeroMemory(into.data() + size, into.size() - size);
    into.resize(size);
    return true;
}

void wipe(std::vector<std::uint8_t>& bytes) { if (!bytes.empty()) SecureZeroMemory(bytes.data(), bytes.size()); }

} // namespace

EncodedPicture encode_picture(const Picture& picture, std::size_t room, const std::function<bool()>& wanted) {
    EncodedPicture result;
    ComPtr<IWICImagingFactory> factory;
    if (!picture || room < 128 || room > max_host_media_bytes || FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)))) return result;
    std::vector<std::uint8_t> pixels;
    double ready = 0; // The scale that `pixels` holds.
    bool dropped = false;
    const auto stop = [&] { return dropped = !wanted(); };
    for (const auto& [scale, quality] : jpeg_steps) {
        if (stop()) break;
        ++result.steps;
        const auto width = std::max(1u, static_cast<std::uint32_t>(std::floor(picture.width() * scale)));
        const auto height = std::max(1u, static_cast<std::uint32_t>(std::floor(picture.height() * scale)));
        if (ready != scale) {
            wipe(pixels);
            shrink(picture, width, height, pixels);
            ready = scale;
            if (stop()) break;
        }
        Jpeg jpeg(room);
        if (!write_jpeg(factory.Get(), pixels, width, height, quality, jpeg.raw())) continue;
        if (stop()) break;
        result.outcome = Encoding::whole;
        result.jpeg = std::move(jpeg);
        result.width = width;
        result.height = height;
        break;
    }
    wipe(pixels);
    if (result.outcome != Encoding::whole) result.outcome = dropped ? Encoding::cancelled : Encoding::oversize;
    return result;
}

Encode windows_encoder() {
    return [](const EncodeTask& task, const std::function<bool()>& wanted) {
        return encode_picture(task.picture, task.room > whole_overhead_bytes ? task.room - whole_overhead_bytes : 0, wanted);
    };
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
