#include "desktop.hpp"

#include <d3d11.h>
#include <dxgi1_2.h>
#include <wrl/client.h>
#include <WtsApi32.h>

#include <algorithm>
#include <chrono>
#include <cwchar>

namespace frontera {
namespace {

using Microsoft::WRL::ComPtr;

bool object_named(HANDLE handle, const wchar_t* name) {
    wchar_t actual[32]{};
    DWORD needed = 0;
    return handle && GetUserObjectInformationW(handle, UOI_NAME, actual, sizeof(actual), &needed) &&
           _wcsicmp(actual, name) == 0;
}

constexpr DWORD button_flags[3][2] = {
    {MOUSEEVENTF_LEFTUP, MOUSEEVENTF_LEFTDOWN},
    {MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MIDDLEDOWN},
    {MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_RIGHTDOWN},
};
constexpr int button_keys[3] = {VK_LBUTTON, VK_MBUTTON, VK_RBUTTON};

INPUT key_input(unsigned key, bool down) {
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki.wVk = static_cast<WORD>(key);
    switch (key) {
    case VK_DELETE: case VK_HOME: case VK_END: case VK_UP: case VK_DOWN: case VK_LEFT: case VK_RIGHT: case VK_DIVIDE:
        input.ki.dwFlags = KEYEVENTF_EXTENDEDKEY;
        break;
    default:
        break;
    }
    if (!down) input.ki.dwFlags |= KEYEVENTF_KEYUP;
    return input;
}

INPUT mouse_input(DWORD flags) {
    INPUT input{};
    input.type = INPUT_MOUSE;
    input.mi.dwFlags = flags;
    return input;
}

bool pointer_on_screen(const Screen& screen) {
    POINT cursor{};
    return GetCursorPos(&cursor) && PtInRect(&screen.bounds, cursor);
}

class Duplication {
public:
    bool open(const Screen& screen) {
        ComPtr<IDXGIFactory1> factory;
        if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) return false;

        for (UINT index = 0; ; ++index) {
            ComPtr<IDXGIAdapter1> adapter;
            if (FAILED(factory->EnumAdapters1(index, &adapter))) return false;
            for (UINT output_index = 0; ; ++output_index) {
                ComPtr<IDXGIOutput> output;
                if (FAILED(adapter->EnumOutputs(output_index, &output))) break;
                DXGI_OUTPUT_DESC desc{};
                if (FAILED(output->GetDesc(&desc)) || desc.Monitor != screen.monitor ||
                    !desc.AttachedToDesktop || !EqualRect(&desc.DesktopCoordinates, &screen.bounds)) {
                    continue;
                }
                return open_output(adapter.Get(), output.Get(), desc.Rotation);
            }
        }
    }

    CaptureWorker::Result read(const Screen& screen, std::vector<std::uint8_t>& pixels) {
        DXGI_OUTDUPL_FRAME_INFO info{};
        ComPtr<IDXGIResource> resource;
        const HRESULT next = duplication_->AcquireNextFrame(16, &info, &resource);
        if (next == DXGI_ERROR_WAIT_TIMEOUT) return CaptureWorker::Result::idle;
        if (FAILED(next)) return CaptureWorker::Result::failure;

        const auto result = read_acquired(screen, resource.Get(), info, pixels);
        if (FAILED(duplication_->ReleaseFrame())) return CaptureWorker::Result::failure;
        return result;
    }

private:
    bool open_output(IDXGIAdapter1* adapter, IDXGIOutput* output, DXGI_MODE_ROTATION rotation) {
        switch (rotation) {
        case DXGI_MODE_ROTATION_IDENTITY: rotation_ = Rotation::normal; break;
        case DXGI_MODE_ROTATION_ROTATE90: rotation_ = Rotation::clockwise; break;
        case DXGI_MODE_ROTATION_ROTATE180: rotation_ = Rotation::reversed; break;
        case DXGI_MODE_ROTATION_ROTATE270: rotation_ = Rotation::counterclockwise; break;
        default: return false;
        }

        ComPtr<IDXGIOutput1> output1;
        return SUCCEEDED(output->QueryInterface(IID_PPV_ARGS(&output1))) &&
               SUCCEEDED(D3D11CreateDevice(adapter, D3D_DRIVER_TYPE_UNKNOWN, nullptr, 0, nullptr, 0,
                                           D3D11_SDK_VERSION, &device_, nullptr, &context_)) &&
               SUCCEEDED(output1->DuplicateOutput(device_.Get(), &duplication_));
    }

    CaptureWorker::Result read_acquired(const Screen& screen, IDXGIResource* resource,
                                        const DXGI_OUTDUPL_FRAME_INFO& info, std::vector<std::uint8_t>& pixels) {
        if (info.LastPresentTime.QuadPart == 0 && staging_) return CaptureWorker::Result::idle;

        ComPtr<ID3D11Texture2D> texture;
        if (!resource || FAILED(resource->QueryInterface(IID_PPV_ARGS(&texture)))) return CaptureWorker::Result::failure;

        const bool rotated = rotation_ == Rotation::clockwise || rotation_ == Rotation::counterclockwise;
        D3D11_TEXTURE2D_DESC desc{};
        texture->GetDesc(&desc);
        if (desc.Width != (rotated ? screen.height() : screen.width()) ||
            desc.Height != (rotated ? screen.width() : screen.height()) || desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM) {
            return CaptureWorker::Result::failure;
        }
        if (!staging_) {
            desc.Usage = D3D11_USAGE_STAGING;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            desc.BindFlags = 0;
            desc.MiscFlags = 0;
            if (FAILED(device_->CreateTexture2D(&desc, nullptr, &staging_))) return CaptureWorker::Result::failure;
        }

        pixels.resize(static_cast<std::size_t>(screen.bytes()));
        context_->CopyResource(staging_.Get(), texture.Get());
        D3D11_MAPPED_SUBRESOURCE map{};
        if (FAILED(context_->Map(staging_.Get(), 0, D3D11_MAP_READ, 0, &map))) return CaptureWorker::Result::failure;
        const auto* source = static_cast<const std::uint8_t*>(map.pData);
        auto* target = pixels.data();
        for (unsigned y = 0; y < screen.height(); ++y) {
            for (unsigned x = 0; x < screen.width(); ++x) {
                const auto point = source_pixel(rotation_, x, y, screen.width(), screen.height());
                const auto* pixel = source + std::size_t{point[1]} * map.RowPitch + std::size_t{point[0]} * 4;
                *target++ = pixel[2];
                *target++ = pixel[1];
                *target++ = pixel[0];
                *target++ = 255;
            }
        }
        context_->Unmap(staging_.Get(), 0);
        return CaptureWorker::Result::pixels;
    }

    Rotation rotation_ = Rotation::normal;
    ComPtr<ID3D11Device> device_;
    ComPtr<ID3D11DeviceContext> context_;
    ComPtr<IDXGIOutputDuplication> duplication_;
    ComPtr<ID3D11Texture2D> staging_;
};

} // namespace

std::optional<Screen> primary_screen() {
    const auto monitor = MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO info{};
    info.cbSize = sizeof(info);
    if (!monitor || !GetMonitorInfoW(monitor, &info) || !(info.dwFlags & MONITORINFOF_PRIMARY) ||
        IsRectEmpty(&info.rcMonitor)) {
        return std::nullopt;
    }
    Screen screen{monitor, info.rcMonitor};
    if (screen.bytes() > max_frame_bytes) return std::nullopt;
    return screen;
}

bool desktop_available(DWORD session) {
    if (session == MAXDWORD || WTSGetActiveConsoleSessionId() != session ||
        !object_named(GetProcessWindowStation(), L"WinSta0") ||
        !object_named(GetThreadDesktop(GetCurrentThreadId()), L"Default")) {
        return false;
    }
    const auto desktop = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    const bool matches = object_named(desktop, L"Default");
    if (desktop) CloseDesktop(desktop);
    return matches;
}

bool screen_unchanged(const Screen& screen) {
    const auto primary = primary_screen();
    return primary && primary->monitor == screen.monitor && EqualRect(&primary->bounds, &screen.bounds);
}

bool HeldInput::dispatch(const Packet& packet, const Screen& screen) {
    if (packet.type == PacketType::move) {
        const int left = GetSystemMetrics(SM_XVIRTUALSCREEN);
        const int top = GetSystemMetrics(SM_YVIRTUALSCREEN);
        const int width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        const int height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if (width <= 0 || height <= 0 || width > 65536 || height > 65536 ||
            screen.bounds.left < left || screen.bounds.top < top ||
            screen.bounds.right - left > width || screen.bounds.bottom - top > height) {
            return false;
        }
        auto input = mouse_input(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK);
        const auto x = screen.bounds.left - left + primary_pixel(packet.first, screen.width());
        const auto y = screen.bounds.top - top + primary_pixel(packet.second, screen.height());
        input.mi.dx = static_cast<LONG>(absolute_pixel(x, width));
        input.mi.dy = static_cast<LONG>(absolute_pixel(y, height));
        return SendInput(1, &input, sizeof(input)) == 1;
    }
    if (packet.type == PacketType::wheel) {
        if (!pointer_on_screen(screen)) return true;
        auto input = mouse_input(MOUSEEVENTF_WHEEL);
        input.mi.mouseData = static_cast<DWORD>(packet.wheel);
        return SendInput(1, &input, sizeof(input)) == 1;
    }

    if (packet.type == PacketType::key) {
        auto& held = keys_[packet.first];
        const bool down = packet.second == 1;
        if (down) {
            const auto target = GetForegroundWindow();
            if (!target || MonitorFromWindow(target, MONITOR_DEFAULTTONULL) != screen.monitor) return true;
        }
        if ((!down && !held) || (down && !held && (GetAsyncKeyState(packet.first) & 0x8000))) return true;
        auto input = key_input(packet.first, down);
        if (SendInput(1, &input, sizeof(input)) != 1) return false;
        held = down;
        return true;
    }
    if (packet.type == PacketType::button) {
        auto& held = buttons_[packet.first];
        const bool down = packet.second == 1;
        if (down == held || (down && (!pointer_on_screen(screen) ||
                                     (GetAsyncKeyState(button_keys[packet.first]) & 0x8000)))) return true;
        auto input = mouse_input(button_flags[packet.first][packet.second]);
        if (SendInput(1, &input, sizeof(input)) != 1) return false;
        held = down;
        return true;
    }
    return false;
}

bool HeldInput::release() {
    for (unsigned index = 0; index < keys_.size(); ++index) {
        if (!keys_[index]) continue;
        auto input = key_input(index, false);
        if (SendInput(1, &input, sizeof(input)) == 1) keys_[index] = false;
    }
    for (unsigned index = 0; index < buttons_.size(); ++index) {
        if (!buttons_[index]) continue;
        auto input = mouse_input(button_flags[index][0]);
        if (SendInput(1, &input, sizeof(input)) == 1) buttons_[index] = false;
    }
    return empty();
}

bool HeldInput::empty() const {
    return std::none_of(keys_.begin(), keys_.end(), [](bool held) { return held; }) &&
           std::none_of(buttons_.begin(), buttons_.end(), [](bool held) { return held; });
}

CaptureWorker::CaptureWorker(HWND window, UINT message, Screen screen, DWORD session, std::uint64_t deadline)
    : window_(window), message_(message), screen_(screen), session_(session), state_(deadline),
      thread_(&CaptureWorker::run, this) {}

CaptureWorker::~CaptureWorker() {
    stop();
    if (thread_.joinable()) thread_.join();
    if (!pixels_.empty()) SecureZeroMemory(pixels_.data(), pixels_.size());
}

void CaptureWorker::request_frame() {
    std::scoped_lock guard(lock_);
    requested_ = true;
    wake_.notify_one();
}

bool CaptureWorker::renew(std::uint64_t deadline, std::uint64_t now) {
    return state_.renew(deadline, now);
}

bool CaptureWorker::permitted(std::uint64_t now) const {
    return state_.reason(now) == CaptureEnd::none;
}

void CaptureWorker::stop() {
    state_.end(CaptureEnd::stopped);
    wake_.notify_one();
}

CaptureWorker::Result CaptureWorker::take_result(std::vector<std::uint8_t>& pixels) {
    std::scoped_lock guard(lock_);
    const auto result = result_;
    result_ = Result::none;
    pixels.swap(pixels_);
    return result;
}

void CaptureWorker::run() {
    std::vector<std::uint8_t> pixels;
    const auto permitted_now = [this] {
        const auto reason = state_.reason(GetTickCount64());
        if (reason == CaptureEnd::none) return true;
        state_.end(reason);
        return false;
    };
    const auto check_environment = [this] {
        if (!desktop_available(session_)) return CaptureEnd::desktop;
        if (!screen_unchanged(screen_)) return CaptureEnd::primary;
        return CaptureEnd::none;
    };
    try {
        Duplication capture;
        if (permitted_now()) {
            const auto environment = check_environment();
            if (environment != CaptureEnd::none) state_.end(environment);
            else if (!capture.open(screen_)) state_.end(CaptureEnd::duplication_open);
        }
        while (permitted_now()) {
            std::unique_lock guard(lock_);
            wake_.wait_for(guard, std::chrono::milliseconds(50), [&] {
                    return requested_ || !permitted_now();
            });
            if (!permitted_now()) break;
            if (!requested_) continue;
            requested_ = false;
            guard.unlock();

            const auto environment = check_environment();
            if (environment != CaptureEnd::none) {
                state_.end(environment);
                break;
            }
            const auto result = capture.read(screen_, pixels);
            if (result == Result::failure) {
                state_.end(CaptureEnd::duplication_read);
                break;
            }
            if (!permitted_now()) break;

            guard.lock();
            result_ = result;
            pixels_.swap(pixels);
            guard.unlock();
            if (!PostMessageW(window_, message_, 0, 0)) {
                state_.end(CaptureEnd::delivery);
                break;
            }
        }
    } catch (...) {
        state_.end(CaptureEnd::internal);
    }
    if (!pixels.empty()) SecureZeroMemory(pixels.data(), pixels.size());
    {
        std::scoped_lock guard(lock_);
        const auto reason = terminal_reason();
        if (reason != CaptureEnd::stopped && reason != CaptureEnd::deadline) result_ = Result::failure;
    }
    finished_.store(true);
    PostMessageW(window_, message_, 0, 0);
}

} // namespace frontera
