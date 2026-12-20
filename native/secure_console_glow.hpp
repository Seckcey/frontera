#pragma once

#include "indicator.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <dwmapi.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>

namespace frontera::secure_console::panel {

inline constexpr auto glow_class = L"Frontera.ConsoleEdge";
inline constexpr DWORD glow_style = WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT;
inline std::array<std::atomic<HWND>, 4> glow_windows{};

// Both sides of the GDI copy check every visible window. Only the four exact windows of this helper
// may be absent from an ordinary picture. A class name, transparency or ownership alone is never enough.
inline bool capture_allows(HWND window, DWORD affinity, bool ordinary) {
    for (const auto& slot : glow_windows) {
        if (slot.load() != window) continue;
        DWORD process = 0;
        return ordinary && affinity == WDA_EXCLUDEFROMCAPTURE && GetWindowThreadProcessId(window, &process) &&
               process == GetCurrentProcessId() && (GetWindowLongPtrW(window, GWL_EXSTYLE) & glow_style) == glow_style &&
               slot.load() == window;
    }
    return affinity == WDA_NONE;
}

// A small bitmap per edge, made once per display layout. Windows keeps it without a paint loop.
class Glow {
public:
    using Rect = indicator::Rect;
    Glow() = default;
    Glow(const Glow&) = delete;
    Glow& operator=(const Glow&) = delete;
    ~Glow() { clear(); }

    static constexpr std::array<Rect, 4> edges(Rect bounds, std::int64_t depth) {
        const auto [l, t, r, b] = bounds;
        return {{{l, t, r, t + depth}, {l, b - depth, r, b},
                 {l, t + depth, l + depth, b - depth}, {r - depth, t + depth, r, b - depth}}};
    }
    static constexpr std::uint32_t pixel(int distance, int depth) {
        const auto left = depth - distance;
        const auto alpha = static_cast<std::uint32_t>(76 * left * left / (depth * depth));
        return (alpha << 24) | (alpha * 57 / 255 << 16) | (alpha * 139 / 255 << 8) | alpha;
    }

    void clear() {
        for (std::size_t i = 0; i < windows_.size(); ++i) if (auto& edge = windows_[i]) {
            ShowWindow(edge, SW_HIDE);
            HWND known = edge;
            glow_windows[i].compare_exchange_strong(known, nullptr);
            DestroyWindow(edge);
            edge = nullptr;
        }
        bounds_ = {};
    }

    void show(HWND tab, Rect bounds, unsigned dpi) {
        if (bounds == bounds_ && dpi == dpi_) return;
        clear();
        bounds_ = bounds;
        dpi_ = dpi;
        const auto depth = std::clamp(static_cast<int>(indicator::scale(8, dpi)), 4, 32);
        if (bounds.width() <= 2 * depth || bounds.height() <= 2 * depth || bounds.width() > 16'384 || bounds.height() > 16'384 || !supported()) return;
        WNDCLASSW type{};
        type.hInstance = GetModuleHandleW(nullptr);
        type.lpfnWndProc = procedure;
        type.lpszClassName = glow_class;
        if (!RegisterClassW(&type) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return;

        const auto sides = edges(bounds, depth);
        for (std::size_t i = 0; i < sides.size(); ++i) {
            const auto edge = windows_[i] = CreateWindowExW(glow_style, glow_class, L"", WS_POPUP | WS_DISABLED,
                0, 0, 1, 1, nullptr, nullptr, type.hInstance, nullptr);
            DWORD affinity = WDA_NONE;
            HWND empty = nullptr;
            if (!edge || !draw(edge, sides[i], i, depth) || !SetWindowDisplayAffinity(edge, WDA_EXCLUDEFROMCAPTURE) ||
                !GetWindowDisplayAffinity(edge, &affinity) || affinity != WDA_EXCLUDEFROMCAPTURE ||
                !glow_windows[i].compare_exchange_strong(empty, edge)) return omit(bounds);
        }
        // Keep every strip below the tab. The tab's obstruction check has no exception for these windows.
        for (const auto edge : windows_) {
            if (!SetWindowPos(edge, tab, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW)) return omit(bounds);
        }
    }

private:
    void omit(Rect bounds) { clear(); bounds_ = bounds; } // No retries on every observation.
    static bool supported() {
        // On older builds the same value can black out part of the picture instead of excluding the window.
        BOOL composed = FALSE;
        if (FAILED(DwmIsCompositionEnabled(&composed)) || !composed) return false;
        const auto entry = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
        LONG (WINAPI *version)(OSVERSIONINFOW*) = nullptr;
        static_assert(sizeof(entry) == sizeof(version));
        std::memcpy(&version, &entry, sizeof(entry));
        OSVERSIONINFOW os{sizeof(os)};
        return version && version(&os) == 0 && os.dwBuildNumber >= 19041;
    }
    static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM key, LPARAM data) {
        if (message == WM_NCHITTEST) return HTTRANSPARENT;
        if (message == WM_MOUSEACTIVATE) return MA_NOACTIVATE;
        if (message == WM_CLOSE) return 0;
        return DefWindowProcW(window, message, key, data);
    }
    static bool draw(HWND edge, Rect strip, std::size_t side, int depth) {
        const int width = static_cast<int>(strip.width()), height = static_cast<int>(strip.height());
        BITMAPINFO info{};
        info.bmiHeader = {sizeof(BITMAPINFOHEADER), width, -height, 1, 32, BI_RGB};
        const auto dc = CreateCompatibleDC(nullptr);
        if (!dc) return false;
        void* bits = nullptr;
        const auto bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
        const auto old = bitmap ? SelectObject(dc, bitmap) : nullptr;
        bool done = false;
        if (old && bits) {
            auto out = static_cast<std::uint32_t*>(bits);
            for (int y = 0; y < height; ++y) for (int x = 0; x < width; ++x) {
                const int distance = side == 0 ? y : side == 1 ? height - 1 - y : side == 2 ? x : width - 1 - x;
                *out++ = pixel(side < 2 ? std::min({distance, x, width - 1 - x}) : distance, depth);
            }
            POINT destination{static_cast<LONG>(strip.left), static_cast<LONG>(strip.top)}, source{};
            SIZE size{width, height};
            BLENDFUNCTION blend{AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
            done = UpdateLayeredWindow(edge, nullptr, &destination, &size, dc, &source, 0, &blend, ULW_ALPHA) != FALSE;
            SelectObject(dc, old);
        }
        if (bitmap) DeleteObject(bitmap);
        DeleteDC(dc);
        return done;
    }

    std::array<HWND, 4> windows_{};
    Rect bounds_{};
    unsigned dpi_ = 0;
};

} // namespace frontera::secure_console::panel
