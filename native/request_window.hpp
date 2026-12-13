#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <optional>
#include <string_view>

namespace frontera::request_window {

inline constexpr UINT retain_window_geometry = SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE;
inline constexpr UINT request_show_flags = retain_window_geometry | SWP_SHOWWINDOW | SWP_NOZORDER;

inline bool local_window(HWND window, std::wstring_view type) {
    DWORD process = 0;
    if (GetWindowThreadProcessId(window, &process) != GetCurrentThreadId() || process != GetCurrentProcessId()) return false;
    wchar_t actual[64]{};
    const auto length = GetClassNameW(window, actual, ARRAYSIZE(actual));
    return length > 0 && CompareStringOrdinal(actual, length, type.data(), static_cast<int>(type.size()), TRUE) == CSTR_EQUAL;
}

inline std::optional<bool> topmost_style(HWND window) {
    SetLastError(ERROR_SUCCESS);
    const auto style = GetWindowLongPtrW(window, GWL_EXSTYLE);
    if (!style && GetLastError() != ERROR_SUCCESS) return std::nullopt;
    return (style & WS_EX_TOPMOST) != 0;
}

inline HWND create_host(HINSTANCE instance, LPCWSTR window_class, LPCWSTR caption, bool request, void* context) {
    return CreateWindowExW(request ? WS_EX_TOPMOST : 0, window_class, caption, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                           CW_USEDEFAULT, CW_USEDEFAULT, 760, 720, nullptr, nullptr, instance, context);
}

inline bool show_request(HWND window, std::wstring_view window_class) {
    // Preserve the topmost band established at creation while showing without activation.
    return local_window(window, window_class) && topmost_style(window) == true &&
           SetWindowPos(window, nullptr, 0, 0, 0, 0, request_show_flags) &&
           local_window(window, window_class) && IsWindowVisible(window) && !IsIconic(window) &&
           topmost_style(window) == true;
}

inline bool restore_request(HWND window, std::wstring_view window_class) {
    if (!local_window(window, window_class) || topmost_style(window) == false) return true;
    const bool demoted = SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, retain_window_geometry) != FALSE;
    return !local_window(window, window_class) || (demoted && topmost_style(window) == false);
}

} // namespace frontera::request_window
