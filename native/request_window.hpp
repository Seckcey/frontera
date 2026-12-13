#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <string_view>

namespace frontera::request_window {

inline constexpr DWORD managed_style = WS_POPUP | WS_BORDER | WS_CLIPCHILDREN;
inline constexpr DWORD managed_ex_style = WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE;
inline constexpr UINT managed_move_flags = SWP_NOACTIVATE | SWP_NOZORDER;
inline constexpr UINT managed_show_flags = managed_move_flags | SWP_NOOWNERZORDER | SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW;
inline constexpr LRESULT managed_mouse_activate = MA_NOACTIVATE;

inline bool local_window(HWND window, std::wstring_view type) {
    DWORD process = 0;
    if (GetWindowThreadProcessId(window, &process) != GetCurrentThreadId() || process != GetCurrentProcessId()) return false;
    wchar_t actual[64]{};
    const auto length = GetClassNameW(window, actual, ARRAYSIZE(actual));
    return length > 0 && CompareStringOrdinal(actual, length, type.data(), static_cast<int>(type.size()), TRUE) == CSTR_EQUAL;
}

inline bool panel_identity(HWND window, std::wstring_view type, const void* owner) {
    if (!local_window(window, type) || GetWindow(window, GW_OWNER) ||
        GetWindowLongPtrW(window, GWLP_USERDATA) != reinterpret_cast<LONG_PTR>(owner)) return false;
    const auto style = GetWindowLongPtrW(window, GWL_STYLE);
    const auto extended = GetWindowLongPtrW(window, GWL_EXSTYLE);
    constexpr auto blocked = WS_CHILD | WS_DISABLED | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_DLGFRAME | WS_THICKFRAME;
    constexpr auto blocked_ex = WS_EX_APPWINDOW | WS_EX_TRANSPARENT | WS_EX_LAYERED;
    return (style & managed_style) == managed_style && !(style & blocked) &&
           (extended & managed_ex_style) == managed_ex_style && !(extended & blocked_ex);
}

inline HWND create_host(HINSTANCE instance, LPCWSTR window_class, LPCWSTR caption, bool managed, void* context) {
    if (managed) return CreateWindowExW(managed_ex_style, window_class, caption, managed_style,
                                       0, 0, 1, 1, nullptr, nullptr, instance, context);
    return CreateWindowExW(0, window_class, caption, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                           CW_USEDEFAULT, CW_USEDEFAULT, 760, 720, nullptr, nullptr, instance, context);
}

enum class PanelCommand { system, collapse, restore };

constexpr PanelCommand panel_command(WPARAM command) {
    if ((command & 0xfff0) == SC_MINIMIZE) return PanelCommand::collapse;
    if ((command & 0xfff0) == SC_RESTORE) return PanelCommand::restore;
    return PanelCommand::system;
}

} // namespace frontera::request_window
