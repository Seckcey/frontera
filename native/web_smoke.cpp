#include "web_surface.hpp"

#include <cstdio>

namespace {

constexpr UINT completed = WM_APP + 1;

LRESULT CALLBACK probe_window(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == completed || (message == WM_TIMER && wparam == 1)) {
        PostQuitMessage(message == completed && wparam ? 0 : 3);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

int check(const std::filesystem::path& ui, unsigned port) {
    const auto instance = GetModuleHandleW(nullptr);
    WNDCLASSW window_class{};
    window_class.lpfnWndProc = probe_window;
    window_class.hInstance = instance;
    window_class.lpszClassName = L"Frontera.WebViewProbe";
    if (!RegisterClassW(&window_class)) return 10;
    const auto window = CreateWindowExW(0, window_class.lpszClassName, L"Frontera WebView probe", WS_POPUP,
                                        0, 0, 720, 720, nullptr, nullptr, instance, nullptr);
    if (!window) return 11;

    frontera::WebSurface view(window, ui, {{}, {}, {}, [window](bool passed) {
        PostMessageW(window, completed, passed, 0);
    }}, true, port);
    view.layout({0, 0, 720, 720}, false);
    int code = 12;
    if (SetTimer(window, 1, 15000, nullptr) && view.start()) {
        MSG message{};
        int result = 0;
        while ((result = GetMessageW(&message, nullptr, 0, 0)) > 0) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        code = result == 0 ? static_cast<int>(message.wParam) : 13;
    }
    view.close();
    DestroyWindow(window);
    if (!view.remove_profile() && code == 0) code = 4;
    return code;
}

} // namespace

int wmain(int count, wchar_t** args) {
    if (count != 2 && count != 3) return 14;
    const auto port = count == 3 ? frontera::decimal(args[2]) : std::optional<std::uint32_t>{0};
    if (!port || *port > 65535) return 14;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return 15;
    const auto result = check(args[1], *port);
    CoUninitialize();
    if (result == 0) {
        puts(*port ? "Packaged UI, synthetic shared buffer, loopback WebSocket and profile cleanup passed."
                   : "Packaged UI, synthetic shared buffer and profile cleanup passed.");
    }
    return result;
}
