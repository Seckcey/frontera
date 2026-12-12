#include "web_surface.hpp"

#include <cstdio>
#include <fstream>

namespace {

constexpr UINT completed = WM_APP + 1;

LRESULT CALLBACK probe_window(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == completed || (message == WM_TIMER && wparam == 1)) {
        PostQuitMessage(message == completed && wparam ? 0 : 3);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

bool replace_sidecars(const std::filesystem::path& ui) {
    if (!ui.is_absolute() || !ui.filename().native().starts_with(L"frontera-swap-")) return false;
    for (const auto* name : {L"index.html", L"main.js", L"style.css"}) {
        const auto path = ui / name;
        auto before = path;
        before += L".before";
        std::error_code error;
        std::filesystem::rename(path, before, error);
        if (error) return false;
        std::ofstream replacement(path, std::ios::binary);
        replacement << "synthetic sidecar replacement";
        replacement.close();
        if (!replacement) return false;
    }
    return true;
}

int check(const std::filesystem::path& ui, unsigned port, bool swap, std::optional<frontera::managed::RoutePins> route) {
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
    }, [&] { return !swap || replace_sidecars(ui); }}, true, port, route);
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
    const bool swap = count == 3 && std::wstring_view(args[2]) == L"--swap-after-check";
    const bool managed = count == 3 && std::wstring_view(args[2]) == L"--managed-waiting";
    constexpr frontera::managed::RoutePins pins{frontera::managed::compiled_origin, frontera::managed::compiled_relay};
    if (managed && !pins.configured()) return 14;
    const auto port = count == 3 && !swap && !managed ? frontera::decimal(args[2]) : std::optional<std::uint32_t>{0};
    if (!port || *port > 65535) return 14;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return 15;
    const auto result = check(args[1], *port, swap, managed ? std::optional(pins) : std::nullopt);
    CoUninitialize();
    if (result == 0) {
        if (swap) puts("Embedded UI still loaded after all three staged sidecars were replaced.");
        else if (managed) puts("Embedded managed waiting page and local Stop passed without a ticket.");
        else if (*port) puts("Packaged UI, synthetic shared buffer, loopback WebSocket and profile cleanup passed.");
        else puts("Packaged UI, synthetic shared buffer and profile cleanup passed.");
    }
    return result;
}
