#include "request_window.hpp"

#include <cstdio>
#include <cstdlib>

namespace {

namespace wp = frontera::request_window;
constexpr auto test_class = L"Frontera.RequestWindowTest";
static_assert(wp::request_show_flags ==
    (SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW));

bool hidden_creation(HINSTANCE instance, bool request) {
    const auto window = wp::create_host(instance, test_class, L"Frontera hidden window test", request, nullptr);
    if (!window) return false;
    const auto correct = !IsWindowVisible(window) && wp::topmost_style(window) == request &&
        (!request || (wp::restore_request(window, test_class) && wp::topmost_style(window) == false &&
                      !IsWindowVisible(window)));
    return DestroyWindow(window) && correct;
}

} // namespace

int main() {
    const auto instance = GetModuleHandleW(nullptr);
    WNDCLASSW window{};
    window.lpfnWndProc = DefWindowProcW;
    window.hInstance = instance;
    window.lpszClassName = test_class;
    if (!RegisterClassW(&window)) {
        std::fputs("Could not register the hidden request-window fixture.\n", stderr);
        return EXIT_FAILURE;
    }
    const auto request_ok = hidden_creation(instance, true);
    const auto manual_ok = hidden_creation(instance, false);
    UnregisterClassW(test_class, instance);
    if (!request_ok || !manual_ok) {
        std::fputs(request_ok ? "The manual window must begin hidden and ordinary.\n"
                             : "The request window must begin hidden and topmost and demote while hidden.\n", stderr);
        return EXIT_FAILURE;
    }
    std::puts("Hidden request creation, demotion and manual window style passed.");
    return EXIT_SUCCESS;
}
