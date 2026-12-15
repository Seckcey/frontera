#include "staff_panel_session_impl.hpp"

namespace frontera::staff_panel {
namespace {
struct WindowsBackend {
    using Surface = web::Surface;
    static auto ticks() { return GetTickCount64(); }
    static auto clock() { return local_clocks(); }
    static constexpr auto surface = &Surface::create;
    static constexpr auto link = &StaffPanelLink::create;
    static auto desktop(std::function<desk::OwnerSnapshot()> snapshot, std::unique_ptr<desk::FrameSink> sink) {
        return desk::make_live_dependencies(std::move(snapshot), std::move(sink));
    }
    static void pump(auto dispatch, bool&) { dispatch(); }
};
} // namespace

int run_session(LinkConfig config, Controls controls) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 22;
    struct Apartment { ~Apartment() { CoUninitialize(); } } apartment;
    WindowsBackend backend;
    return std::make_shared<Session<WindowsBackend>>(backend, std::move(config), std::move(controls))->run();
}

} // namespace frontera::staff_panel
