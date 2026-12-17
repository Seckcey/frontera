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
    static void report_stop(unsigned site, unsigned media_reason, unsigned link_reason, unsigned desktop_reason,
                            unsigned worker_reason, unsigned progress, unsigned cleanup, bool surface_failed, bool fault,
                            unsigned link_site, unsigned limit, unsigned check_age, unsigned active_age,
                            unsigned frame_age, unsigned pixel_age, unsigned close_reason, unsigned panel_loss,
                            unsigned paint_age, unsigned grant_age, unsigned grant_ttl) noexcept {
        wchar_t message[448]{};
        if (swprintf_s(message, L"Frontera v2 site=%u media=%u link=%u desktop=%u worker=%u steps=%u cleanup=%u web=%u fault=%u"
                                L" origin=%u limit=%u check=%u active=%u frame=%u pixels=%u closed=%u panel=%u"
                                L" paint=%u grant=%u ttl=%u",
                       site, media_reason, link_reason, desktop_reason, worker_reason, progress, cleanup,
                       unsigned(surface_failed), unsigned(fault), link_site, limit, check_age, active_age,
                       frame_age, pixel_age, close_reason, panel_loss, paint_age, grant_age, grant_ttl) < 0) return;
        const auto log = RegisterEventSourceW(nullptr, L"8 West Frontera");
        if (!log) return;
        LPCWSTR strings[]{message};
        ReportEventW(log, fault ? EVENTLOG_WARNING_TYPE : EVENTLOG_INFORMATION_TYPE, 0, 8201, nullptr,
                     1, 0, strings, nullptr);
        DeregisterEventSource(log);
    }
};
} // namespace

int run_session(LinkConfig config, Controls controls) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 22;
    struct Apartment { ~Apartment() { CoUninitialize(); } } apartment;
    WindowsBackend backend;
    return std::make_shared<Session<WindowsBackend>>(backend, std::move(config), std::move(controls))->run();
}

} // namespace frontera::staff_panel
