#include "secure_console_observation.hpp"

#include <windows.h>
#include <shellscalingapi.h>

#include <array>
#include <memory>
#include <type_traits>
#include <vector>

namespace frontera::secure_console {
namespace {

struct CloseDesktopLater { void operator()(HDESK desktop) const { if (desktop) CloseDesktop(desktop); } };
using DesktopHandle = std::unique_ptr<std::remove_pointer_t<HDESK>, CloseDesktopLater>;
struct CloseHandleLater { void operator()(HANDLE handle) const { if (handle) CloseHandle(handle); } };
using Handle = std::unique_ptr<std::remove_pointer_t<HANDLE>, CloseHandleLater>;

// Monitor bounds are physical pixels only on a thread that asks for them.
class PhysicalPixels {
public:
    PhysicalPixels() : before_(SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) {}
    ~PhysicalPixels() { if (before_) SetThreadDpiAwarenessContext(before_); }
    PhysicalPixels(const PhysicalPixels&) = delete;
    PhysicalPixels& operator=(const PhysicalPixels&) = delete;
    explicit operator bool() const { return before_ != nullptr; }

private:
    DPI_AWARENESS_CONTEXT before_;
};

Desktop read_desktop() {
    const DesktopHandle desktop(OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS));
    std::array<wchar_t, 64> name{};
    BOOL input = FALSE;
    DWORD bytes = 0;
    if (!desktop || !GetUserObjectInformationW(desktop.get(), UOI_NAME, name.data(), static_cast<DWORD>(sizeof(name) - sizeof(wchar_t)), &bytes) ||
        !GetUserObjectInformationW(desktop.get(), UOI_IO, &input, sizeof(input), &bytes) || bytes != sizeof(input)) return Desktop::other;
    return classify_desktop(name.data(), input != FALSE);
}

struct Monitor { std::wstring device; RECT bounds{}; UINT dpi = 0; };

// False when Windows did not list every monitor completely.
bool read_monitors(std::vector<Monitor>& monitors) {
    struct Search { std::vector<Monitor>& found; bool complete = true; } search{monitors};
    const BOOL listed = EnumDisplayMonitors(nullptr, nullptr, [](HMONITOR monitor, HDC, LPRECT, LPARAM data) -> BOOL {
        auto& looking = *reinterpret_cast<Search*>(data);
        MONITORINFOEXW info{};
        info.cbSize = sizeof(info);
        UINT across = 0, down = 0;
        if (GetMonitorInfoW(monitor, &info) && GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &across, &down) == S_OK && across && across == down)
            looking.found.push_back({info.szDevice, info.rcMonitor, across});
        else looking.complete = false;
        return TRUE;
    }, reinterpret_cast<LPARAM>(&search));
    return listed && search.complete;
}

std::optional<LayoutIdentity> read_layout() {
    const PhysicalPixels physical;
    std::vector<Monitor> monitors;
    if (!physical || !read_monitors(monitors)) return std::nullopt;

    std::vector<DISPLAYCONFIG_PATH_INFO> paths;
    std::vector<DISPLAYCONFIG_MODE_INFO> modes;
    LONG status = ERROR_INSUFFICIENT_BUFFER;
    for (int attempt = 0; attempt < 3 && status == ERROR_INSUFFICIENT_BUFFER; ++attempt) {
        UINT32 path_count = 0, mode_count = 0;
        if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &path_count, &mode_count) != ERROR_SUCCESS || path_count > 64 || mode_count > 256)
            return std::nullopt;
        paths.resize(path_count);
        modes.resize(mode_count);
        status = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &path_count, paths.data(), &mode_count, modes.data(), nullptr);
        if (status == ERROR_SUCCESS) paths.resize(path_count);
    }
    if (status != ERROR_SUCCESS || paths.size() != monitors.size()) return std::nullopt;

    std::vector<LayoutIdentity> active;
    for (const auto& path : paths) {
        DISPLAYCONFIG_SOURCE_DEVICE_NAME source{};
        source.header = {DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof(source), path.sourceInfo.adapterId, path.sourceInfo.id};
        DISPLAYCONFIG_TARGET_DEVICE_NAME target{};
        target.header = {DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, sizeof(target), path.targetInfo.adapterId, path.targetInfo.id};
        if (DisplayConfigGetDeviceInfo(&source.header) != ERROR_SUCCESS || DisplayConfigGetDeviceInfo(&target.header) != ERROR_SUCCESS) return std::nullopt;
        for (const auto& monitor : monitors) {
            if (monitor.device != source.viewGdiDeviceName) continue;
            const auto& luid = path.targetInfo.adapterId;
            const auto& bounds = monitor.bounds;
            if (bounds.right <= bounds.left || bounds.bottom <= bounds.top) return std::nullopt;
            active.push_back({std::uint64_t{static_cast<std::uint32_t>(luid.HighPart)} << 32 | luid.LowPart, path.sourceInfo.id, path.targetInfo.id,
                              target.monitorDevicePath, bounds.left, bounds.top, static_cast<std::uint32_t>(bounds.right - bounds.left),
                              static_cast<std::uint32_t>(bounds.bottom - bounds.top), static_cast<std::uint32_t>(path.targetInfo.rotation), monitor.dpi});
        }
    }
    return active.size() == paths.size() ? only_display(active) : std::nullopt;
}

} // namespace

Desktop classify_desktop(std::wstring_view name, bool receives_input) {
    const auto is = [&](std::wstring_view known) {
        return CompareStringOrdinal(name.data(), static_cast<int>(name.size()), known.data(), static_cast<int>(known.size()), TRUE) == CSTR_EQUAL;
    };
    if (!receives_input || name.empty()) return Desktop::other;
    return is(L"Default") ? Desktop::standard : is(L"Winlogon") ? Desktop::winlogon : Desktop::other;
}

std::optional<LayoutIdentity> only_display(std::span<const LayoutIdentity> active) {
    if (active.size() != 1) return std::nullopt;
    const auto& display = active.front();
    if (display.monitor.empty() || !display.dpi || display.rotation < 1 || display.rotation > 4 || !staff_console::valid_screen(display.width, display.height))
        return std::nullopt;
    return display;
}

std::optional<SurfaceFacts> SurfaceObserver::read() {
    SurfaceFacts facts;
    facts.sequence = ++sequence_;
    facts.time_ms = GetTickCount64();
    facts.helper = helper_;
    DWORD session = 0, ui_access = 0, bytes = 0;
    HANDLE token = nullptr;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return std::nullopt;
    const Handle own(token);
    if (!GetTokenInformation(token, TokenUIAccess, &ui_access, sizeof(ui_access), &bytes)) return std::nullopt;
    facts.session = session;
    facts.ui_access = ui_access != 0;

    const auto before = read_desktop();
    facts.layout = read_layout();
    facts.desktop = read_desktop() == before ? before : Desktop::other; // It changed while we looked.
    return facts;
}

} // namespace frontera::secure_console
