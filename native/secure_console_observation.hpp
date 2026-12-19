#pragma once

// What a helper can prove about its own Windows session: which desktop has the input and which display shows it.
// Passive. It never switches a desktop, changes a permission, looks at a picture or reads an account name, and it
// permits nothing. The Agent combines these facts with its own in FronteraConsoleObserver.cs.

#include "staff_console_state.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace frontera::secure_console {

using staff_console::Desktop;

// Another monitor with the same size is another layout.
struct LayoutIdentity {
    std::uint64_t adapter = 0;
    std::uint32_t source = 0, target = 0;
    std::wstring monitor;           // Windows' device path for this exact monitor.
    std::int32_t left = 0, top = 0; // Physical pixels.
    std::uint32_t width = 0, height = 0;
    std::uint32_t rotation = 0;     // 1 to 4, as in DISPLAYCONFIG_ROTATION.
    std::uint32_t dpi = 0;
    bool operator==(const LayoutIdentity&) const = default;
};

struct SurfaceFacts {
    std::uint64_t sequence = 0;
    std::uint64_t time_ms = 0; // GetTickCount64, taken before anything was read.
    std::uint32_t session = 0;
    std::uint32_t helper = 0;
    Desktop desktop = Desktop::other;
    std::optional<LayoutIdentity> layout; // Empty unless there is exactly one usable display.
    bool ui_access = false;
};

// Only Windows' own two desktops count, and only the one that has the input.
Desktop classify_desktop(std::wstring_view name, bool receives_input);

// The only active display, when it is complete and within the size limits.
std::optional<LayoutIdentity> only_display(std::span<const LayoutIdentity> active);

// Whose program this is. The Agent has already verified it. This makes sure that a helper never does the work of the other one.
enum class OwnToken { other, system, ordinary };
OwnToken read_own_token();

// Exactly this session has the physical console, its user has unlocked it, and the ordinary desktop has the input. This program
// is on that desktop as well. False also when Windows would not say any of it.
bool ordinary_desktop(std::uint32_t session);

class SurfaceObserver {
public:
    explicit SurfaceObserver(std::uint32_t helper) : helper_(helper) {}

    // Empty when Windows would not say which session or token this is, which is never normal.
    std::optional<SurfaceFacts> read();

private:
    std::uint32_t helper_;
    std::uint64_t sequence_ = 0;
};

} // namespace frontera::secure_console
