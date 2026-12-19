#pragma once

// Does this process have a window on its own desktop? Windows calls are passed in, so a failed one can be tested.

#include <windows.h>

namespace frontera::staff_peer {

enum class Windows { none, present, unknown };

// EnumDesktopWindows also returns false for a desktop without any window, which is normal right after a restart. Only then
// does it leave the last error, cleared before the call, at zero without having visited one.
constexpr bool saw_every_window(bool returned, bool visited, DWORD error) { return returned || (!visited && error == NO_ERROR); }

// enumerate(visit) calls visit(HWND) for each window and returns whether it saw them all.
// owner(HWND, DWORD&) returns whether it found the window's process.
template <typename Enumerate, typename Owner>
Windows inspect_windows(DWORD process, Enumerate enumerate, Owner owner) {
    bool found = false, understood = true;
    const bool complete = enumerate([&](HWND window) {
        DWORD at = 0;
        if (!owner(window, at) || !at) understood = false;
        else found |= at == process;
    });
    return found ? Windows::present : complete && understood ? Windows::none : Windows::unknown;
}

} // namespace frontera::staff_peer
