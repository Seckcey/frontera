// Tests for what a helper reports about its desktop and display. Reads this PC's own desktop passively and prints no names.
// Usage: observation_tests <observation_vectors.txt>

#include "../../../native/secure_console_observation.hpp"

#include <windows.h>

#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <vector>

using namespace frontera;
using namespace frontera::secure_console;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

void vectors(const char* path) {
    const std::map<std::string, staff_console::Lock> locks{{"locked", staff_console::Lock::locked}, {"unlocked", staff_console::Lock::unlocked}, {"unknown", staff_console::Lock::unknown}};
    const std::map<std::string, staff_console::ScreenKind> kinds{
        {"Locked", staff_console::ScreenKind::locked}, {"SignIn", staff_console::ScreenKind::sign_in}, {"Ordinary", staff_console::ScreenKind::ordinary}, {"Unknown", staff_console::ScreenKind::unknown}};
    std::ifstream file(path);
    if (!file) throw std::runtime_error("The shared cases are missing");
    int cases = 0;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream words(line);
        std::string type, name, lock, logon, desktop, input, page, stop, kind;
        if (!(words >> type) || type != "case") continue;
        check(static_cast<bool>(words >> name >> lock >> logon >> desktop >> input >> page >> stop >> kind), "a case is complete");
        staff_console::Observation seen;
        seen.console = true;
        seen.session = seen.helper = seen.layout = 1;
        seen.width = 1920;
        seen.height = 1080;
        seen.lock = locks.at(lock);
        seen.logon = logon == "interactive";
        seen.prelogon = logon == "prelogon";
        seen.desktop = classify_desktop(std::wstring(desktop.begin(), desktop.end()), input == "yes");
        seen.context = page != "unclear";
        check(staff_console::classify(seen) == kinds.at(kind), name + " should be " + kind);
        ++cases;
    }
    check(cases >= 20, "the shared cases were read");
    check(classify_desktop(L"", true) == Desktop::other, "no name is no desktop");
}

void displays() {
    const LayoutIdentity display{9, 0, 4, L"monitor-a", 0, 0, 1920, 1080, 1, 96};
    const auto with = [&](auto change) { auto other = display; change(other); return other; };
    check(only_display(std::vector{display}) == display, "one complete display is used");
    check(!only_display({}) && !only_display(std::vector{display, display}), "no display and two displays are refused");
    check(!only_display(std::vector{display, with([](auto& it) { it.target = 5; it.left = 1920; })}), "an extended desktop is refused");
    for (const auto& bad : {with([](auto& it) { it.monitor.clear(); }), with([](auto& it) { it.width = 0; }), with([](auto& it) { it.height = 0; }),
                            with([](auto& it) { it.width = 70'000; }), with([](auto& it) { it.dpi = 0; }), with([](auto& it) { it.rotation = 0; }),
                            with([](auto& it) { it.rotation = 5; })})
        check(!only_display(std::vector{bad}), "an incomplete or impossible display is refused");
    for (const auto& other : {with([](auto& it) { it.adapter = 8; }), with([](auto& it) { it.source = 1; }), with([](auto& it) { it.target = 5; }),
                              with([](auto& it) { it.monitor = L"monitor-b"; }), with([](auto& it) { it.left = 1; }), with([](auto& it) { it.top = 1; }),
                              with([](auto& it) { it.width = 1280; }), with([](auto& it) { it.height = 720; }), with([](auto& it) { it.rotation = 2; }),
                              with([](auto& it) { it.dpi = 144; })})
        check(other != display, "every part of a layout counts");
}

void live() {
    SurfaceObserver observer(7);
    const auto first = observer.read();
    check(first && first->sequence == 1 && first->helper == 7 && first->time_ms && !first->ui_access, "this PC can be observed");
    DWORD session = 0;
    check(ProcessIdToSessionId(GetCurrentProcessId(), &session) && first->session == session, "in this session");
    check(!first->layout || only_display(std::vector{*first->layout}) == first->layout, "with one usable display or none");

    for (int round = 0; round < 20; ++round) static_cast<void>(observer.read());
    DWORD before = 0, after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &before);
    const DWORD user = GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS), drawing = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    std::uint64_t last = 21;
    for (int round = 0; round < 300; ++round) {
        const auto again = observer.read();
        if (!again || again->sequence != ++last) throw std::runtime_error("a repeated observation failed");
    }
    GetProcessHandleCount(GetCurrentProcess(), &after);
    check(after <= before && GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS) <= user && GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS) <= drawing,
          "300 observations leave nothing open");
}

} // namespace

int main(int count, char** values) {
    try {
        if (count != 2) throw std::runtime_error("Give the shared cases file");
        vectors(values[1]);
        displays();
        live();
        std::cout << "Frontera console observation (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera console observation (native) failed: " << error.what() << '\n';
        return 1;
    }
}
