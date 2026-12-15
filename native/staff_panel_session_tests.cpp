#include "staff_panel_session.hpp"

#include <iostream>
#include <stdexcept>

int main() try {
    using namespace frontera::staff_panel;
    const auto require = [](bool ok) {
        if (!ok) throw std::runtime_error("staff session clock or frame binding");
    };
    const Clocks now{1000, 100000};
    require(to_ticks(90, now, {1200, 100300}) == frontera::staff_desktop::DualDeadline{290, 100200});
    require(to_ticks(90, now, {1200, 100050}) == frontera::staff_desktop::DualDeadline{140, 100050});
    require(!to_ticks(90, now, {1200, 100000}).valid());
    require(!to_ticks(90, now, {1000, 100001}).valid());
    require(!to_ticks(UINT64_MAX, now, {1200, 100300}).valid());
    FrameMap frames;
    require(frames.issue(1, 1, 1));
    require(frames.issue(2, 4, 2)); // Requests 2 and 3 were idle.
    require(!frames.issue(2, 5, 2));
    require(!frames.issue(3, 4, 3));
    require(!frames.paint(1, 4));
    require(!frames.paint(2, 2));
    require(frames.paint(2, 4) == 2);
    require(!frames.paint(2, 4));
    require(!frames.paint(1, 1));
    for (int i = 5; i <= 70; ++i) require(frames.issue(3, i, static_cast<std::uint64_t>(i - 2)));
    require(!frames.paint(3, 5));
    require(frames.paint(3, 70) == 68);
    std::cout << "Staff session clock and frame binding passed.\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
