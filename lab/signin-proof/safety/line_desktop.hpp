#pragma once

// Test-only synthetic ordinary desktop. The first 16 cells carry a 50 ms clock,
// large enough to read even after downscaling. No desktop or keyboard APIs.
#include <chrono>
#include <cstdint>

namespace line_desktop {

inline std::int64_t now() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

constexpr unsigned width = 640, height = 400, first_key = 0x4e00;

inline unsigned tick(std::int64_t start, unsigned cycle) {
    if (!cycle || now() <= start) return 0;
    const auto t = static_cast<unsigned>(now() - start);
    return (t / cycle % 2 ? t - t % cycle : t) / 50;
}

// Synthetic scrolling rows and a moving selection, then exactly the same bytes at rest.
inline void draw(std::uint8_t* bgra, unsigned n) {
    for (unsigned y = 0; y < height; ++y) {
        const auto row = y + n * 2;
        for (unsigned x = 0; x < width; ++x) {
            const bool ink = row % 24 < 10 && x > 24 && x < 320 + (row / 24 * 127) % 288 && x % 36 < 29;
            const bool selected = y >= 160 && y < 184;
            const auto shade = y < 64 ? (n & (1u << (x / 40)) ? 240 : 16) : ink ? 50 : selected ? 178 : 245;
            *bgra++ = static_cast<std::uint8_t>(shade + (selected ? 30 : 0));
            *bgra++ = static_cast<std::uint8_t>(shade);
            *bgra++ = static_cast<std::uint8_t>(shade);
            *bgra++ = 255;
        }
    }
}

} // namespace line_desktop
