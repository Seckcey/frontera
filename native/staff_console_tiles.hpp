#pragma once

// What the viewer shows of a screen, tile by tile: digests of what was captured, and which tiles it has at their own size. Never any
// pixels. The encoder compares a new capture with it and decides what has to go out. The media service keeps the one that the viewer
// has acknowledged and the one that is on its way, and knows which of them counts.

#include "staff_console_protocol.hpp"

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace frontera::staff_peer {

// Text is small as a PNG and then exactly as on the screen. Photographs are not, so they go out as a good JPEG.
inline constexpr std::size_t small_png_bytes = 8'192; // Up to here a PNG is taken without asking what a JPEG would need.
inline constexpr double png_over_jpeg = 1.25;         // Above that, while it needs no more than this many times the bytes.
inline constexpr float tile_quality = 0.85f;          // With full color detail (4:4:4), because colored text needs that.
inline constexpr int tile_work_ms = 80;               // For all tiles of one update together.

using TileDigest = std::array<std::uint8_t, 32>; // SHA-256.

struct Shown {
    std::uint32_t width = 0, height = 0;
    std::vector<TileDigest> digests; // One for each tile of the grid. A screen that has no tiles has a single one, of all of it.
    std::vector<std::uint8_t> sharp; // 0 for an overview, 1 for native detail, 2 for a tile sent with Sharper text.

    Shown() = default;
    Shown(const Shown&) = delete;
    Shown& operator=(const Shown&) = delete;
    ~Shown() { if (!digests.empty()) SecureZeroMemory(digests.data(), digests.size() * sizeof(TileDigest)); }

    bool all_sharp() const { return std::all_of(sharp.begin(), sharp.end(), [](std::uint8_t one) { return one != 0; }); }
};

} // namespace frontera::staff_peer
