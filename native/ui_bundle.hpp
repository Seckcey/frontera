#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string_view>

namespace frontera {

inline constexpr auto ui_start_page = L"https://frontera-host.invalid/index.html";
inline constexpr std::size_t ui_asset_limit = 1 << 20;

struct UiAsset {
    const wchar_t* filename;
    const wchar_t* url;
    const wchar_t* headers;
    unsigned short resource;
};

const UiAsset* ui_asset_for_request(std::wstring_view uri, std::wstring_view method);
std::span<const std::uint8_t> embedded_ui_asset(const UiAsset& asset);
bool bundled_ui_matches(const std::filesystem::path& directory);

} // namespace frontera
