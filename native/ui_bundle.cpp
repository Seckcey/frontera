#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include "ui_bundle.hpp"

#include <array>
#include <cstring>
#include <memory>

namespace frontera {
namespace {

// Keep the resource IDs in sync with ui_bundle.rc.
constexpr UiAsset ui_assets[] = {
    {L"index.html", ui_start_page,
     L"Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff", 201},
    {L"main.js", L"https://frontera-host.invalid/main.js",
     L"Content-Type: text/javascript; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff", 202},
    {L"style.css", L"https://frontera-host.invalid/style.css",
     L"Content-Type: text/css; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff", 203},
};

bool plain_local_path(const std::filesystem::path& path) {
    const auto& name = path.native();
    if (name.size() < 4 || name[1] != L':' || name[2] != L'\\' ||
        !((name[0] >= L'A' && name[0] <= L'Z') || (name[0] >= L'a' && name[0] <= L'z')) ||
        name.find_first_of(L"/:", 2) != std::wstring::npos || name.find(L"\\\\", 2) != std::wstring::npos) return false;
    for (const auto& component : path.relative_path()) {
        const auto& part = component.native();
        if (part.empty() || part.back() == L'.' || part.back() == L' ') return false;
    }
    const auto drive = GetDriveTypeW(path.root_path().c_str());
    return drive == DRIVE_FIXED || drive == DRIVE_REMOVABLE;
}

bool ordinary_directories(std::filesystem::path directory) {
    for (;;) {
        const auto attributes = GetFileAttributesW(directory.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        if (directory == directory.root_path()) return true;
        directory = directory.parent_path();
    }
}

bool exact_file_path(HANDLE file, const std::filesystem::path& path) {
    std::array<wchar_t, 32768> name{};
    const auto length = GetFinalPathNameByHandleW(file, name.data(), static_cast<DWORD>(name.size()),
                                                 FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    constexpr std::wstring_view prefix = L"\\\\?\\";
    if (!length || length >= name.size() || !std::wstring_view(name.data(), length).starts_with(prefix)) return false;
    const auto canonical = name.data() + prefix.size();
    return CompareStringOrdinal(canonical, -1, path.c_str(), -1, TRUE) == CSTR_EQUAL &&
           std::filesystem::path(canonical).filename() == path.filename();
}

bool matches_file(const std::filesystem::path& path, std::span<const std::uint8_t> expected) {
    const auto handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    const std::unique_ptr<void, decltype(&CloseHandle)> file(handle, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(file.get()) != FILE_TYPE_DISK || !GetFileInformationByHandle(file.get(), &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nNumberOfLinks != 1 || info.nFileSizeHigh != 0 || info.nFileSizeLow != expected.size() ||
        !exact_file_path(file.get(), path)) return false;

    std::array<std::uint8_t, 8192> buffer{};
    while (!expected.empty()) {
        const auto count = static_cast<DWORD>(expected.size() < buffer.size() ? expected.size() : buffer.size());
        DWORD received = 0;
        if (!ReadFile(file.get(), buffer.data(), count, &received, nullptr) || received != count ||
            std::memcmp(expected.data(), buffer.data(), count) != 0) return false;
        expected = expected.subspan(count);
    }
    return true;
}

bool read_only_image_bytes(HMODULE module, const void* bytes, std::size_t size) {
    MEMORY_BASIC_INFORMATION region{};
    if (!bytes || !VirtualQuery(bytes, &region, sizeof(region)) || region.AllocationBase != module ||
        region.Type != MEM_IMAGE || region.State != MEM_COMMIT || region.Protect != PAGE_READONLY ||
        size > region.RegionSize) return false;
    const auto offset = reinterpret_cast<std::uintptr_t>(bytes) - reinterpret_cast<std::uintptr_t>(region.BaseAddress);
    return offset <= region.RegionSize - size;
}

} // namespace

const UiAsset* ui_asset_for_request(std::wstring_view uri, std::wstring_view method) {
    if (method == L"GET") {
        for (const auto& asset : ui_assets) {
            if (uri == asset.url) return &asset;
        }
    }
    return nullptr;
}

std::span<const std::uint8_t> embedded_ui_asset(const UiAsset& asset) {
    const auto module = GetModuleHandleW(nullptr);
    if (!module) return {};
    const auto resource = FindResourceExW(module, RT_RCDATA, MAKEINTRESOURCEW(asset.resource), 0);
    // Resource lookup can consult language files. Both the entry and its bytes
    // must be inside the read-only image of this executable.
    if (!read_only_image_bytes(module, resource, sizeof(IMAGE_RESOURCE_DATA_ENTRY))) return {};
    const auto size = SizeofResource(module, resource);
    if (!size || size > ui_asset_limit) return {};
    const auto loaded = LoadResource(module, resource);
    const auto* bytes = loaded ? static_cast<const std::uint8_t*>(LockResource(loaded)) : nullptr;
    if (!read_only_image_bytes(module, bytes, size)) return {};
    return {bytes, size};
}

bool bundled_ui_matches(const std::filesystem::path& directory) {
    if (!plain_local_path(directory) || !ordinary_directories(directory)) return false;
    for (const auto& asset : ui_assets) {
        const auto embedded = embedded_ui_asset(asset);
        if (embedded.empty() || !matches_file(directory / asset.filename, embedded)) return false;
    }
    return true;
}

} // namespace frontera
