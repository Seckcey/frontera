#include "tunnel_smoke_profile.hpp"

#include <objbase.h>

#include <algorithm>
#include <optional>
#include <utility>

namespace frontera::tunnel_smoke {
namespace {

using Path = std::filesystem::path;

Handle open_entry(const Path& item, DWORD rights) {
    return Handle(CreateFileW(item.c_str(), rights, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
}

std::optional<DWORD> attributes(const Handle& entry) {
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!entry || !GetFileInformationByHandleEx(entry.get(), FileAttributeTagInfo, &info, sizeof(info))) return {};
    return info.FileAttributes;
}

bool ordinary_directory(const Handle& entry) {
    const auto value = attributes(entry);
    return value && (*value & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY;
}

bool remove_guarded(const Path& item, const Handle& guard, unsigned depth) {
    const auto value = attributes(guard);
    if (!value || depth == 0) return false;
    if ((*value & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY) {
        WIN32_FIND_DATAW child{};
        const auto search = FindFirstFileW((item / L"*").c_str(), &child);
        if (search == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
        } else {
            bool complete = false;
            do {
                const std::wstring_view name(child.cFileName);
                if (name != L"." && name != L"..") {
                    const auto entry = item / name;
                    const auto handle = open_entry(entry, FILE_READ_ATTRIBUTES | DELETE);
                    if (!remove_guarded(entry, handle, depth - 1)) break;
                }
                if (!FindNextFileW(search, &child)) {
                    complete = GetLastError() == ERROR_NO_MORE_FILES;
                    break;
                }
            } while (true);
            FindClose(search);
            if (!complete) return false;
        }
    }
    // With OPEN_REPARSE_POINT a link is removed by its own handle and never followed.
    FILE_DISPOSITION_INFO_EX disposition{FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE};
    return SetFileInformationByHandle(guard.get(), FileDispositionInfoEx, &disposition, sizeof(disposition)) != FALSE;
}

bool same_path(const Path& first, const Path& second) {
    return CompareStringOrdinal(first.c_str(), -1, second.c_str(), -1, TRUE) == CSTR_EQUAL;
}

} // namespace

Handle::~Handle() {
    if (*this) CloseHandle(value_);
}

Handle::Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}

Handle& Handle::operator=(Handle&& other) noexcept {
    if (this != &other) {
        if (*this) CloseHandle(value_);
        value_ = std::exchange(other.value_, nullptr);
    }
    return *this;
}

std::wstring unique_name(std::wstring_view prefix) {
    GUID nonce{};
    wchar_t guid[39]{};
    if (FAILED(CoCreateGuid(&nonce)) || StringFromGUID2(nonce, guid, ARRAYSIZE(guid)) != ARRAYSIZE(guid)) return {};
    return std::wstring(prefix).append(guid + 1, 36);
}

bool ProfileDirectory::create() {
    wchar_t temp[MAX_PATH]{};
    const auto length = GetTempPathW(ARRAYSIZE(temp), temp);
    if (!length || length >= ARRAYSIZE(temp) || !path_.empty()) return false;
    const auto parent = Path(temp).parent_path();
    if (!parent.is_absolute() || parent.root_name().native().size() != 2 || parent != parent.lexically_normal() ||
        GetDriveTypeW(parent.root_path().c_str()) != DRIVE_FIXED) return false;
    std::vector<Path> directories;
    for (auto part = parent; part != part.root_path(); part = part.parent_path()) directories.push_back(part);
    for (auto part = directories.rbegin(); part != directories.rend(); ++part) {
        auto guard = open_entry(*part, FILE_READ_ATTRIBUTES);
        if (!ordinary_directory(guard)) return false;
        ancestors_.push_back(std::move(guard));
    }
    const auto name = unique_name(L"FronteraTunnelSmoke-");
    if (name.empty()) return false;
    const auto candidate = parent / name;
    if (!CreateDirectoryW(candidate.c_str(), nullptr)) return false;
    path_ = candidate;
    // WebView2 can read and write the profile while the root is protected against replacement.
    root_ = open_entry(path_, FILE_READ_ATTRIBUTES);
    return ordinary_directory(root_);
}

bool ProfileDirectory::contains_profile(const Path& actual) const {
    if (!ordinary_directory(root_) || !actual.is_absolute() || actual != actual.lexically_normal() || same_path(actual, path_)) {
        return false;
    }
    auto entry = actual;
    std::vector<Path> descendants;
    while (!same_path(entry, path_)) {
        if (entry == entry.root_path() || entry.empty()) return false;
        descendants.push_back(entry);
        entry = entry.parent_path();
    }
    std::vector<Handle> guards;
    for (auto part = descendants.rbegin(); part != descendants.rend(); ++part) {
        auto guard = open_entry(*part, FILE_READ_ATTRIBUTES);
        if (!ordinary_directory(guard)) return false;
        guards.push_back(std::move(guard));
    }
    return true;
}

bool ProfileDirectory::remove() {
    if (path_.empty()) return true;
    FILE_ID_INFO owned{};
    if (!ordinary_directory(root_) || !GetFileInformationByHandleEx(root_.get(), FileIdInfo, &owned, sizeof(owned))) return false;
    root_ = Handle{};
    auto guard = open_entry(path_, FILE_READ_ATTRIBUTES | DELETE);
    FILE_ID_INFO current{};
    if (!ordinary_directory(guard) || !GetFileInformationByHandleEx(guard.get(), FileIdInfo, &current, sizeof(current)) ||
        owned.VolumeSerialNumber != current.VolumeSerialNumber ||
        !std::equal(std::begin(owned.FileId.Identifier), std::end(owned.FileId.Identifier), current.FileId.Identifier)) return false;
    if (!remove_guarded(path_, guard, 32)) return false;
    guard = Handle{};
    if (GetFileAttributesW(path_.c_str()) != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) return false;
    path_.clear();
    return true;
}

} // namespace frontera::tunnel_smoke
