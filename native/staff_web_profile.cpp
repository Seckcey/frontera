#include "staff_web_profile.hpp"

#include <ShlObj.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <optional>

namespace frontera::staff_web {
namespace {

using Path = std::filesystem::path;

Handle open_entry(const Path& path, DWORD access) {
    const auto raw = CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    return Handle(raw == INVALID_HANDLE_VALUE ? nullptr : raw);
}

std::optional<DWORD> attributes(const Handle& entry) {
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!entry || !GetFileInformationByHandleEx(entry.get(), FileAttributeTagInfo, &info, sizeof(info))) return {};
    return info.FileAttributes;
}

bool ordinary_directory(DWORD value) {
    return (value & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY;
}

bool ordinary_directory(const Handle& entry) {
    const auto value = attributes(entry);
    return value && ordinary_directory(*value);
}

bool same(const Path& left, const Path& right) {
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::optional<Path> private_parent() {
    PWSTR raw = nullptr;
    const auto hr = SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &raw);
    const std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> folder(raw, CoTaskMemFree);
    if (FAILED(hr) || !folder) return {};
    auto path = Path(folder.get());
    if (!path.is_absolute() || path.root_name().native().size() != 2 || path != path.lexically_normal() ||
        GetDriveTypeW(path.root_path().c_str()) != DRIVE_FIXED) return {};
    return path;
}

bool create_for_user(const Path& path) {
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) return false;
    const Handle token(raw_token);
    alignas(TOKEN_USER) std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> bytes{};
    DWORD used = 0;
    if (!GetTokenInformation(token.get(), TokenUser, bytes.data(), static_cast<DWORD>(bytes.size()), &used)) return false;
    const auto* user = reinterpret_cast<const TOKEN_USER*>(bytes.data());
    LPWSTR raw_sid = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &raw_sid)) return false;
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> sid(raw_sid, LocalFree);
    const auto sddl = std::wstring(L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;") + sid.get() + L")";
    PSECURITY_DESCRIPTOR raw_security = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &raw_security, nullptr)) return false;
    const std::unique_ptr<void, decltype(&LocalFree)> security(raw_security, LocalFree);
    SECURITY_ATTRIBUTES permissions{sizeof(permissions), security.get(), FALSE};
    return CreateDirectoryW(path.c_str(), &permissions) != FALSE;
}

bool erase_entry(const Path& path, const Handle& handle, unsigned depth, unsigned& remaining) {
    const auto value = attributes(handle);
    if (!value || !depth || !remaining) return false;
    --remaining;
    if (ordinary_directory(*value)) {
        WIN32_FIND_DATAW item{};
        const auto search = FindFirstFileW((path / L"*").c_str(), &item);
        if (search == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
        } else {
            bool ended = false;
            do {
                const std::wstring_view name(item.cFileName);
                if (name != L"." && name != L"..") {
                    const auto child = path / name;
                    if (!erase_entry(child, open_entry(child, FILE_READ_ATTRIBUTES | DELETE), depth - 1, remaining)) break;
                }
                if (!FindNextFileW(search, &item)) {
                    ended = GetLastError() == ERROR_NO_MORE_FILES;
                    break;
                }
            } while (true);
            FindClose(search);
            if (!ended) return false;
        }
    }
    // The held handle opens reparse points themselves, so cleanup never follows a redirected child.
    FILE_DISPOSITION_INFO_EX disposition{FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
                                         FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE};
    return SetFileInformationByHandle(handle.get(), FileDispositionInfoEx, &disposition, sizeof(disposition)) != FALSE;
}

} // namespace

bool PrivateProfile::create() {
    const auto parent = private_parent();
    if (!parent || !path_.empty()) return false;
    std::vector<Path> ancestors;
    for (auto part = *parent; part != part.root_path(); part = part.parent_path()) ancestors.push_back(part);
    for (auto part = ancestors.rbegin(); part != ancestors.rend(); ++part) {
        auto guard = open_entry(*part, FILE_READ_ATTRIBUTES);
        if (!ordinary_directory(guard)) return false;
        ancestry_.push_back(std::move(guard));
    }
    GUID id{};
    wchar_t text[39]{};
    if (FAILED(CoCreateGuid(&id)) || StringFromGUID2(id, text, ARRAYSIZE(text)) != ARRAYSIZE(text)) return false;
    const auto candidate = *parent / (std::wstring(L"FronteraStaffHost-").append(text + 1, 36));
    if (!create_for_user(candidate)) return false;
    path_ = candidate;
    root_ = open_entry(path_, FILE_READ_ATTRIBUTES);
    return ordinary_directory(root_);
}

bool PrivateProfile::contains(const Path& profile) const {
    if (!ordinary_directory(root_) || !profile.is_absolute() || profile != profile.lexically_normal() || same(profile, path_))
        return false;
    std::vector<Path> descendants;
    for (auto part = profile; !same(part, path_); part = part.parent_path()) {
        if (part.empty() || part == part.root_path()) return false;
        descendants.push_back(part);
    }
    std::vector<Handle> guards;
    for (auto part = descendants.rbegin(); part != descendants.rend(); ++part) {
        auto guard = open_entry(*part, FILE_READ_ATTRIBUTES);
        if (!ordinary_directory(guard)) return false;
        guards.push_back(std::move(guard));
    }
    return true;
}

bool PrivateProfile::remove() {
    if (path_.empty()) return true;
    FILE_ID_INFO owned{}, current{};
    if (!ordinary_directory(root_) || !GetFileInformationByHandleEx(root_.get(), FileIdInfo, &owned, sizeof(owned))) return false;
    root_.reset();
    auto guard = open_entry(path_, FILE_READ_ATTRIBUTES | DELETE);
    if (!ordinary_directory(guard) || !GetFileInformationByHandleEx(guard.get(), FileIdInfo, &current, sizeof(current)) ||
        owned.VolumeSerialNumber != current.VolumeSerialNumber ||
        !std::equal(std::begin(owned.FileId.Identifier), std::end(owned.FileId.Identifier), current.FileId.Identifier)) return false;
    unsigned remaining = 65'536;
    if (!erase_entry(path_, guard, 32, remaining)) return false;
    guard.reset();
    if (GetFileAttributesW(path_.c_str()) != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) return false;
    path_.clear();
    return true;
}

} // namespace frontera::staff_web
