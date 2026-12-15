#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <filesystem>
#include <memory>
#include <vector>

namespace frontera::staff_web {

struct CloseHandleValue {
    void operator()(HANDLE value) const { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
using Handle = std::unique_ptr<void, CloseHandleValue>;

// The owner may remove this directory only after the matching browser has exited.
class PrivateProfile {
public:
    bool create();
    bool contains(const std::filesystem::path& profile) const;
    bool remove();
    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
    std::vector<Handle> ancestry_;
    Handle root_;
};

} // namespace frontera::staff_web
