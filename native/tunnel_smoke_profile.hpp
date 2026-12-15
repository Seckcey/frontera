#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <filesystem>
#include <string>
#include <vector>

namespace frontera::tunnel_smoke {

class Handle {
public:
    explicit Handle(HANDLE value = nullptr) : value_(value) {}
    ~Handle();
    Handle(Handle&& other) noexcept;
    Handle& operator=(Handle&& other) noexcept;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    HANDLE get() const { return value_; }
    explicit operator bool() const { return value_ && value_ != INVALID_HANDLE_VALUE; }

private:
    HANDLE value_;
};

std::wstring unique_name(std::wstring_view prefix);

// Created by the child. Hold each ordinary ancestor and the root against rename or
// replacement until the matching browser has exited and the profile can be removed.
class ProfileDirectory {
public:
    bool create();
    bool contains_profile(const std::filesystem::path& actual) const;
    bool remove();
    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
    std::vector<Handle> ancestors_;
    Handle root_;
};

} // namespace frontera::tunnel_smoke
