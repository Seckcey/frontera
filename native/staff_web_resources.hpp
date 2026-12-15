#pragma once

#include "staff_web_policy.hpp"
#include "staff_web_profile.hpp"

namespace frontera::staff_web {

struct Package {
    Manifest manifest;
    std::span<const BYTE> javascript;
    std::string integrity;
};

std::optional<Package> read_package(HMODULE module);
std::string host_html(const Package& package);
std::wstring host_headers(const Package& package);
bool clean_webview_runtime();

} // namespace frontera::staff_web
