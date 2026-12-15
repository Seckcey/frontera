#include "staff_web_resources.hpp"

#include <bcrypt.h>
#include <wincrypt.h>

namespace frontera::staff_web {
namespace {

BOOL CALLBACK neutral_resource(HMODULE, LPCWSTR, LPCWSTR, WORD language, LONG_PTR state) {
    auto& count = *reinterpret_cast<unsigned*>(state);
    ++count;
    return language == MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL);
}

std::span<const BYTE> resource(HMODULE module, unsigned id, std::size_t limit) {
    if (!module) return {};
    const auto name = MAKEINTRESOURCEW(id);
    unsigned count = 0;
    if (!EnumResourceLanguagesExW(module, RT_RCDATA, name, neutral_resource, reinterpret_cast<LONG_PTR>(&count),
                                  RESOURCE_ENUM_LN, 0) || count != 1) return {};
    const auto item = FindResourceExW(module, RT_RCDATA, name, MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL));
    if (!item) return {};
    const auto size = SizeofResource(module, item);
    if (!size || size > limit) return {};
    const auto storage = LoadResource(module, item);
    const auto bytes = storage ? static_cast<const BYTE*>(LockResource(storage)) : nullptr;
    return bytes ? std::span(bytes, size) : std::span<const BYTE>{};
}

} // namespace

std::optional<Package> read_package(HMODULE module) {
    const auto text = resource(module, manifest_resource, maximum_manifest);
    if (text.empty()) return {};
    auto manifest = parse_manifest({reinterpret_cast<const char*>(text.data()), text.size()});
    if (!manifest) return {};
    const auto javascript = resource(module, script_resource, maximum_script);
    Digest actual{};
    if (javascript.size() != manifest->bytes ||
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<BYTE*>(javascript.data()),
                   static_cast<ULONG>(javascript.size()), actual.data(), static_cast<ULONG>(actual.size())) != 0 ||
        actual != manifest->digest) return {};
    char encoded[45]{};
    DWORD count = ARRAYSIZE(encoded);
    if (!CryptBinaryToStringA(actual.data(), static_cast<DWORD>(actual.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              encoded, &count) || strnlen_s(encoded, ARRAYSIZE(encoded)) != 44) return {};
    return Package{std::move(*manifest), javascript, std::string("sha256-") + encoded};
}

std::string host_html(const Package& package) {
    return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"frontera-viewer-origin\" content=\"" +
        package.manifest.viewer + "\"><meta name=\"frontera-host-socket\" content=\"" + package.manifest.socket +
        "\"><title>Frontera</title><script defer src=\"/staff-tunnel-host.js\" integrity=\"" + package.integrity +
        "\"></script></head><body></body></html>";
}

std::wstring host_headers(const Package& package) {
    const auto ascii = "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
        "Content-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'none'; script-src '" + package.integrity +
        "'" + (package.manifest.wasm ? " 'wasm-unsafe-eval'" : "") + "; connect-src " + package.manifest.socket +
        std::string(control_path) + " " + package.manifest.socket + std::string(media_path) +
        "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'; worker-src 'none'; object-src 'none'\r\n";
    return std::wstring(ascii.begin(), ascii.end());
}

bool clean_webview_runtime() {
    const auto environment = GetEnvironmentStringsW();
    if (!environment) return false;
    constexpr std::wstring_view prefix = L"WEBVIEW2_";
    bool clean = true;
    for (auto current = environment; *current; current += wcslen(current) + 1) {
        if (wcslen(current) >= prefix.size() && CompareStringOrdinal(current, static_cast<int>(prefix.size()),
                prefix.data(), static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL) {
            clean = false;
            break;
        }
    }
    FreeEnvironmentStringsW(environment);
    if (!clean) return false;
    for (const auto hive : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        for (const auto view : {KEY_WOW64_32KEY, KEY_WOW64_64KEY}) {
            HKEY policy{};
            const auto result = RegOpenKeyExW(hive, L"SOFTWARE\\Policies\\Microsoft\\Edge\\WebView2", 0, KEY_READ | view, &policy);
            if (result == ERROR_SUCCESS) RegCloseKey(policy);
            if (result != ERROR_FILE_NOT_FOUND && result != ERROR_PATH_NOT_FOUND) return false;
        }
    }
    return true;
}

} // namespace frontera::staff_web
