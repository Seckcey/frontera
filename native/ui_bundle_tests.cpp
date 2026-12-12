#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include "ui_bundle.hpp"

#include <cstdio>
#include <fstream>
#include <stdexcept>

namespace {

using namespace frontera;
namespace fs = std::filesystem;

constexpr auto index = L"https://frontera-host.invalid/index.html";
constexpr auto script = L"https://frontera-host.invalid/main.js";
constexpr auto stylesheet = L"https://frontera-host.invalid/style.css";
constexpr const wchar_t* sidecars[] = {L"index.html", L"main.js", L"style.css"};
unsigned checks = 0;

void require(bool passed, const char* name) {
    if (!passed) throw std::runtime_error(name);
    ++checks;
}

void request_names() {
    require(ui_asset_for_request(index, L"GET") && ui_asset_for_request(script, L"GET") &&
            ui_asset_for_request(stylesheet, L"GET"), "three exact GET requests resolve");
    for (const auto* alias : {
        L"http://frontera-host.invalid/main.js", L"https://other.invalid/main.js",
        L"https://frontera-host.invalid:443/main.js", L"https://FRONTERA-HOST.invalid/main.js",
        L"https://frontera-host.invalid/main.js?", L"https://frontera-host.invalid/main.js#",
        L"https://frontera-host.invalid/./main.js", L"https://frontera-host.invalid/%6dain.js",
        L"https://frontera-host.invalid//main.js", L"https://frontera-host.invalid/Main.js",
        L"https://frontera-host.invalid/favicon.ico", L"file:///main.js"
    }) {
        require(!ui_asset_for_request(alias, L"GET"), "noncanonical or outside URL is denied");
    }
    for (const auto* method : {L"HEAD", L"POST", L"get", L""}) {
        require(!ui_asset_for_request(script, method), "only uppercase GET is accepted");
    }
}

struct ResourceLanguages {
    unsigned count = 0;
    WORD language = 0;
};

BOOL CALLBACK count_language(HMODULE, LPCWSTR, LPCWSTR, WORD language, LONG_PTR context) {
    auto& result = *reinterpret_cast<ResourceLanguages*>(context);
    ++result.count;
    result.language = language;
    return TRUE;
}

void test_availability(const fs::path& helper, bool expected) {
    // Map the built image as data without starting the helper or resolving its imports.
    require(helper.is_absolute(), "test the actual helper at its absolute build path");
    const auto image = LoadLibraryExW(helper.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    require(image != nullptr, "map helper for resource inspection");
    constexpr std::string_view marker = "FRONTERA-AVAILABLE-1";
    const auto name = MAKEINTRESOURCEW(204);
    ResourceLanguages languages;
    const bool found = EnumResourceLanguagesW(image, RT_RCDATA, name, count_language, reinterpret_cast<LONG_PTR>(&languages)) != FALSE;
    const auto enumeration_error = found ? ERROR_SUCCESS : GetLastError();
    const auto resource = FindResourceW(image, name, RT_RCDATA);
    bool exact = false;
    if (resource && SizeofResource(image, resource) == marker.size()) {
        const auto bytes = static_cast<const char*>(LockResource(LoadResource(image, resource)));
        exact = bytes && std::string_view(bytes, marker.size()) == marker;
    }
    FreeLibrary(image);
    if (expected) {
        require(found && languages.count == 1 && languages.language == 0, "availability has one language-neutral RCDATA entry");
        require(exact, "availability is exactly 20 ASCII bytes without a terminator");
    } else {
        require(!found && !resource && languages.count == 0 &&
                (enumeration_error == ERROR_RESOURCE_TYPE_NOT_FOUND || enumeration_error == ERROR_RESOURCE_NAME_NOT_FOUND ||
                 enumeration_error == ERROR_RESOURCE_DATA_NOT_FOUND), "helper without managed pins has no availability resource");
    }
}

class Workspace {
public:
    explicit Workspace(fs::path path) : path_(std::move(path)) {
        require(path_.is_absolute() && fs::create_directory(path_), "new absolute test directory");
    }
    ~Workspace() {
        std::error_code ignored;
        for (const auto* name : sidecars) fs::remove(path_ / name, ignored);
        fs::remove(path_ / L"main.before", ignored);
        fs::remove(path_ / L"MAIN.JS", ignored);
        fs::remove(path_, ignored);
    }
private:
    fs::path path_;
};

void test_sidecars(const fs::path& ui, const fs::path& scratch) {
    require(bundled_ui_matches(ui), "unchanged package matches the EXE image");
    Workspace disposable(scratch);
    for (const auto* name : sidecars) fs::copy_file(ui / name, scratch / name);
    require(bundled_ui_matches(scratch), "unchanged independent copy matches");
    require(!bundled_ui_matches(scratch / L"."), "noncanonical directory alias is denied");

    const auto main = scratch / L"main.js";
    const auto backup = scratch / L"main.before";
    const auto asset = ui_asset_for_request(script, L"GET");
    const auto pinned = embedded_ui_asset(*asset);
    require(!pinned.empty(), "script is inside the linked image");
    const auto first = pinned.front();
    {
        std::fstream file(main, std::ios::in | std::ios::out | std::ios::binary);
        file.put(static_cast<char>(first ^ 1));
        require(file.good(), "write a same-size synthetic mutation");
    }
    require(!bundled_ui_matches(scratch), "same-size mutation is denied");
    require(embedded_ui_asset(*asset).data() == pinned.data() && pinned.front() == first, "file mutation cannot change the embedded source");
    fs::remove(main);
    require(!bundled_ui_matches(scratch), "missing sidecar is denied");
    {
        std::ofstream empty(main, std::ios::binary);
        require(empty.good(), "create empty synthetic sidecar");
    }
    require(!bundled_ui_matches(scratch), "empty sidecar is denied");
    fs::resize_file(main, ui_asset_limit + 1);
    require(!bundled_ui_matches(scratch), "oversized sidecar is denied");
    fs::remove(main);
    fs::copy_file(ui / L"main.js", backup);

    require(CreateHardLinkW(main.c_str(), backup.c_str(), nullptr) != FALSE, "create synthetic hard link");
    require(!bundled_ui_matches(scratch), "byte-identical hard link is denied");
    fs::remove(main);
    if (CreateSymbolicLinkW(main.c_str(), backup.c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        require(!bundled_ui_matches(scratch), "byte-identical symbolic link is denied");
        fs::remove(main);
    } else {
        const auto error = GetLastError();
        require(error == ERROR_PRIVILEGE_NOT_HELD || error == ERROR_NOT_SUPPORTED,
                "symbolic link test otherwise requires the local privilege");
    }

    const auto upper = scratch / L"MAIN.JS";
    fs::rename(backup, upper);
    require(!bundled_ui_matches(scratch), "alternate sidecar name is denied");
    fs::rename(upper, backup);
    fs::rename(backup, main);
    require(bundled_ui_matches(scratch), "restored package matches again");
}

} // namespace

int wmain(int count, wchar_t** args) {
    try {
        request_names();
        if (count == 4 && std::wstring_view(args[1]) == L"--availability") {
            const std::wstring_view expected(args[3]);
            require(expected == L"present" || expected == L"absent", "expected availability is explicit");
            test_availability(args[2], expected == L"present");
        } else if ((count == 2 || count == 3) && std::wstring_view(args[1]) == L"--unbound") {
            for (const auto* uri : {index, script, stylesheet}) {
                require(embedded_ui_asset(*ui_asset_for_request(uri, L"GET")).empty(), "compile-only executable has no bundled UI");
            }
            if (count == 3) require(!bundled_ui_matches(args[2]), "compile-only cannot use valid package sidecars");
        } else if (count == 3 && std::wstring_view(args[1]) == L"--reject") {
            require(!bundled_ui_matches(args[2]), "aliased UI directory is denied");
        } else if (count == 3) {
            test_sidecars(args[1], args[2]);
        } else {
            return 1;
        }
    } catch (const std::exception& error) {
        std::fprintf(stderr, "Frontera UI test failed: %s\n", error.what());
        return 1;
    }
    std::printf("Frontera UI integrity: %u checks passed.\n", checks);
    return 0;
}
