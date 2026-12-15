#include "foreground_trust.hpp"

#include <ShlObj.h>
#include <Softpub.h>
#include <Wincrypt.h>
#include <Wintrust.h>

#include <array>
#include <cwchar>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>

namespace frontera::foreground {
namespace {

using Fingerprint = std::array<BYTE, 32>;

bool same_path(const wchar_t* left, const wchar_t* right) {
    return CompareStringOrdinal(left, -1, right, -1, TRUE) == CSTR_EQUAL;
}

bool protected_path(const std::filesystem::path& path) {
    auto current = path;
    for (;;) {
        const auto attributes = GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        if (current == current.root_path()) return true;
        current = current.parent_path();
    }
}

std::optional<Fingerprint> publisher(const std::filesystem::path& expected) {
    if (!protected_path(expected)) return std::nullopt;

    const auto handle = CreateFileW(expected.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return std::nullopt;
    const std::unique_ptr<void, decltype(&CloseHandle)> file(handle, CloseHandle);

    std::array<wchar_t, 32768> resolved{};
    const auto length = GetFinalPathNameByHandleW(file.get(), resolved.data(), static_cast<DWORD>(resolved.size()),
                                                 FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    constexpr std::wstring_view prefix = L"\\\\?\\";
    if (!length || length >= resolved.size() || !std::wstring_view(resolved.data(), length).starts_with(prefix)
        || !same_path(resolved.data() + prefix.size(), expected.c_str())) return std::nullopt;

    WINTRUST_FILE_INFO signed_file{};
    signed_file.cbStruct = sizeof(signed_file);
    signed_file.pcwszFilePath = expected.c_str();
    signed_file.hFile = file.get();

    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &signed_file;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const auto no_window = reinterpret_cast<HWND>(INVALID_HANDLE_VALUE);
    std::optional<Fingerprint> verified;
    if (WinVerifyTrust(no_window, &action, &trust) == ERROR_SUCCESS && trust.hWVTStateData) {
        const auto provider = WTHelperProvDataFromStateData(trust.hWVTStateData);
        const auto signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
        const auto leaf = signer && signer->dwError == ERROR_SUCCESS ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
        if (leaf && leaf->pCert) {
            wchar_t name[80]{};
            constexpr auto expected_name = L"8 West Ventures, LLC";
            Fingerprint hash{};
            auto hash_bytes = static_cast<DWORD>(hash.size());
            if (CertGetNameStringW(leaf->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, ARRAYSIZE(name)) ==
                    wcslen(expected_name) + 1 && wcscmp(name, expected_name) == 0
                && CertGetCertificateContextProperty(leaf->pCert, CERT_SHA256_HASH_PROP_ID, hash.data(), &hash_bytes)
                && hash_bytes == hash.size()) {
                verified = hash;
            }
        }
    }
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(no_window, &action, &trust);
    return verified;
}

bool running_service(SC_HANDLE service, DWORD process) {
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes = 0;
    return QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status), &bytes)
        && status.dwServiceType == SERVICE_WIN32_OWN_PROCESS && status.dwCurrentState == SERVICE_RUNNING
        && status.dwProcessId == process;
}

bool expected_service(SC_HANDLE service, DWORD process, const std::wstring& command) {
    if (!running_service(service, process)) return false;
    alignas(QUERY_SERVICE_CONFIGW) std::array<BYTE, 8192> config_buffer{};
    auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config_buffer.data());
    DWORD bytes = 0;
    return QueryServiceConfigW(service, config, static_cast<DWORD>(config_buffer.size()), &bytes)
        && config->dwServiceType == SERVICE_WIN32_OWN_PROCESS && config->lpServiceStartName && config->lpBinaryPathName
        && same_path(config->lpServiceStartName, L"LocalSystem")
        && same_path(config->lpBinaryPathName, command.c_str()) && running_service(service, process);
}

std::optional<std::filesystem::path> agent_installation() {
    PWSTR path = nullptr;
    const auto result = SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, KF_FLAG_DONT_VERIFY, nullptr, &path);
    const std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> program_files(path, CoTaskMemFree);
    if (FAILED(result) || !program_files) return std::nullopt;
    return std::filesystem::path(program_files.get()) / L"8 West IT" / L"Agent";
}

bool running_helper(const std::filesystem::path& host) {
    wchar_t image[32768]{};
    const auto size = GetModuleFileNameW(nullptr, image, ARRAYSIZE(image));
    return size && size < ARRAYSIZE(image) && same_path(image, host.c_str());
}

} // namespace

bool installed_helper() {
    try {
        const auto installation = agent_installation();
        if (!installation) return false;
        const auto host = *installation / L"Frontera" / L"Frontera.exe";
        return running_helper(host) && protected_path(host);
    } catch (...) {
        return false;
    }
}

bool verify_service(const PipePeer& peer) {
    if (!peer.process || peer.session != 0) return false;
    const auto installation = agent_installation();
    if (!installation) return false;
    const auto agent = *installation / L"EightWestAgent.exe";
    const auto host = *installation / L"Frontera" / L"Frontera.exe";
    if (!running_helper(host)) return false;

    const std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, decltype(&CloseServiceHandle)> manager(
        OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT), CloseServiceHandle);
    if (!manager) return false;
    const std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, decltype(&CloseServiceHandle)> service(
        OpenServiceW(manager.get(), L"EightWestAgent", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG),
        CloseServiceHandle);
    const std::wstring command = L"\"" + agent.native() + L"\"";
    if (!service || !expected_service(service.get(), peer.process, command)) return false;

    const auto host_signer = publisher(host);
    const auto agent_signer = host_signer ? publisher(agent) : std::nullopt;
    return agent_signer && *agent_signer == *host_signer && expected_service(service.get(), peer.process, command);
}

} // namespace frontera::foreground
