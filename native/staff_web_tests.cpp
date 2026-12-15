#include "staff_web_resources.hpp"
#include "staff_web_identity.hpp"

#include <wrl.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace frontera::staff_web;
namespace wire = frontera::tunnel_web;

constexpr auto viewer = "https://viewer.frontera-offline-qualification.com:9443";
constexpr auto socket = "wss://host.frontera-offline-qualification.com";
constexpr auto run = "11111111111111111111111111111111";
constexpr auto attempt = "22222222222222222222222222222222";
constexpr auto sid = "BAAAAAAAAAAAAAAAAAAAAA";
constexpr auto key1 = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
constexpr auto key2 = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
constexpr auto key3 = "DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

unsigned checked = 0;

class IdentityProbe final : public Microsoft::WRL::RuntimeClass<Microsoft::WRL::RuntimeClassFlags<Microsoft::WRL::ClassicCom>,
                                                                IPersist, ISequentialStream> {
public:
    HRESULT STDMETHODCALLTYPE GetClassID(CLSID*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Read(void*, ULONG, ULONG*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Write(const void*, ULONG, ULONG*) override { return E_NOTIMPL; }
};

void check(bool condition, const char* description) {
    if (!condition) {
        std::fprintf(stderr, "Staff host policy failed: %s (%lu)\n", description, GetLastError());
        std::exit(1);
    }
    ++checked;
}

std::string manifest(std::string_view display = viewer, std::string_view wss = socket) {
    return "FRONTERA-STAFF-HOST-1\nviewer=" + std::string(display) + "\nsocket=" + std::string(wss) +
        "\nbytes=1048576\nsha256=" + std::string(64, 'a') + "\nwasm=0\n";
}

std::string replace(std::string source, std::string_view from, std::string_view to) {
    const auto position = source.find(from);
    if (position == source.npos) std::exit(2);
    source.replace(position, from.size(), to);
    return source;
}

void policy() {
    const auto package = parse_manifest(manifest());
    check(package && package->bytes == maximum_script && package->digest.front() == 0xaa && !package->wasm, "canonical package");
    const auto parsed_wasm = parse_manifest(replace(manifest(), "wasm=0", "wasm=1"));
    check(parsed_wasm && parsed_wasm->wasm, "explicit WebAssembly flag");
    for (const auto address : {"https://localhost", "https://127.0.0.1:9443", "https://[::1]:9443", "https://5.6.7.8",
        "https://alias.example.com", "https://alias.home.arpa", "https://alias.frontera.test", "https://alias.frontera.internal",
        "https://Viewer.qualify.com", "https://viewer.qualify.com.", "https://owner@viewer.qualify.com", "https://viewer.qualify.com/",
        "https://viewer.qualify.com?x", "https://viewer.qualify.com#x", "https://viewer.qualify.com:443",
        "https://viewer.qualify.com:00081", "https://viewer.qualify.com:65536", "https://xn--viewer.qualify.com",
        "https://%61.viewer.qualify.com", "https://viewer.qualify.com\\", "http://viewer.qualify.com"})
        check(!parse_manifest(manifest(address)), address);
    check(!parse_manifest(manifest("https://host.frontera-offline-qualification.com:9443", socket)), "distinct host even if ports differ");
    for (const auto name : {"device.localdomain", "device.intranet", "device.loopback", "device.mail", "device.private",
                            "localtest.me", "lvh.me", "nip.io", "sslip.io", "traefik.me", "vcap.me", "xip.io"}) {
        check(!parse_manifest(manifest(std::string("https://") + name)), name);
        check(!parse_manifest(manifest(viewer, std::string("wss://edge.") + name + ":9443")), name);
    }
    check(parse_manifest(manifest("https://notnip.io", "wss://nip.io.frontera-offline-qualification.com")).has_value(),
          "alias exclusions apply at DNS domain boundaries");
    check(!parse_manifest(replace(manifest(), "bytes=1048576", "bytes=1048577")), "size limit");
    check(!parse_manifest(replace(manifest(), "bytes=1048576", "bytes=001")), "canonical size");
    check(!parse_manifest(replace(manifest(), "sha256=a", "sha256=A")), "lowercase digest");
    check(!parse_manifest(manifest() + "\n"), "trailing data");
    check(!parse_manifest(replace(manifest(), "wasm=0", "wasm=0\nwasm=1")), "duplicate field");

    const auto prepare = std::string("H2 PREPARE ") + run + " " + socket;
    check(decode(prepare, Sender::native, *package).has_value(), "production prepare");
    check(!wire::decode(prepare, Sender::native), "fixture parser refuses public WSS");
    check(!decode(std::string("H2 PREPARE ") + run + " wss://127.0.0.1:9443", Sender::native, *package), "production refuses fixture");
    check(!decode(prepare + ":443", Sender::native, *package), "exact socket pin");
    const auto begin = std::string("H2 BEGIN ") + run + " HOST " + attempt + " " + sid + " " + key1 + " " + key2 +
        " 1000000 " + viewer + " " + socket + " " + key1 + " " + key3;
    check(decode(begin, Sender::native, *package).has_value(), "both pinned begin origins");
    check(!decode(replace(begin, viewer, "https://viewer.frontera-offline-qualification.com"), Sender::native, *package), "exact viewer port");
    check(!decode(begin, Sender::web, *package), "native commands rejected on ingress");

    const Package doc{*package, {}, "sha256-fixture-digest"};
    const auto html = host_html(doc);
    check(html.find("name=\"frontera-viewer-origin\"") != html.npos && html.find("name=\"frontera-host-socket\"") != html.npos &&
        html.find("integrity=\"sha256-fixture-digest\"") != html.npos, "origin metadata and script integrity");
    const auto headers = host_headers(doc);
    const auto socket_wide = std::wstring(socket, socket + std::strlen(socket));
    check(headers.find(L"connect-src " + socket_wide + L"/frontera/v2/control " + socket_wide + L"/frontera/v2/media;") != headers.npos &&
          headers.find(L"wasm-unsafe-eval") == headers.npos && headers.find(L"default-src 'none'") != headers.npos &&
          headers.find(L"worker-src 'none'") != headers.npos && headers.find(L"wss://*") == headers.npos, "default CSP exact socket paths");
    check(host_headers(Package{*parsed_wasm, {}, "sha256-fixture-digest"}).find(L"'wasm-unsafe-eval'") != headers.npos,
          "WebAssembly CSP appears only when explicitly requested");
}

void identity() {
    const auto object = Microsoft::WRL::Make<IdentityProbe>();
    const auto other = Microsoft::WRL::Make<IdentityProbe>();
    Microsoft::WRL::ComPtr<IPersist> persist;
    Microsoft::WRL::ComPtr<ISequentialStream> stream, other_stream;
    check(object && other && SUCCEEDED(object.As(&persist)) && SUCCEEDED(object.As(&stream)) &&
          SUCCEEDED(other.As(&other_stream)), "distinct COM projections obtained");
    check(static_cast<IUnknown*>(persist.Get()) != static_cast<IUnknown*>(stream.Get()) &&
          same_com_identity(persist.Get(), stream.Get()), "distinct projections have the same canonical COM identity");
    check(!same_com_identity(persist.Get(), other_stream.Get()) && !same_com_identity(nullptr, stream.Get()),
          "different COM objects and unknown senders rejected");
}

void buffers() {
    check(rgba_bytes(1920, 1080) == 8'294'400 && rgba_bytes(23, 17) == 1'564 && rgba_bytes(1, 1) == 4, "variable exact RGBA sizes");
    check(!rgba_bytes(1921, 1080) && !rgba_bytes(1920, 1081) && !rgba_bytes(0, 2) && !rgba_bytes(12, -2), "size limits");
    FrameSlot slot;
    check(slot.drained() && slot.stage(1) && !slot.drained(), "single staged frame");
    check(!slot.stage(2) && !slot.release(1), "cannot replace staged frame or release before post");
    check(slot.issue() && !slot.release(2) && !slot.close_released(), "match issued frame");
    check(slot.release(1) && !slot.close_released(), "reentrant release waits for COM return");
    slot.returned(true);
    check(slot.close_released() && slot.drained(), "explicit release and drain");
    check(!slot.release(1) && !slot.stage(1) && slot.stage(2), "duplicates and stale frames rejected");
    slot.abort_stage();
    check(slot.drained() && slot.stage(3) && slot.issue(), "unposted buffer can abort");
    slot.returned(false);
    check(!slot.drained() && !slot.stage(4), "unknown post holds slot and forbids drain");
    check(slot.release(3) && slot.close_released() && !slot.drained() && !slot.stage(4), "uncertain post remains terminal after late release");
}

void embedded(const wchar_t* binary, bool present) {
    const auto module = LoadLibraryExW(binary, nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    check(module != nullptr, "PE mapped as data only");
    const auto package = read_package(module);
    check(package.has_value() == present, "expected package resources");
    if (present) {
        check(package->javascript.size() == package->manifest.bytes && package->integrity.starts_with("sha256-"), "exact verified PE bundle");
    } else {
        check(!FindResourceW(module, MAKEINTRESOURCEW(manifest_resource), RT_RCDATA) &&
              !FindResourceW(module, MAKEINTRESOURCEW(script_resource), RT_RCDATA), "unpinned PE has neither host resource");
    }
    FreeLibrary(module);
}

void profile() {
    PrivateProfile profile;
    check(profile.create(), "private profile created for current user");
    const auto parent = profile.path();
    const auto child = parent / L"Default";
    const bool made_child = CreateDirectoryW(child.c_str(), nullptr) != FALSE;
    const bool recognized = profile.contains(child) && !profile.contains(parent) && !profile.contains(parent.parent_path());
    const auto file = child / L"profile-test";
    const auto opened = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool made_file = opened != INVALID_HANDLE_VALUE && CloseHandle(opened);
    const bool removed = profile.remove();
    check(made_child && recognized && made_file && removed && GetFileAttributesW(parent.c_str()) == INVALID_FILE_ATTRIBUTES,
          "only the guarded owned directory and browser descendants were removed");
}

} // namespace

int wmain(int argc, const wchar_t* const* argv) {
    check(argc == 3 && (std::wstring_view(argv[2]) == L"present" || std::wstring_view(argv[2]) == L"absent"), "test arguments");
    policy();
    identity();
    buffers();
    embedded(argv[1], std::wstring_view(argv[2]) == L"present");
    profile();
    std::printf("Frontera staff web surface: %u offline checks passed.\n", checked);
}
