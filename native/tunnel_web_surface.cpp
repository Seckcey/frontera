#include "tunnel_web_surface.hpp"
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
#include "tunnel_integrated_protocol.hpp"
#else
#include "tunnel_smoke_bundle.hpp"
#endif

#include <Shlwapi.h>
#include <WebView2.h>
#include <WebView2EnvironmentOptions.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wrl.h>

#include <array>
#include <cstdio>
#include <deque>
#include <span>
#include <utility>

namespace frontera::tunnel_smoke {
namespace {

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;
using Microsoft::WRL::Make;
using tunnel_web::Kind;
using tunnel_web::PixelPost;

constexpr std::wstring_view page = L"https://frontera-host.invalid/staff-tunnel-host.html";
constexpr std::wstring_view script = L"https://frontera-host.invalid/staff-tunnel-host.js";
constexpr std::wstring_view no_cache = L"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
constexpr WORD script_resource = 4721;
constexpr std::string_view script_hash = "sha256-Clwwgzv8Go/RoTJGn1x5gTf2WEZkoVU7n7N7wGpaoqU=";
constexpr DWORD script_size = 586572;
constexpr std::array<UCHAR, 32> script_digest{
    0x0a, 0x5c, 0x30, 0x83, 0x3b, 0xfc, 0x1a, 0x8f, 0xd1, 0xa1, 0x32, 0x46, 0x9f, 0x5c, 0x79, 0x81,
    0x37, 0xf6, 0x58, 0x46, 0x64, 0xa1, 0x55, 0x3b, 0x9f, 0xb3, 0x7b, 0xc0, 0x6a, 0x5a, 0xa2, 0xa5};
#else
constexpr WORD script_resource = FRONTERA_TUNNEL_HOST_JS;
constexpr std::string_view script_hash = "sha256-6AgzLnFg66So4xhBZobF2RmcgBI4bCTRakQnMUEeS48=";
constexpr DWORD script_size = 584967;
constexpr std::array<UCHAR, 32> script_digest{
    0xe8, 0x08, 0x33, 0x2e, 0x71, 0x60, 0xeb, 0xa4, 0xa8, 0xe3, 0x18, 0x41, 0x66, 0x86, 0xc5, 0xd9,
    0x19, 0x9c, 0x80, 0x12, 0x38, 0x6c, 0x24, 0xd1, 0x6a, 0x44, 0x27, 0x31, 0x41, 0x1e, 0x4b, 0x8f};
#endif

struct OutString {
    wchar_t* value = nullptr;
    ~OutString() { CoTaskMemFree(value); }
    std::wstring_view view() const { return value ? std::wstring_view(value) : std::wstring_view{}; }
};

class SurfaceBuffer final : public tunnel_web::SyntheticBuffer {
public:
    SurfaceBuffer(const void* owner, ComPtr<ICoreWebView2SharedBuffer> buffer) : owner_(owner), buffer_(std::move(buffer)) {}

    std::span<std::uint8_t> writable_bytes() override {
        UINT64 size = 0;
        BYTE* data = nullptr;
        const auto buffer = buffer_;
        if (!buffer || FAILED(buffer->get_Size(&size)) || size != tunnel_web::synthetic_bytes ||
            FAILED(buffer->get_Buffer(&data)) || !data || !buffer_) return {};
        return {data, tunnel_web::synthetic_bytes};
    }

    bool close() override {
        auto buffer = std::move(buffer_);
        const bool closed = buffer && SUCCEEDED(buffer->Close());
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        if (closed && trace_) {
            ++trace_->closes;
            trace_->closed_frame = frame_;
        }
#endif
        return closed;
    }

#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    void track(TunnelWebSurface::FixtureTrace& trace, tunnel_web::Time frame) { trace_ = &trace; frame_ = frame; }
#endif

    ComPtr<ICoreWebView2SharedBuffer> for_post(const void* owner) const {
        return owner == owner_ ? buffer_ : ComPtr<ICoreWebView2SharedBuffer>{};
    }

private:
    const void* owner_;
    ComPtr<ICoreWebView2SharedBuffer> buffer_;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    TunnelWebSurface::FixtureTrace* trace_ = nullptr;
    tunnel_web::Time frame_ = 0;
#endif
};

enum class SpkiComparison { unavailable, equal, mismatch };
constexpr std::array spki_result_name{"unavailable", "equal", "mismatch"};

SpkiComparison compare_certificate(ICoreWebView2Certificate* certificate, const TunnelWebSurface::Spki& pin) {
    OutString pem;
    if (!certificate || FAILED(certificate->ToPemEncoding(&pem.value)) || !pem.value) return SpkiComparison::unavailable;
    const auto length = wcsnlen_s(pem.value, 8'192);
    if (!length || length == 8'192) return SpkiComparison::unavailable;
    std::array<BYTE, 4'096> der{};
    DWORD der_size = static_cast<DWORD>(der.size());
    if (!CryptStringToBinaryW(pem.value, static_cast<DWORD>(length), CRYPT_STRING_BASE64HEADER | CRYPT_STRING_STRICT,
            der.data(), &der_size, nullptr, nullptr)) return SpkiComparison::unavailable;
    const auto context = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), der_size);
    if (!context) return SpkiComparison::unavailable;
    BYTE* spki = nullptr;
    DWORD spki_size = 0;
    const bool encoded = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, &context->pCertInfo->SubjectPublicKeyInfo,
        CRYPT_ENCODE_ALLOC_FLAG, nullptr, &spki, &spki_size) != FALSE;
    CertFreeCertificateContext(context);
    TunnelWebSurface::Spki digest{};
    const bool hashed = encoded && spki && spki_size &&
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, spki, spki_size, digest.data(),
            static_cast<ULONG>(digest.size())) >= 0;
    if (spki) LocalFree(spki);
    if (!hashed) return SpkiComparison::unavailable;
    return digest == pin ? SpkiComparison::equal : SpkiComparison::mismatch;
}

std::span<const BYTE> verified_bundle() {
    const auto module = GetModuleHandleW(nullptr);
    const auto info = FindResourceW(module, MAKEINTRESOURCEW(script_resource), RT_RCDATA);
    if (!info || SizeofResource(module, info) != script_size) return {};
    const auto bytes = static_cast<const BYTE*>(LockResource(LoadResource(module, info)));
    if (!bytes) return {};
    std::array<UCHAR, script_digest.size()> digest{};
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<BYTE*>(bytes), script_size,
            digest.data(), static_cast<ULONG>(digest.size())) < 0 || digest != script_digest) return {};
    return {bytes, script_size};
}

bool no_runtime_overrides() {
    const auto variables = GetEnvironmentStringsW();
    if (!variables) return false;
    constexpr std::wstring_view prefix = L"WEBVIEW2_";
    bool clean = true;
    for (auto item = variables; *item; item += wcslen(item) + 1) {
        if (wcslen(item) >= prefix.size() && CompareStringOrdinal(item, static_cast<int>(prefix.size()), prefix.data(),
                static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL) {
            clean = false;
            break;
        }
    }
    FreeEnvironmentStringsW(variables);
    if (!clean) return false;
    constexpr auto policies = L"SOFTWARE\\Policies\\Microsoft\\Edge\\WebView2";
    for (const auto hive : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        for (const auto view : {KEY_WOW64_32KEY, KEY_WOW64_64KEY}) {
            HKEY key{};
            const auto status = RegOpenKeyExW(hive, policies, 0, KEY_READ | view, &key);
            if (status == ERROR_SUCCESS) RegCloseKey(key);
            if (status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND) return false;
        }
    }
    return true;
}

std::optional<std::string> unquote(const wchar_t* json) {
    if (!json) return {};
    const auto length = wcsnlen_s(json, tunnel_web::maximum_message + 3);
    if (length < 3 || length > tunnel_web::maximum_message + 2 || json[0] != L'"' || json[length - 1] != L'"') return {};
    std::string wire;
    wire.reserve(length - 2);
    for (std::size_t index = 1; index < length - 1; ++index) {
        const auto character = json[index];
        if (character < L' ' || character > L'~' || character == L'"' || character == L'\\') return {};
        wire.push_back(static_cast<char>(character));
    }
    return wire;
}

} // namespace

class TunnelWebSurface::State : public std::enable_shared_from_this<State> {
public:
    State(HWND viewport, std::uint64_t generation, std::string socket, std::optional<TunnelWebSurface::Spki> pin)
        : viewport_(viewport), generation_(generation), socket_(std::move(socket)), pin_(pin),
          control_(std::wstring(socket_.begin(), socket_.end()) + L"/frontera/v2/control"),
          media_(std::wstring(socket_.begin(), socket_.end()) + L"/frontera/v2/media") {}

    bool start() {
        bundle_ = verified_bundle();
        if (!viewport_ || !generation_ || !tunnel_web::loopback(socket_, "wss://") || bundle_.empty() || !no_runtime_overrides()) {
            fail("bundle, pinned startup configuration or WebView2 overrides");
            return false;
        }
        if (!profile_.create()) {
            fail("private profile directory");
            return false;
        }
        auto options = Make<CoreWebView2EnvironmentOptions>();
        if (!options || FAILED(options->put_ExclusiveUserDataFolderAccess(TRUE)) ||
            FAILED(options->put_AreBrowserExtensionsEnabled(FALSE)) ||
            FAILED(options->put_AllowSingleSignOnUsingOSPrimaryAccount(FALSE))) {
            fail("exclusive environment options");
            return false;
        }
        environment_pending_ = true;
        const auto completed = Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
            [weak = weak_from_this()](HRESULT result, ICoreWebView2Environment* environment) -> HRESULT {
                if (const auto self = weak.lock()) self->environment_completed(result, environment);
                return S_OK;
            });
        if (SUCCEEDED(CreateCoreWebView2EnvironmentWithOptions(nullptr, profile_.path().c_str(), options.Get(), completed.Get()))) {
            return true;
        }
        environment_pending_ = false;
        fail("environment dispatch");
        return false;
    }

    std::optional<Page> current() const {
        const auto view = view_;
        OutString source;
        if (!open() || !navigation_id_ || FAILED(view->get_Source(&source.value)) || !open() || source.view() != page) return {};
        return Page{generation_, loaded_};
    }

    std::optional<std::string> take_message() {
        if (messages_.empty()) return {};
        auto result = std::move(messages_.front());
        messages_.pop_front();
        return result;
    }

    const char* failure() const { return failure_; }

    bool post(Kind kind, const std::function<std::string(Page)>& authorize) {
        const bool begin = kind == Kind::begin;
        if (kind != Kind::prepare && kind != Kind::stop && kind != Kind::drained && !(begin && pin_ && !handshake_posted_)) return false;
        const auto view = view_;
        const auto trusted = current();
        if (!trusted || !trusted->completed) return false;
        // Authorization performs only local checks. It is taken after the COM source check.
        const auto wire = authorize(*trusted);
        const auto parsed = tunnel_web::decode(wire, tunnel_web::Sender::native);
        if (!open() || !parsed || parsed->kind != kind) return false;
        const std::wstring text(wire.begin(), wire.end());
        if (begin) handshake_posted_ = true;
        if (kind == Kind::stop || kind == Kind::drained) handshake_posted_ = false;
        const bool posted = SUCCEEDED(view->PostWebMessageAsString(text.c_str()));
        if (begin && !posted) handshake_posted_ = false;
        return posted;
    }

    bool set_media_cleanup_handler(std::function<void(std::string_view)> handler) {
        if (!pin_ || closed_) return false;
        media_cleanup_ = std::move(handler);
        return true;
    }

#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    FixtureTrace fixture_trace() const { return fixture_trace_; }

    bool arm_fixture_fault(std::string_view run, std::string_view nonce, std::string_view mode) {
        const auto view = view_;
        const auto trusted = current();
        if (!pin_ || !view || !trusted || !trusted->completed || !handshake_posted_ || fixture_armed_ ||
            !tunnel_integrated::n2::nonce_valid(run) || !tunnel_integrated::n2::nonce_valid(nonce) || run == nonce ||
            (mode != "encode" && mode != "release")) return false;
        const auto wire = "F3 ARM " + std::string(run) + " " + std::string(nonce) + " " + std::string(mode);
        fixture_armed_ = true;
        return SUCCEEDED(view->PostWebMessageAsString(std::wstring(wire.begin(), wire.end()).c_str()));
    }
#endif

    std::unique_ptr<tunnel_web::SyntheticBuffer> allocate_synthetic_buffer() {
        const auto environment = environment_;
        const auto trusted = current();
        if (!pin_ || !trusted || !trusted->completed || !handshake_posted_ || !environment) return {};
        ComPtr<ICoreWebView2SharedBuffer> buffer;
        if (FAILED(environment->CreateSharedBuffer(tunnel_web::synthetic_bytes, &buffer)) || !buffer) return {};
        return std::make_unique<SurfaceBuffer>(this, std::move(buffer));
    }

    PixelPost post_synthetic_pixels(tunnel_web::SyntheticBuffer& target, const tunnel_web::AuthorizeMediaPost& authorize) {
        const auto view = view_;
        const auto trusted = current();
        const auto wrapped = dynamic_cast<SurfaceBuffer*>(&target);
        const auto buffer = wrapped ? wrapped->for_post(this) : ComPtr<ICoreWebView2SharedBuffer>{};
        if (!pin_ || !view || !trusted || !trusted->completed || !handshake_posted_ || !buffer) return PixelPost::not_posted;
        const auto wire = authorize();
        const auto parsed = tunnel_web::decode(wire, tunnel_web::Sender::native);
        if (!parsed || parsed->kind != Kind::pixels || parsed->numbers[2] != tunnel_web::synthetic_width ||
            parsed->numbers[3] != tunnel_web::synthetic_height || !open() || !handshake_posted_) return PixelPost::not_posted;
        // Canonical H2 PIXELS contains only fixed ASCII tokens, decimal numbers and the hex run.
        auto json = std::wstring(1, L'"');
        json.append(wire.begin(), wire.end()).push_back(L'"');
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        wrapped->track(fixture_trace_, parsed->numbers[1]);
#endif
        const bool posted = SUCCEEDED(view->PostSharedBufferToScript(buffer.Get(), COREWEBVIEW2_SHARED_BUFFER_ACCESS_READ_ONLY, json.c_str()));
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        if (posted) {
            ++fixture_trace_.posts;
            fixture_trace_.posted_frame = parsed->numbers[1];
        }
#endif
        return posted ? PixelPost::posted : PixelPost::unknown;
    }

    bool shutdown() {
        if (closed_) return removed_;
        closed_ = true;
        media_cleanup_ = {};
        if (controller_) controller_->Close();
        view_.Reset();
        controller_.Reset();
        const auto settled = [this] {
            return !environment_pending_ && !controller_pending_ && (!controller_requested_ ||
                (browser_pid_ != 0 && exited_pid_ == browser_pid_ && browser_ &&
                    WaitForSingleObject(browser_.get(), 0) == WAIT_OBJECT_0));
        };
        constexpr ULONGLONG cleanup_ms = 10'000;
        const auto until = GetTickCount64() + cleanup_ms;
        while (!settled() && GetTickCount64() < until) {
            if (MsgWaitForMultipleObjectsEx(0, nullptr, 25, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_FAILED) break;
            MSG message{};
            while (GetTickCount64() < until && PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
                DispatchMessageW(&message);
            }
        }
        const bool safe_to_remove = settled();
        if (watching_) environment_->remove_BrowserProcessExited(exit_token_);
        environment_.Reset();
        removed_ = safe_to_remove && profile_.remove();
        if (removed_ && controller_requested_) std::puts("Matching WebView2 browser process exited.");
        if (!removed_ && !profile_.path().empty()) {
            const auto name = profile_.path().filename().string();
            std::fprintf(stderr, "Retained isolated profile under the temporary directory: %s\n", name.c_str());
        }
        return removed_;
    }

private:
    bool open() const { return !closed_ && !failure_ && view_ && controller_; }

    void fail(const char* stage) {
        if (!closed_ && !failure_) failure_ = stage;
    }

    void environment_completed(HRESULT result, ICoreWebView2Environment* environment) {
        environment_pending_ = false;
        if (closed_) return;
        ComPtr<ICoreWebView2Environment10> controller_factory;
        ComPtr<ICoreWebView2ControllerOptions> options;
        OutString folder, runtime;
        if (FAILED(result) || !environment || FAILED(environment->QueryInterface(IID_PPV_ARGS(&environment_))) ||
            FAILED(environment_->get_UserDataFolder(&folder.value)) || folder.view() != profile_.path().native() ||
            FAILED(environment_->get_BrowserVersionString(&runtime.value)) || runtime.view().empty() ||
            FAILED(environment_.As(&controller_factory)) || FAILED(controller_factory->CreateCoreWebView2ControllerOptions(&options)) ||
            FAILED(options->put_IsInPrivateModeEnabled(TRUE))) {
            fail("verified profile and InPrivate controller options");
            return;
        }
        std::printf("WebView2 runtime %ls, verified isolated data folder.\n", runtime.value);
        const auto exited = Callback<ICoreWebView2BrowserProcessExitedEventHandler>(
            [weak = weak_from_this()](ICoreWebView2Environment*, ICoreWebView2BrowserProcessExitedEventArgs* args) -> HRESULT {
                UINT32 pid = 0;
                if (const auto self = weak.lock(); self && SUCCEEDED(args->get_BrowserProcessId(&pid)) && pid &&
                    (!self->browser_pid_ || self->browser_pid_ == pid)) self->exited_pid_ = pid;
                return S_OK;
            });
        if (closed_) return;
        watching_ = SUCCEEDED(environment_->add_BrowserProcessExited(exited.Get(), &exit_token_));
        if (!watching_) {
            fail("browser-exit monitoring");
            return;
        }
        if (closed_) return;
        const auto completed = Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
            [weak = weak_from_this()](HRESULT status, ICoreWebView2Controller* controller) -> HRESULT {
                if (const auto self = weak.lock()) self->controller_completed(status, controller);
                else if (controller) controller->Close();
                return S_OK;
            });
        controller_requested_ = controller_pending_ = true;
        if (FAILED(controller_factory->CreateCoreWebView2ControllerWithOptions(viewport_, options.Get(), completed.Get()))) {
            controller_requested_ = controller_pending_ = false;
            fail("controller dispatch");
        }
    }

    void controller_completed(HRESULT result, ICoreWebView2Controller* controller) {
        controller_pending_ = false;
        ComPtr<ICoreWebView2> core;
        if (FAILED(result) || !controller || FAILED(controller->get_CoreWebView2(&core)) || !core ||
            FAILED(core->get_BrowserProcessId(&browser_pid_)) || !browser_pid_) {
            if (controller) controller->Close();
            fail("controller creation or browser identity");
            return;
        }
        browser_ = Handle(OpenProcess(SYNCHRONIZE, FALSE, browser_pid_));
        if (closed_) {
            controller->Close();
            return;
        }
        controller_ = controller;
        if (!browser_ || FAILED(core.As(&view_)) || !configure()) {
            fail("verified InPrivate view, restrictions or initial navigation");
        } else {
            std::puts("Verified WebView2 InPrivate profile and installed page restrictions.");
        }
    }

    bool configure() {
        ComPtr<ICoreWebView2Profile> base_profile;
        ComPtr<ICoreWebView2Profile9> profile;
        ComPtr<ICoreWebView2Settings> base_settings;
        ComPtr<ICoreWebView2Settings6> settings;
        ComPtr<ICoreWebView2Controller4> controller;
        const auto view = view_;
        BOOL private_mode = FALSE;
        OutString path;
        RECT bounds{};
        if (FAILED(view->get_Profile(&base_profile)) || !base_profile || FAILED(base_profile.As(&profile)) ||
            FAILED(profile->get_IsInPrivateModeEnabled(&private_mode)) || !private_mode ||
            FAILED(profile->get_ProfilePath(&path.value)) || !profile_.contains_profile(path.view()) ||
            FAILED(profile->put_AreWebViewScriptApisEnabledForServiceWorkers(FALSE)) ||
            FAILED(view->get_Settings(&base_settings)) || !base_settings || FAILED(base_settings.As(&settings)) ||
            FAILED(settings->put_AreHostObjectsAllowed(FALSE)) || FAILED(settings->put_IsWebMessageEnabled(TRUE)) ||
            FAILED(settings->put_AreDevToolsEnabled(FALSE)) || FAILED(settings->put_AreDefaultContextMenusEnabled(FALSE)) ||
            FAILED(settings->put_AreBrowserAcceleratorKeysEnabled(FALSE)) || FAILED(settings->put_AreDefaultScriptDialogsEnabled(FALSE)) ||
            FAILED(settings->put_IsBuiltInErrorPageEnabled(FALSE)) || FAILED(settings->put_IsPasswordAutosaveEnabled(FALSE)) ||
            FAILED(settings->put_IsGeneralAutofillEnabled(FALSE)) || FAILED(controller_.As(&controller)) ||
            FAILED(controller->put_AllowExternalDrop(FALSE)) || !GetClientRect(viewport_, &bounds) ||
            FAILED(controller->put_Bounds(bounds)) || FAILED(controller->put_IsVisible(TRUE)) || !open()) return false;
        return navigation_restrictions() && resource_restrictions() && feature_restrictions() &&
            (!pin_ || certificate_restrictions()) && open() &&
            SUCCEEDED(view->Navigate(page.data()));
    }

    bool navigation_restrictions() {
        EventRegistrationToken token{};
        const auto weak = weak_from_this();
        return SUCCEEDED(view_->add_NavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>(
            [weak](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
                const auto self = weak.lock();
                OutString target;
                BOOL redirected = FALSE;
                UINT64 id = 0;
                if (!self || !self->open() || self->navigation_id_ || FAILED(args->get_Uri(&target.value)) ||
                    FAILED(args->get_IsRedirected(&redirected)) || FAILED(args->get_NavigationId(&id)) ||
                    !id || redirected || target.view() != page || !self->open()) {
                    if (self) self->fail("unexpected top navigation");
                    return args->put_Cancel(TRUE);
                }
                self->navigation_id_ = id;
                return S_OK;
            }).Get(), &token)) &&
            SUCCEEDED(view_->add_NavigationCompleted(Callback<ICoreWebView2NavigationCompletedEventHandler>(
                [weak](ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs* args) -> HRESULT {
                    if (const auto self = weak.lock(); self && self->open()) {
                        UINT64 id = 0;
                        BOOL success = FALSE;
                        if (self->loaded_ || FAILED(args->get_NavigationId(&id)) || id != self->navigation_id_ ||
                            FAILED(args->get_IsSuccess(&success)) || !success || !self->script_served_ || !self->current()) {
                            self->fail("exact embedded navigation did not complete");
                        } else {
                            self->loaded_ = true;
                        }
                    }
                    return S_OK;
                }).Get(), &token)) &&
            SUCCEEDED(view_->add_SourceChanged(Callback<ICoreWebView2SourceChangedEventHandler>(
                [weak](ICoreWebView2*, ICoreWebView2SourceChangedEventArgs*) -> HRESULT {
                    if (const auto self = weak.lock(); self && self->loaded_ && !self->current()) self->fail("top source changed");
                    return S_OK;
                }).Get(), &token)) &&
            SUCCEEDED(view_->add_FrameNavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>(
                [](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT { return args->put_Cancel(TRUE); }
                ).Get(), &token)) &&
            SUCCEEDED(view_->add_WebMessageReceived(Callback<ICoreWebView2WebMessageReceivedEventHandler>(
                [weak](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                    if (const auto self = weak.lock()) self->receive(args);
                    return S_OK;
                }).Get(), &token));
    }

    bool resource_restrictions() {
        const auto destinations = pin_ ? control_ + L" " + media_ : std::wstring(L"'none'");
        const auto csp = std::wstring(no_cache) + L"Content-Type: text/html; charset=utf-8\r\n"
            L"Content-Security-Policy: default-src 'none'; script-src '" + std::wstring(script_hash.begin(), script_hash.end()) +
            L"' 'wasm-unsafe-eval'; connect-src " + destinations + L"; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n";
        const auto html_bytes = std::string("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"frontera-synthetic-socket-target\" content=\"") + socket_ +
            "\"><title>Frontera synthetic tunnel test</title><script defer src=\"/staff-tunnel-host.js\" integrity=\"" +
            std::string(script_hash) + "\"></script></head><body></body></html>";
        const auto html_stream = response_stream({reinterpret_cast<const BYTE*>(html_bytes.data()), html_bytes.size()});
        const auto js_stream = response_stream(bundle_);
        const auto js_headers = std::wstring(no_cache) + L"Content-Type: application/javascript; charset=utf-8\r\n";
        if (!html_stream || !js_stream || FAILED(environment_->CreateWebResourceResponse(html_stream.Get(), 200, L"OK", csp.c_str(), &html_)) ||
            FAILED(environment_->CreateWebResourceResponse(js_stream.Get(), 200, L"OK", js_headers.c_str(), &javascript_)) ||
            FAILED(environment_->CreateWebResourceResponse(nullptr, 403, L"Blocked", no_cache.data(), &blocked_)) ||
            !html_ || !javascript_ || !blocked_) return false;
        EventRegistrationToken token{};
        return SUCCEEDED(view_->AddWebResourceRequestedFilterWithRequestSourceKinds(L"*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
            COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL)) &&
            SUCCEEDED(view_->add_WebResourceRequested(Callback<ICoreWebView2WebResourceRequestedEventHandler>(
                [weak = weak_from_this(), blocked = blocked_](ICoreWebView2* view, ICoreWebView2WebResourceRequestedEventArgs* args) -> HRESULT {
                    const auto self = weak.lock();
                    const auto response = self ? self->response(args) : std::optional(blocked);
                    if (!response.has_value()) return S_OK;
                    const auto result = *response ? args->put_Response(response->Get()) : E_UNEXPECTED;
                    if (FAILED(result)) {
                        if (self) self->fail("resource interception response");
                        view->Stop();
                    }
                    return result;
                }).Get(), &token));
    }

    static ComPtr<IStream> response_stream(std::span<const BYTE> bytes) {
        ComPtr<IStream> stream;
        stream.Attach(SHCreateMemStream(bytes.data(), static_cast<UINT>(bytes.size())));
        return stream;
    }

    // Only an explicit nullopt leaves the WebSocket request on the network.
    std::optional<ComPtr<ICoreWebView2WebResourceResponse>> response(ICoreWebView2WebResourceRequestedEventArgs* args) {
        ComPtr<ICoreWebView2WebResourceRequest> request;
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT kind{};
        OutString target, method;
        if (!open() || !navigation_id_ || FAILED(args->get_Request(&request)) || !request ||
            FAILED(request->get_Method(&method.value)) || method.view() != L"GET" ||
            FAILED(request->get_Uri(&target.value)) || FAILED(args->get_ResourceContext(&kind)) || !open()) return blocked_;
        if (target.view() == page && kind == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT && !html_served_) {
            html_served_ = true;
            return html_;
        }
        if (target.view() == script && kind == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT && html_served_ && !script_served_) {
            script_served_ = true;
            return javascript_;
        }
        if (pin_ && handshake_posted_ && kind == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET &&
            socket_path(target.view()) && current() && handshake_posted_) return std::nullopt;
        return blocked_;
    }

    bool socket_path(std::wstring_view target) const { return target == control_ || target == media_; }

    bool certificate_restrictions() {
        ComPtr<ICoreWebView2_14> view;
        EventRegistrationToken token{};
        return SUCCEEDED(view_.As(&view)) && SUCCEEDED(view->add_ServerCertificateErrorDetected(
            Callback<ICoreWebView2ServerCertificateErrorDetectedEventHandler>(
                [weak = weak_from_this()](ICoreWebView2*, ICoreWebView2ServerCertificateErrorDetectedEventArgs* args) -> HRESULT {
                    const auto self = weak.lock();
                    OutString uri;
                    COREWEBVIEW2_WEB_ERROR_STATUS error{};
                    ComPtr<ICoreWebView2Certificate> certificate;
                    const bool scoped = self && self->pin_ && self->handshake_posted_ && self->open() &&
                        SUCCEEDED(args->get_RequestUri(&uri.value)) && self->socket_path(uri.view()) &&
                        SUCCEEDED(args->get_ErrorStatus(&error)) && error == COREWEBVIEW2_WEB_ERROR_STATUS_CERTIFICATE_IS_INVALID;
                    auto comparison = SpkiComparison::unavailable;
                    if (scoped && SUCCEEDED(args->get_ServerCertificate(&certificate))) {
                        comparison = compare_certificate(certificate.Get(), *self->pin_);
                        if (!self->current() || !self->handshake_posted_) comparison = SpkiComparison::unavailable;
                    }
                    const bool accepted = comparison == SpkiComparison::equal;
                    const auto action = accepted ? COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW :
                        COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL;
                    const auto result = args->put_Action(action);
                    if (self && FAILED(result)) self->fail("fixture TLS certificate decision");
                    std::printf("Fixture TLS certificate decision=%u error=%u spki=%s.\n", unsigned(SUCCEEDED(result) && accepted),
                        unsigned(error), spki_result_name[static_cast<std::size_t>(comparison)]);
                    return result;
                }).Get(), &token));
    }

    bool feature_restrictions() {
        EventRegistrationToken token{};
        ComPtr<ICoreWebView2_27> view;
        return SUCCEEDED(view_.As(&view)) &&
            SUCCEEDED(view->add_ScreenCaptureStarting(Callback<ICoreWebView2ScreenCaptureStartingEventHandler>(
                [](ICoreWebView2*, ICoreWebView2ScreenCaptureStartingEventArgs* args) -> HRESULT {
                    args->put_Handled(TRUE);
                    return args->put_Cancel(TRUE);
                }).Get(), &token)) &&
            SUCCEEDED(view->add_NewWindowRequested(Callback<ICoreWebView2NewWindowRequestedEventHandler>(
                [](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT { return args->put_Handled(TRUE); }
                ).Get(), &token)) &&
            SUCCEEDED(view->add_LaunchingExternalUriScheme(Callback<ICoreWebView2LaunchingExternalUriSchemeEventHandler>(
                [](ICoreWebView2*, ICoreWebView2LaunchingExternalUriSchemeEventArgs* args) -> HRESULT { return args->put_Cancel(TRUE); }
                ).Get(), &token)) &&
            SUCCEEDED(view->add_DownloadStarting(Callback<ICoreWebView2DownloadStartingEventHandler>(
                [](ICoreWebView2*, ICoreWebView2DownloadStartingEventArgs* args) -> HRESULT {
                    args->put_Handled(TRUE);
                    return args->put_Cancel(TRUE);
                }).Get(), &token)) &&
            SUCCEEDED(view->add_PermissionRequested(Callback<ICoreWebView2PermissionRequestedEventHandler>(
                [weak = weak_from_this()](ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs* args) -> HRESULT {
                    ComPtr<ICoreWebView2PermissionRequestedEventArgs3> transient;
                    if (SUCCEEDED(args->QueryInterface(IID_PPV_ARGS(&transient)))) transient->put_SavesInProfile(FALSE);
                    const auto denied = args->put_State(COREWEBVIEW2_PERMISSION_STATE_DENY);
                    if (const auto self = weak.lock(); self && self->pin_) {
                        COREWEBVIEW2_PERMISSION_KIND kind{};
                        if (SUCCEEDED(args->get_PermissionKind(&kind))) std::printf("Fixture permission enum=%u.\n", unsigned(kind));
                        if (FAILED(denied)) self->fail("fixture permission denial");
                    }
                    return denied;
                }).Get(), &token)) &&
            SUCCEEDED(view->add_BasicAuthenticationRequested(Callback<ICoreWebView2BasicAuthenticationRequestedEventHandler>(
                [](ICoreWebView2*, ICoreWebView2BasicAuthenticationRequestedEventArgs* args) -> HRESULT { return args->put_Cancel(TRUE); }
                ).Get(), &token)) &&
            SUCCEEDED(view->add_ProcessFailed(Callback<ICoreWebView2ProcessFailedEventHandler>(
                [weak = weak_from_this()](ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs*) -> HRESULT {
                    if (const auto self = weak.lock()) self->fail("WebView2 process failed");
                    return S_OK;
                }).Get(), &token));
    }

    void receive(ICoreWebView2WebMessageReceivedEventArgs* args) {
        if (!open() || !navigation_id_ || !script_served_) return;
        OutString source, json;
        if (FAILED(args->get_Source(&source.value)) || source.view() != page ||
            FAILED(args->get_WebMessageAsJson(&json.value))) return;
        auto wire = unquote(json.value);
        const auto parsed = wire ? tunnel_web::decode(*wire, tunnel_web::Sender::web) : std::nullopt;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        if (!wire || !current()) return;
        if (wire->starts_with("F3 ") && !fixture_armed_) { fail("unexpected fixture fault message"); return; }
        const bool fixture_message = fixture_armed_ && wire->starts_with("F3 ");
        if (!parsed && !fixture_message) return;
#else
        if (!parsed || !current()) return;
#endif
        if (parsed && media_cleanup_ && (parsed->kind == Kind::released || parsed->kind == Kind::drain || parsed->kind == Kind::ended)) {
            const auto handler = media_cleanup_;
            handler(*wire);
            return;
        }
        if (messages_.size() >= 16) {
            fail("WebView2 bridge queue limit");
            return;
        }
        messages_.push_back(std::move(*wire));
    }

    const HWND viewport_;
    const std::uint64_t generation_;
    const std::string socket_;
    const std::optional<TunnelWebSurface::Spki> pin_;
    const std::wstring control_, media_;
    ProfileDirectory profile_;
    std::span<const BYTE> bundle_;
    std::deque<std::string> messages_;
    std::function<void(std::string_view)> media_cleanup_;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    FixtureTrace fixture_trace_{};
    bool fixture_armed_ = false;
#endif
    const char* failure_ = nullptr;
    bool environment_pending_ = false, controller_requested_ = false, controller_pending_ = false;
    bool watching_ = false, loaded_ = false, html_served_ = false, script_served_ = false;
    bool closed_ = false, removed_ = false, handshake_posted_ = false;
    UINT32 browser_pid_ = 0, exited_pid_ = 0;
    UINT64 navigation_id_ = 0;
    Handle browser_;
    EventRegistrationToken exit_token_{};
    ComPtr<ICoreWebView2Environment12> environment_;
    ComPtr<ICoreWebView2Controller> controller_;
    ComPtr<ICoreWebView2_22> view_;
    ComPtr<ICoreWebView2WebResourceResponse> html_, javascript_, blocked_;
};

TunnelWebSurface::TunnelWebSurface(HWND viewport, std::uint64_t generation, std::string socket, std::optional<Spki> pin)
    : state_(std::make_shared<State>(viewport, generation, std::move(socket), pin)) {}

TunnelWebSurface::~TunnelWebSurface() { state_->shutdown(); }

bool TunnelWebSurface::start() { return state_->start(); }

std::optional<TunnelWebSurface::Page> TunnelWebSurface::current() const { return state_->current(); }

std::optional<std::string> TunnelWebSurface::take_message() { return state_->take_message(); }

const char* TunnelWebSurface::failure() const { return state_->failure(); }

bool TunnelWebSurface::post(Kind kind, const std::function<std::string(Page)>& authorize) { return state_->post(kind, authorize); }

bool TunnelWebSurface::set_media_cleanup_handler(std::function<void(std::string_view)> handler) {
    return state_->set_media_cleanup_handler(std::move(handler));
}

#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
TunnelWebSurface::FixtureTrace TunnelWebSurface::fixture_trace() const { return state_->fixture_trace(); }

bool TunnelWebSurface::arm_fixture_fault(std::string_view run, std::string_view nonce, std::string_view mode) {
    return state_->arm_fixture_fault(run, nonce, mode);
}
#endif

std::unique_ptr<tunnel_web::SyntheticBuffer> TunnelWebSurface::allocate_synthetic_buffer() {
    return state_->allocate_synthetic_buffer();
}

PixelPost TunnelWebSurface::post_synthetic_pixels(tunnel_web::SyntheticBuffer& target,
    const tunnel_web::AuthorizeMediaPost& authorize) {
    return state_->post_synthetic_pixels(target, authorize);
}

bool TunnelWebSurface::shutdown() { return state_->shutdown(); }

} // namespace frontera::tunnel_smoke
