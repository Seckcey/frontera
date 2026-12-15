#include "tunnel_web_surface.hpp"
#include "tunnel_smoke_bundle.hpp"

#include <Shlwapi.h>
#include <WebView2.h>
#include <WebView2EnvironmentOptions.h>
#include <bcrypt.h>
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

constexpr std::wstring_view page = L"https://frontera-host.invalid/staff-tunnel-host.html";
constexpr std::wstring_view script = L"https://frontera-host.invalid/staff-tunnel-host.js";
constexpr std::string_view script_hash = "sha256-6AgzLnFg66So4xhBZobF2RmcgBI4bCTRakQnMUEeS48=";
constexpr std::wstring_view no_cache = L"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
constexpr DWORD script_size = 584967;
constexpr std::array<UCHAR, 32> script_digest{
    0xe8, 0x08, 0x33, 0x2e, 0x71, 0x60, 0xeb, 0xa4, 0xa8, 0xe3, 0x18, 0x41, 0x66, 0x86, 0xc5, 0xd9,
    0x19, 0x9c, 0x80, 0x12, 0x38, 0x6c, 0x24, 0xd1, 0x6a, 0x44, 0x27, 0x31, 0x41, 0x1e, 0x4b, 0x8f};

struct OutString {
    wchar_t* value = nullptr;
    ~OutString() { CoTaskMemFree(value); }
    std::wstring_view view() const { return value ? std::wstring_view(value) : std::wstring_view{}; }
};

std::span<const BYTE> verified_bundle() {
    const auto module = GetModuleHandleW(nullptr);
    const auto info = FindResourceW(module, MAKEINTRESOURCEW(FRONTERA_TUNNEL_HOST_JS), RT_RCDATA);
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
    State(HWND viewport, std::uint64_t generation, std::string socket)
        : viewport_(viewport), generation_(generation), socket_(std::move(socket)) {}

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
        if (kind != Kind::prepare && kind != Kind::stop && kind != Kind::drained) return false;
        const auto view = view_;
        const auto trusted = current();
        if (!trusted || !trusted->completed) return false;
        // Authorization performs only local checks. It is taken after the COM source check.
        const auto wire = authorize(*trusted);
        const auto parsed = tunnel_web::decode(wire, tunnel_web::Sender::native);
        if (!open() || !parsed || parsed->kind != kind) return false;
        const std::wstring text(wire.begin(), wire.end());
        return SUCCEEDED(view->PostWebMessageAsString(text.c_str()));
    }

    bool shutdown() {
        if (closed_) return removed_;
        closed_ = true;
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
        return navigation_restrictions() && resource_restrictions() && feature_restrictions() && open() &&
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
        const auto csp = std::wstring(no_cache) + L"Content-Type: text/html; charset=utf-8\r\n"
            L"Content-Security-Policy: default-src 'none'; script-src '" + std::wstring(script_hash.begin(), script_hash.end()) +
            L"' 'wasm-unsafe-eval'; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n";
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
                    const auto response = self ? self->response(args) : blocked;
                    const auto result = args->put_Response(response.Get());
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

    ComPtr<ICoreWebView2WebResourceResponse> response(ICoreWebView2WebResourceRequestedEventArgs* args) {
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
        return blocked_;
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
                [](ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs* args) -> HRESULT {
                    ComPtr<ICoreWebView2PermissionRequestedEventArgs3> transient;
                    if (SUCCEEDED(args->QueryInterface(IID_PPV_ARGS(&transient)))) transient->put_SavesInProfile(FALSE);
                    const auto denied = args->put_State(COREWEBVIEW2_PERMISSION_STATE_DENY);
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
        if (!wire || !tunnel_web::decode(*wire, tunnel_web::Sender::web) || !current()) return;
        if (messages_.size() >= 16) {
            fail("WebView2 bridge queue limit");
            return;
        }
        messages_.push_back(std::move(*wire));
    }

    const HWND viewport_;
    const std::uint64_t generation_;
    const std::string socket_;
    ProfileDirectory profile_;
    std::span<const BYTE> bundle_;
    std::deque<std::string> messages_;
    const char* failure_ = nullptr;
    bool environment_pending_ = false, controller_requested_ = false, controller_pending_ = false;
    bool watching_ = false, loaded_ = false, html_served_ = false, script_served_ = false;
    bool closed_ = false, removed_ = false;
    UINT32 browser_pid_ = 0, exited_pid_ = 0;
    UINT64 navigation_id_ = 0;
    Handle browser_;
    EventRegistrationToken exit_token_{};
    ComPtr<ICoreWebView2Environment12> environment_;
    ComPtr<ICoreWebView2Controller> controller_;
    ComPtr<ICoreWebView2_22> view_;
    ComPtr<ICoreWebView2WebResourceResponse> html_, javascript_, blocked_;
};

TunnelWebSurface::TunnelWebSurface(HWND viewport, std::uint64_t generation, std::string socket)
    : state_(std::make_shared<State>(viewport, generation, std::move(socket))) {}

TunnelWebSurface::~TunnelWebSurface() { state_->shutdown(); }

bool TunnelWebSurface::start() { return state_->start(); }

std::optional<TunnelWebSurface::Page> TunnelWebSurface::current() const { return state_->current(); }

std::optional<std::string> TunnelWebSurface::take_message() { return state_->take_message(); }

const char* TunnelWebSurface::failure() const { return state_->failure(); }

bool TunnelWebSurface::post(Kind kind, const std::function<std::string(Page)>& authorize) { return state_->post(kind, authorize); }

bool TunnelWebSurface::shutdown() { return state_->shutdown(); }

} // namespace frontera::tunnel_smoke
