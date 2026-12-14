#include "web_surface.hpp"
#include "ui_bundle.hpp"

#include <WebView2EnvironmentOptions.h>
#include <Shlwapi.h>
#include <wrl.h>

#include <cwchar>
#include <system_error>
#include <utility>

namespace frontera {
namespace {

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;
using Microsoft::WRL::Make;

struct OutString {
    wchar_t* value = nullptr;
    ~OutString() { CoTaskMemFree(value); }
    std::wstring_view get() const { return value ? std::wstring_view{value} : std::wstring_view{}; }
};

std::filesystem::path make_profile() {
    wchar_t temporary[MAX_PATH + 1];
    const auto length = GetTempPathW(ARRAYSIZE(temporary), temporary);
    if (!length || length >= ARRAYSIZE(temporary)) return {};

    GUID tag{};
    wchar_t guid[39];
    if (FAILED(CoCreateGuid(&tag)) || StringFromGUID2(tag, guid, ARRAYSIZE(guid)) != ARRAYSIZE(guid)) return {};

    std::error_code error;
    const auto base = std::filesystem::canonical(temporary, error);
    if (error) return {};
    const auto path = base / (std::wstring{L"Frontera-"} + guid);
    if (!CreateDirectoryW(path.c_str(), nullptr)) return {};
    return path;
}

bool remove_profile_tree(const std::filesystem::path& path) {
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) return DeleteFileW(path.c_str());
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) return RemoveDirectoryW(path.c_str());

    WIN32_FIND_DATAW item{};
    const auto search = FindFirstFileW((path / L"*").c_str(), &item);
    if (search != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(item.cFileName, L".") && wcscmp(item.cFileName, L"..")) {
                remove_profile_tree(path / item.cFileName);
            }
        } while (FindNextFileW(search, &item));
        FindClose(search);
    }
    return RemoveDirectoryW(path.c_str());
}

bool signaling_socket(std::wstring_view uri) {
    return uri.starts_with(L"wss://") || uri.starts_with(L"ws://127.0.0.1:") ||
           uri.starts_with(L"ws://localhost:") || uri.starts_with(L"ws://[::1]:");
}

} // namespace

WebSurface::WebSurface(HWND window, std::filesystem::path ui, Events events, bool smoke, unsigned smoke_port,
                       std::optional<managed::RoutePins> route)
    : window_(window), ui_(std::move(ui)), events_(std::move(events)), smoke_(smoke), smoke_port_(smoke_port),
      managed_(route.has_value()), managed_socket_(route ? managed::signal_socket(*route) : std::wstring{}) {}

WebSurface::~WebSurface() {
    close();
    if (watching_browser_) environment_->remove_BrowserProcessExited(browser_exit_token_);
}

bool WebSurface::start() {
    if (closed_ || !profile_.empty() || (managed_ && (managed_socket_.empty() || smoke_port_)) ||
        !bundled_ui_matches(ui_)) return false;
    profile_ = make_profile();
    if (profile_.empty()) return false;

    // Browser command-line or profile overrides from a parent shell can weaken isolation.
    for (const auto* setting : {L"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", L"WEBVIEW2_USER_DATA_FOLDER",
                                L"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", L"WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
                                L"WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER"}) {
        SetEnvironmentVariableW(setting, nullptr);
    }

    auto options = Make<CoreWebView2EnvironmentOptions>();
    if (!options || FAILED(options->put_ExclusiveUserDataFolderAccess(TRUE)) ||
        FAILED(options->put_AreBrowserExtensionsEnabled(FALSE))) return false;

    return SUCCEEDED(CreateCoreWebView2EnvironmentWithOptions(nullptr, profile_.c_str(), options.Get(),
        Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
            [this](HRESULT result, ICoreWebView2Environment* environment) -> HRESULT {
                if (closed_) return S_OK;
                ComPtr<ICoreWebView2Environment10> private_environment;
                ComPtr<ICoreWebView2ControllerOptions> private_options;
                OutString folder;
                if (FAILED(result) || !environment || FAILED(environment->QueryInterface(IID_PPV_ARGS(&environment_))) ||
                    FAILED(environment_->get_UserDataFolder(&folder.value)) || folder.get() != profile_.native() ||
                    FAILED(environment_.As(&private_environment)) ||
                    FAILED(private_environment->CreateCoreWebView2ControllerOptions(&private_options)) ||
                    FAILED(private_options->put_IsInPrivateModeEnabled(TRUE))) {
                    fail();
                    return S_OK;
                }
                watching_browser_ = SUCCEEDED(environment_->add_BrowserProcessExited(
                    Callback<ICoreWebView2BrowserProcessExitedEventHandler>(
                        [this](ICoreWebView2Environment*, ICoreWebView2BrowserProcessExitedEventArgs* args) -> HRESULT {
                            UINT32 pid = 0;
                            if (SUCCEEDED(args->get_BrowserProcessId(&pid)) && (!browser_pid_ || browser_pid_ == pid)) {
                                browser_exited_ = true;
                            }
                            return S_OK;
                        }).Get(), &browser_exit_token_));
                if (!watching_browser_) {
                    fail();
                    return S_OK;
                }

                browser_requested_ = SUCCEEDED(private_environment->CreateCoreWebView2ControllerWithOptions(
                    window_, private_options.Get(), Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
                        [this](HRESULT status, ICoreWebView2Controller* controller) -> HRESULT {
                            if (closed_) {
                                if (controller) controller->Close();
                                return S_OK;
                            }
                            controller_ = controller;
                            if (FAILED(status) || !controller_ || !configure()) fail();
                            return S_OK;
                        }).Get()));
                if (!browser_requested_) fail();
                return S_OK;
            }).Get()));
}

bool WebSurface::configure() {
    ComPtr<ICoreWebView2> core;
    if (FAILED(controller_->get_CoreWebView2(&core)) || FAILED(core.As(&web_))) return false;
    if (FAILED(web_->get_BrowserProcessId(&browser_pid_))) return false;
    if (!secure_settings() || !lock_navigation() || !lock_resources() || !lock_features()) return false;

    EventRegistrationToken token{};
    if (FAILED(web_->add_WebMessageReceived(Callback<ICoreWebView2WebMessageReceivedEventHandler>(
            [this](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                receive(args);
                return S_OK;
            }).Get(), &token))) return false;

    layout(bounds_, visible_);
    if (smoke_ && events_.smoke_before_navigation && !events_.smoke_before_navigation()) return false;
    return open() && SUCCEEDED(web_->Navigate(managed::top_page(managed_)));
}

bool WebSurface::secure_settings() {
    ComPtr<ICoreWebView2Settings> base_settings;
    ComPtr<ICoreWebView2Settings6> settings;
    ComPtr<ICoreWebView2Controller4> controller;
    return SUCCEEDED(controller_.As(&controller)) && SUCCEEDED(controller->put_AllowExternalDrop(FALSE)) &&
           SUCCEEDED(web_->get_Settings(&base_settings)) && SUCCEEDED(base_settings.As(&settings)) &&
           SUCCEEDED(settings->put_AreHostObjectsAllowed(FALSE)) && SUCCEEDED(settings->put_IsWebMessageEnabled(TRUE)) &&
           SUCCEEDED(settings->put_AreDevToolsEnabled(FALSE)) && SUCCEEDED(settings->put_AreDefaultContextMenusEnabled(FALSE)) &&
           SUCCEEDED(settings->put_AreBrowserAcceleratorKeysEnabled(FALSE)) &&
           SUCCEEDED(settings->put_AreDefaultScriptDialogsEnabled(FALSE)) &&
           SUCCEEDED(settings->put_IsBuiltInErrorPageEnabled(FALSE)) && SUCCEEDED(settings->put_IsStatusBarEnabled(FALSE)) &&
           SUCCEEDED(settings->put_IsPasswordAutosaveEnabled(FALSE)) && SUCCEEDED(settings->put_IsGeneralAutofillEnabled(FALSE)) &&
           SUCCEEDED(settings->put_IsPinchZoomEnabled(FALSE)) && SUCCEEDED(settings->put_IsSwipeNavigationEnabled(FALSE));
}

bool WebSurface::lock_navigation() {
    EventRegistrationToken token{};
    if (FAILED(web_->add_NavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>(
            [this](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
                OutString uri;
                if (!navigating_ && SUCCEEDED(args->get_Uri(&uri.value)) && uri.get() == managed::top_page(managed_)) {
                    navigating_ = true;
                    return S_OK;
                }
                args->put_Cancel(TRUE);
                fail();
                return S_OK;
            }).Get(), &token))) return false;

    if (FAILED(web_->add_SourceChanged(Callback<ICoreWebView2SourceChangedEventHandler>(
            [this](ICoreWebView2*, ICoreWebView2SourceChangedEventArgs*) -> HRESULT {
                if (loaded_ && !trusted()) fail();
                return S_OK;
            }).Get(), &token))) return false;

    if (FAILED(web_->add_NavigationCompleted(Callback<ICoreWebView2NavigationCompletedEventHandler>(
            [this](ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs* args) -> HRESULT {
                BOOL loaded = FALSE;
                if (failed_ || FAILED(args->get_IsSuccess(&loaded)) || !loaded || !trusted()) {
                    fail();
                } else if (!loaded_) page_loaded();
                return S_OK;
            }).Get(), &token))) return false;

    return SUCCEEDED(web_->add_FrameNavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>(
        [](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
            return args->put_Cancel(TRUE);
        }).Get(), &token));
}

void WebSurface::page_loaded() {
    loaded_ = true;
    if (!managed_) {
        if (smoke_) smoke_page();
        else events_.ready();
        return;
    }
    if (managed_page_ != managed::Page::loading) return;
    constexpr auto check = LR"JS((() => {
        const status = document.querySelector('#app #managed-waiting');
        const button = document.querySelector('#app #stop-session');
        if (!isSecureContext || !status || !(button instanceof HTMLButtonElement) || button.disabled ||
            button.closest('[inert]') || button.tabIndex < 0 ||
            document.querySelector('#native-link, #native-connect, #app form')) return false;
        const style = getComputedStyle(button);
        const bounds = button.getBoundingClientRect();
        return style.visibility === 'visible' && style.display !== 'none' && style.pointerEvents !== 'none' &&
            bounds.width > 0 && bounds.height > 0;
    })())JS";
    const auto ready = Callback<ICoreWebView2ExecuteScriptCompletedHandler>(
        [this](HRESULT result, const wchar_t* json) -> HRESULT {
            if (closed_ || failed_ || managed_page_ != managed::Page::loading) return S_OK;
            if (FAILED(result) || !json || wcscmp(json, L"true") || !trusted()) {
                fail();
                return S_OK;
            }
            managed_page_ = managed::Page::waiting;
#ifdef FRONTERA_MANAGED_PANEL_SMOKE
            if (smoke_ && events_.panel_smoke_message) {
                events_.ready();
                return S_OK;
            }
#endif
            if (smoke_) smoke_page();
            else events_.ready();
            return S_OK;
        });
    if (FAILED(web_->ExecuteScript(check, ready.Get()))) fail();
}

void WebSurface::smoke_page() {
    const auto check = std::wstring(LR"JS(((managed) => {
        const page = managed ? '/managed.html' : '/index.html';
        if (!isSecureContext || location.href !== 'https://frontera-host.invalid' + page ||
            !document.title.startsWith('Frontera') || !document.querySelector('#app > *') ||
            ![...document.styleSheets].some(sheet =>
                sheet.href === 'https://frontera-host.invalid/style.css' && sheet.cssRules.length > 0)) return false;
        chrome.webview.addEventListener('sharedbufferreceived', async event => {
            const buffer = event.getBuffer();
            const pixels = new Uint8Array(buffer);
            const valid = pixels.length === 4 && pixels[0] === 16 && pixels[1] === 32 &&
                          pixels[2] === 48 && pixels[3] === 255;
            chrome.webview.releaseBuffer(buffer);
            try {
                const query = await fetch('/main.js?probe=1');
                const post = await fetch('/main.js', {method: 'POST'});
                const alternate = await fetch(managed ? '/index.html' : '/managed.html');
                chrome.webview.postMessage(valid && query.status === 403 && post.status === 403 && alternate.status === 403
                    ? 'smoke pixels ok' : 'smoke failed');
            } catch {
                chrome.webview.postMessage('smoke failed');
            }
        }, { once: true });
        return true;
    })()JS") + (managed_ ? L"true)" : L"false)");
    if (FAILED(web_->ExecuteScript(check.c_str(), Callback<ICoreWebView2ExecuteScriptCompletedHandler>(
        [this](HRESULT result, const wchar_t* json) -> HRESULT {
            constexpr std::array<std::uint8_t, 4> pixel = {16, 32, 48, 255};
            if (FAILED(result) || !json || wcscmp(json, L"true") || !send_frame(pixel)) fail();
            return S_OK;
        }).Get()))) fail();
}

bool WebSurface::lock_resources() {
    ComPtr<ICoreWebView2WebResourceResponse> blocked;
    if (FAILED(environment_->CreateWebResourceResponse(nullptr, 403, L"Blocked", L"Cache-Control: no-store", &blocked)) ||
        !blocked) {
        return false;
    }
    EventRegistrationToken token{};
    return SUCCEEDED(web_->AddWebResourceRequestedFilterWithRequestSourceKinds(L"*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                                                                               COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL)) &&
           SUCCEEDED(web_->add_WebResourceRequested(Callback<ICoreWebView2WebResourceRequestedEventHandler>(
               [this, blocked](ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs* args) -> HRESULT {
                   ComPtr<ICoreWebView2WebResourceRequest> request;
                   COREWEBVIEW2_WEB_RESOURCE_CONTEXT context{};
                   OutString uri;
                   OutString method;
                   if (SUCCEEDED(args->get_ResourceContext(&context)) && SUCCEEDED(args->get_Request(&request)) &&
                       request && SUCCEEDED(request->get_Uri(&uri.value))) {
                       if (context == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET) {
                           if (managed_) {
                               if (!smoke_ && managed::permits_signal(uri.get(), managed_socket_,
                                   managed_page_ == managed::Page::delivered) &&
                                   SUCCEEDED(request->get_Method(&method.value)) && method.get() == L"GET") return S_OK;
                           } else {
                               if (!smoke_ && signaling_socket(uri.get())) return S_OK;
                               if (smoke_port_ && uri.get() == L"ws://127.0.0.1:" + std::to_wstring(smoke_port_) + L"/probe") return S_OK;
                           }
                       } else if (SUCCEEDED(request->get_Method(&method.value))) {
                           if (const auto* asset = ui_asset_for_request(managed::bundled_url(managed_, uri.get()), method.get())) {
                               const auto bytes = embedded_ui_asset(*asset);
                               ComPtr<IStream> stream;
                               if (!bytes.empty()) stream.Attach(SHCreateMemStream(bytes.data(), static_cast<UINT>(bytes.size())));
                               ComPtr<ICoreWebView2WebResourceResponse> response;
                               if (stream && SUCCEEDED(environment_->CreateWebResourceResponse(stream.Get(), 200, L"OK",
                                                                                              asset->headers, &response)) && response &&
                                   SUCCEEDED(args->put_Response(response.Get()))) return S_OK;
                               // A resource failure must not fall through to the network.
                               args->put_Response(blocked.Get());
                               if (web_) web_->Stop();
                               fail();
                               return S_OK;
                           }
                       }
                   }
                   if (FAILED(args->put_Response(blocked.Get()))) {
                       if (web_) web_->Stop();
                       fail();
                   }
                   return S_OK;
               }).Get(), &token));
}

bool WebSurface::lock_features() {
    EventRegistrationToken token{};
    ComPtr<ICoreWebView2_27> capture_settings;
    ComPtr<ICoreWebView2Profile> base_profile;
    ComPtr<ICoreWebView2Profile9> profile;
    return SUCCEEDED(web_->get_Profile(&base_profile)) && SUCCEEDED(base_profile.As(&profile)) &&
           SUCCEEDED(profile->put_AreWebViewScriptApisEnabledForServiceWorkers(FALSE)) &&
           SUCCEEDED(web_.As(&capture_settings)) &&
           SUCCEEDED(capture_settings->add_ScreenCaptureStarting(Callback<ICoreWebView2ScreenCaptureStartingEventHandler>(
               [](ICoreWebView2*, ICoreWebView2ScreenCaptureStartingEventArgs* args) -> HRESULT {
                   args->put_Handled(TRUE);
                   return args->put_Cancel(TRUE);
               }).Get(), &token)) &&
           SUCCEEDED(web_->add_NewWindowRequested(Callback<ICoreWebView2NewWindowRequestedEventHandler>(
               [](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT {
                   return args->put_Handled(TRUE);
               }).Get(), &token)) &&
           SUCCEEDED(web_->add_LaunchingExternalUriScheme(Callback<ICoreWebView2LaunchingExternalUriSchemeEventHandler>(
               [](ICoreWebView2*, ICoreWebView2LaunchingExternalUriSchemeEventArgs* args) -> HRESULT {
                   return args->put_Cancel(TRUE);
               }).Get(), &token)) &&
           SUCCEEDED(web_->add_DownloadStarting(Callback<ICoreWebView2DownloadStartingEventHandler>(
               [](ICoreWebView2*, ICoreWebView2DownloadStartingEventArgs* args) -> HRESULT {
                   args->put_Handled(TRUE);
                   return args->put_Cancel(TRUE);
               }).Get(), &token)) &&
           SUCCEEDED(web_->add_PermissionRequested(Callback<ICoreWebView2PermissionRequestedEventHandler>(
               [](ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs* args) -> HRESULT {
                   return args->put_State(COREWEBVIEW2_PERMISSION_STATE_DENY);
               }).Get(), &token)) &&
           SUCCEEDED(web_->add_BasicAuthenticationRequested(Callback<ICoreWebView2BasicAuthenticationRequestedEventHandler>(
               [](ICoreWebView2*, ICoreWebView2BasicAuthenticationRequestedEventArgs* args) -> HRESULT {
                   return args->put_Cancel(TRUE);
               }).Get(), &token)) &&
           SUCCEEDED(web_->add_ProcessFailed(Callback<ICoreWebView2ProcessFailedEventHandler>(
               [this](ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs*) -> HRESULT {
                   fail();
                   return S_OK;
               }).Get(), &token));
}

void WebSurface::receive(ICoreWebView2WebMessageReceivedEventArgs* args) {
    if (closed_ || failed_ || !navigating_ || (!managed_ && !loaded_)) return;
    // The host's snapshot comes first. The trust check and the getters below call WebView2, which can run
    // a whole panel repair before this message reaches the host, and the host must be able to tell.
    const auto seen = managed_ && events_.ingress ? events_.ingress() : managed::Ingress{};
    if (!trusted()) return;
    OutString source;
    OutString json;
    if (FAILED(args->get_Source(&source.value)) || source.get() != managed::top_page(managed_) ||
        FAILED(args->get_WebMessageAsJson(&json.value)) || !json.value) return;
    const auto length = wcsnlen_s(json.value, max_packet_size + 3);
    if (length < 3 || length > max_packet_size + 2 || json.value[0] != L'"' || json.value[length - 1] != L'"') return;
    if (smoke_) {
#ifdef FRONTERA_MANAGED_PANEL_SMOKE
        if (managed_ && events_.panel_smoke_message) {
            events_.panel_smoke_message({json.value + 1, length - 2});
            return;
        }
#endif
        if (json.get() == L"\"smoke pixels ok\"" && smoke_port_) {
            const auto script = L"(() => { const socket = new WebSocket('ws://127.0.0.1:" + std::to_wstring(smoke_port_) +
                LR"JS(/probe');
                    socket.onerror = () => chrome.webview.postMessage('smoke failed');
                    socket.onmessage = event => {
                        chrome.webview.postMessage(event.data === 'Frontera synthetic probe' ? 'smoke socket ok' : 'smoke failed');
                        socket.close();
                    };
                })())JS";
            if (FAILED(web_->ExecuteScript(script.c_str(), nullptr))) fail();
        } else if (managed_ && json.get() == L"\"smoke pixels ok\"" && managed_page_ == managed::Page::waiting) {
            smoke_stop_armed_ = true;
            if (FAILED(web_->ExecuteScript(L"document.querySelector('#app #stop-session').click()", nullptr))) fail();
        } else if (managed_ && smoke_stop_armed_ && json.get() == L"\"stop\"" &&
                   managed::permits_packet(managed_page_, PacketType::stop)) {
            end_managed();
            events_.smoke_done(true);
        } else if (!managed_ && (json.get() == L"\"smoke socket ok\"" || json.get() == L"\"smoke pixels ok\"")) {
            events_.smoke_done(true);
        } else if (json.get() == L"\"smoke failed\"") {
            fail();
        }
        return;
    }
    const auto packet = parse_packet({json.value + 1, length - 2});
    if (!packet || (managed_ && !managed::permits_packet(managed_page_, packet->type))) return;
    if (managed_ && packet->type == PacketType::stop) end_managed();
    events_.packet(*packet, seen);
}

// A WebView2 call can run a callback that fails this view, or closes it and resets its interfaces. This
// reads only the view's own state, so it can be asked again before the next call. Callers also keep their
// own reference, because an interface must outlive a call that closes it.
bool WebSurface::open() const { return controller_ && web_ && !closed_ && !failed_; }

// When this returns true, the view was still open after the call that it makes itself.
bool WebSurface::trusted() const {
    const auto web = web_;
    OutString source;
    return managed::while_open([this] { return open(); },
        [&] { return SUCCEEDED(web->get_Source(&source.value)); },
        [&] { return source.get() == managed::top_page(managed_); });
}

bool WebSurface::current() const {
    return !failed_ && loaded_ && (!managed_ || managed_page_ == managed::Page::waiting ||
           managed_page_ == managed::Page::delivered) && trusted();
}

bool WebSurface::managed_rendering() const {
    const auto controller = controller_;
    HWND parent = nullptr;
    BOOL visible = FALSE;
    RECT bounds{};
    return managed_ && visible_ && !IsRectEmpty(&bounds_) && managed::while_open([this] { return open(); },
        [&] { return SUCCEEDED(controller->get_ParentWindow(&parent)) && parent == window_; },
        [&] { return SUCCEEDED(controller->get_IsVisible(&visible)) && visible; },
        [&] { return SUCCEEDED(controller->get_Bounds(&bounds)); },
        [&] { return EqualRect(&bounds, &bounds_) != FALSE; });
}

#ifdef FRONTERA_MANAGED_PANEL_SMOKE
bool WebSurface::start_panel_smoke() {
    return smoke_ && managed_ && managed_page_ == managed::Page::waiting && current() &&
           SUCCEEDED(web_->ExecuteScript(L"window.dispatchEvent(new Event('frontera-panel-smoke'))", nullptr));
}
#endif

void WebSurface::layout(RECT bounds, bool visible) {
    bounds_ = bounds;
    visible_ = visible;
    const auto controller = controller_;
    // Each call can run a callback that fails or closes this view. After a failure it is no longer moved
    // or shown, but a stop can still hide it until it is closed.
    const auto usable = [this] { return controller_ && !closed_ && (!failed_ || !visible_); };
    if (usable()) controller->put_Bounds(bounds_);
    if (usable()) controller->put_IsVisible(visible_);
    if (usable()) controller->NotifyParentWindowPositionChanged();
}

bool WebSurface::send(const wchar_t* packet) {
    // Only the view must still be open here, not its page state. A stop ends the page first and then
    // sends its final messages.
    const auto web = web_;
    return !failed_ && loaded_ && trusted() && SUCCEEDED(web->PostWebMessageAsString(packet));
}

bool WebSurface::send_managed_begin(const wchar_t* packet, const std::function<bool()>& permitted) {
    // current() calls WebView2, which can run a Stop. The page state is read after it, next to the ticket.
    const auto web = web_;
    return managed_ && !smoke_ && managed::deliver_ticket(managed_page_, permitted, [this] { return current(); },
        [&] { return SUCCEEDED(web->PostWebMessageAsString(packet)); });
}

void WebSurface::end_managed() { managed_page_ = managed::Page::ended; }

bool WebSurface::send_managed_idle(const std::function<bool()>& permitted) {
    // trusted() calls WebView2, which can run a Stop. The page state and access are read after it.
    const auto web = web_;
    return managed_ && !smoke_ && !failed_ && loaded_ && managed::deliver_idle(managed_page_,
        [this] { return trusted(); }, permitted, [&] { return SUCCEEDED(web->PostWebMessageAsString(L"idle")); });
}

bool WebSurface::send_frame(std::span<const std::uint8_t> pixels, const std::function<bool()>& permitted,
                            const std::function<void()>& refused, const std::function<void()>& posting) {
    const auto web = web_;
    const auto page_open = [this] { return open() && (!managed_ || smoke_ || managed_page_ == managed::Page::delivered); };
    if (!current() || !page_open() || pixels.empty() || pixels.size() > max_frame_bytes) return false;
    ComPtr<ICoreWebView2SharedBuffer> buffer;
    BYTE* memory = nullptr;
    const auto prepare = [&] {
        return SUCCEEDED(environment_->CreateSharedBuffer(pixels.size(), &buffer)) && SUCCEEDED(buffer->get_Buffer(&memory));
    };
    // The calls above can run a Stop or outlast the link or a lease, so access is checked again around the copy.
    const auto deliver = [&] {
        return managed::deliver_frame([&] { return page_open() && (!permitted || permitted()); },
            [&] { memcpy(memory, pixels.data(), pixels.size()); },
            [&] {
                // Only the post is announced, after both checks and the copy.
                if (posting) posting();
                return SUCCEEDED(web->PostSharedBufferToScript(buffer.Get(), COREWEBVIEW2_SHARED_BUFFER_ACCESS_READ_ONLY, nullptr));
            },
            [&] { SecureZeroMemory(memory, pixels.size()); });
    };
    const auto refuse = [&] {
        if (managed_ && refused) refused();
    };
    return managed::carry_frame(prepare, deliver, refuse, [&] {
        // Only a prepared buffer is closed. The last reference is dropped here in every case.
        if (memory) buffer->Close();
        buffer.Reset();
    });
}

void WebSurface::fail() {
    if (closed_ || failed_) return;
    failed_ = true;
    if (smoke_) events_.smoke_done(false);
    else events_.failed();
}

void WebSurface::close() {
    closed_ = true;
    loaded_ = false;
    if (controller_) controller_->Close();
    web_.Reset();
    controller_.Reset();
}

bool WebSurface::remove_profile() {
    if (profile_.empty()) return true;
    std::error_code error;
    const auto resolved = std::filesystem::canonical(profile_, error);
    if (error || resolved != profile_ || !resolved.filename().native().starts_with(L"Frontera-{")) return false;

    // WebView2 releases the profile after its browser and child processes exit.
    // Pump the STA so the supported release notification can arrive before cleanup.
    const auto deadline = GetTickCount64() + 12000;
    while (browser_requested_ && !browser_exited_) {
        const auto now = GetTickCount64();
        if (now >= deadline) return false;
        const auto wait = MsgWaitForMultipleObjectsEx(0, nullptr, static_cast<DWORD>(deadline - now),
                                                       QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (wait != WAIT_OBJECT_0) return false;
        MSG message{};
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
    }
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (remove_profile_tree(resolved)) return true;
        Sleep(100);
    }
    return false;
}

} // namespace frontera
