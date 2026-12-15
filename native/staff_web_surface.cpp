#include "staff_web_surface.hpp"
#include "staff_web_identity.hpp"

#include <Shlwapi.h>
#include <WebView2.h>
#include <WebView2EnvironmentOptions.h>
#include <wrl.h>

#include <atomic>
#include <cstring>
#include <thread>

namespace frontera::staff_web {
namespace {

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;
using Microsoft::WRL::Make;
using tunnel_web::PixelPost;

constexpr auto quiet_headers = L"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
constexpr int viewport_width = 320, viewport_height = 180, viewport_left = -viewport_width - 1;

struct Text {
    wchar_t* raw = nullptr;
    ~Text() { CoTaskMemFree(raw); }
    std::wstring_view view() const { return raw ? std::wstring_view(raw) : std::wstring_view{}; }
};

std::optional<std::string> wire_text(const wchar_t* json) {
    if (!json) return {};
    const auto length = wcsnlen_s(json, tunnel_web::maximum_message + 3);
    if (length < 3 || length > tunnel_web::maximum_message + 2 || json[0] != L'"' || json[length - 1] != L'"') return {};
    std::string wire;
    wire.reserve(length - 2);
    for (std::size_t index = 1; index < length - 1; ++index) {
        const auto c = json[index];
        if (c < L' ' || c > L'~' || c == L'"' || c == L'\\') return {};
        wire.push_back(static_cast<char>(c));
    }
    return wire;
}

std::wstring wide(std::string_view ascii) { return {ascii.begin(), ascii.end()}; }

ComPtr<IStream> stream(std::span<const BYTE> bytes) {
    ComPtr<IStream> result;
    result.Attach(SHCreateMemStream(bytes.data(), static_cast<UINT>(bytes.size())));
    return result;
}

bool sta() {
    APTTYPE apartment{};
    APTTYPEQUALIFIER qualifier{};
    return SUCCEEDED(CoGetApartmentType(&apartment, &qualifier)) && (apartment == APTTYPE_STA || apartment == APTTYPE_MAINSTA);
}

} // namespace

class Surface::State : public std::enable_shared_from_this<State> {
public:
    State(HWND panel, std::uint64_t generation, std::string attempt, Callbacks callbacks, Package package)
        : panel_(panel), thread_(GetCurrentThreadId()), generation_(generation), attempt_(std::move(attempt)),
          callbacks_(std::move(callbacks)), package_(std::move(package)),
          control_pin_(package_.manifest.socket + std::string(control_path)),
          media_pin_(package_.manifest.socket + std::string(media_path)),
          control_(wide(control_pin_)), media_(wide(media_pin_)) {}

    bool start() {
        if (!on_sta() || started_ || closing_) return false;
        started_ = true;
        if (!clean_webview_runtime() || !allow(Action::startup, false, attempt_) || !prepare_profile())
            return fail("private WebView2 startup");
        auto options = Make<CoreWebView2EnvironmentOptions>();
        if (!options || FAILED(options->put_ExclusiveUserDataFolderAccess(TRUE)) ||
            FAILED(options->put_AreBrowserExtensionsEnabled(FALSE)) ||
            FAILED(options->put_AllowSingleSignOnUsingOSPrimaryAccount(FALSE))) return fail("private browser options");
        const auto completed = Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
            [weak = weak_from_this()](HRESULT status, ICoreWebView2Environment* environment) -> HRESULT {
                if (const auto self = weak.lock()) self->environment_completed(status, environment);
                return S_OK;
            });
        environment_pending_ = true;
        if (SUCCEEDED(CreateCoreWebView2EnvironmentWithOptions(nullptr, profile_.path().c_str(), options.Get(), completed.Get())))
            return true;
        environment_pending_ = false;
        return fail("browser dispatch");
    }

    std::optional<Page> current() const {
        const auto view = view_;
        Text source;
        if (!open() || !navigation_id_ || FAILED(view->get_Source(&source.raw)) || !open() || source.view() != page) return {};
        return Page{generation_, loaded_};
    }

    const char* failure() const { return on_sta() ? failure_ : "wrong owner thread"; }

    bool post(std::string_view wire) {
        if (!on_sta()) return false;
        const auto m = decode(wire, Sender::native, package_.manifest);
        if (!m || m->kind == Kind::pixels) return false;
        if (m->kind == Kind::stop) revoke();
        if (posting_) return false;
        const auto action = outgoing(*m);
        const auto checked = current();
        const auto view = view_;
        const auto text = wide(wire);
        if (!action || !checked || !checked->completed || !allow(*action, true, wire) || outgoing(*m) != action || !open() || posting_)
            return false;
        posting_ = m->kind;
        const auto result = view->PostWebMessageAsString(text.c_str());
        posting_.reset();
        const auto deferred = std::exchange(deferred_, std::nullopt);
        if (FAILED(result) || !open()) return fail("native bridge write");
        if (m->kind == Kind::prepare && !revoked_) {
            run_ = m->run;
            phase_ = Phase::preparing;
        } else if (m->kind == Kind::begin && !revoked_) {
            phase_ = Phase::active;
        } else if (m->kind == Kind::stop) {
            stop_written_ = true;
        } else if (m->kind == Kind::drained) {
            phase_ = Phase::drained;
        }
        if (deferred && outgoing_result(m->kind)) accept(*deferred);
        return open() && outgoing_result(m->kind);
    }

    PixelPost pixels(std::string_view wire, std::shared_ptr<const std::vector<std::uint8_t>> rgba) {
        if (!on_sta() || phase_ != Phase::active || revoked_ || posting_ || !rgba) return PixelPost::not_posted;
        const auto message = decode(wire, Sender::native, package_.manifest);
        if (!message || message->kind != Kind::pixels || message->run != run_) return PixelPost::not_posted;
        const auto bytes = rgba_bytes(message->numbers[2], message->numbers[3]);
        if (!bytes || rgba->size() != *bytes || !current() || revoked_ || !slot_.stage(message->numbers[1])) return PixelPost::not_posted;
        const auto environment = environment_;
        const auto view = view_;
        ComPtr<ICoreWebView2SharedBuffer> buffer;
        UINT64 length = 0;
        BYTE* target = nullptr;
        if (FAILED(environment->CreateSharedBuffer(*bytes, &buffer)) || !buffer || FAILED(buffer->get_Size(&length)) ||
            length != *bytes || FAILED(buffer->get_Buffer(&target)) || !target) {
            abort_buffer(buffer);
            fail("shared RGBA allocation");
            return PixelPost::not_posted;
        }
        std::wstring json(1, L'"');
        json.append(wide(wire)).push_back(L'"');
        const auto checked = current();
        if (!checked || !checked->completed || !open() || revoked_) {
            abort_buffer(buffer);
            return PixelPost::not_posted;
        }
        std::memcpy(target, rgba->data(), *bytes);
        if (!allow(Action::pixels, true, wire) || !open() || revoked_ || !slot_.issue()) {
            SecureZeroMemory(target, *bytes);
            abort_buffer(buffer);
            return PixelPost::not_posted;
        }
        shared_ = buffer;
        const auto posted = SUCCEEDED(view->PostSharedBufferToScript(buffer.Get(), COREWEBVIEW2_SHARED_BUFFER_ACCESS_READ_ONLY,
                                                                    json.c_str()));
        slot_.returned(posted);
        finish_released_buffer();
        if (!posted) fail("uncertain shared-buffer post");
        return posted ? PixelPost::posted : PixelPost::unknown;
    }

    void revoke() {
        if (!on_sta()) return;
        revoked_ = true;
        if (phase_ != Phase::drained && phase_ != Phase::ended) phase_ = Phase::stopping;
    }

    void close() {
        if (!on_sta() || closing_) return;
        revoke();
        closing_ = true;
        close_deadline_ = GetTickCount64() + 10'000;
        if (controller_) controller_->Close();
        view_.Reset();
        controller_.Reset();
        html_.Reset();
        javascript_.Reset();
        blocked_.Reset();
        if (viewport_ && IsWindow(viewport_)) DestroyWindow(viewport_);
        viewport_ = nullptr;
    }

    Cleanup poll_cleanup() {
        if (!on_sta()) return Cleanup::retained;
        if (!closing_) return Cleanup::open;
        if (retirement_) return retirement_->load();
        const bool exited = !controller_requested_ || (browser_pid_ && browser_pid_ == exited_pid_ && browser_ &&
            WaitForSingleObject(browser_.get(), 0) == WAIT_OBJECT_0);
        if (controller_pending_ || environment_pending_ || !exited) {
            return GetTickCount64() < close_deadline_ ? Cleanup::pending : Cleanup::retained;
        }
        if (std::exchange(watching_, false)) environment_->remove_BrowserProcessExited(exit_token_);
        environment_.Reset();
        if (shared_) {
            shared_->Close();
            shared_.Reset();
        }
        if (profile_.path().empty()) return Cleanup::removed;
        retirement_ = std::make_shared<std::atomic<Cleanup>>(Cleanup::pending);
        try {
            std::thread([profile = std::move(profile_), result = retirement_]() mutable {
                try { *result = profile.remove() ? Cleanup::removed : Cleanup::retained; }
                catch (...) { *result = Cleanup::retained; }
            }).detach();
        } catch (...) {
            *retirement_ = Cleanup::retained;
        }
        return retirement_->load();
    }

private:
    enum class Phase { initial, waiting, preparing, prepared, active, stopping, drained, ended };

    bool on_sta() const { return GetCurrentThreadId() == thread_; }
    bool open() const { return on_sta() && !closing_ && !failure_ && view_ && controller_ && clipped(); }
    bool sender_is_view(ICoreWebView2* sender) const {
        const auto view = view_;
        return same_com_identity(sender, view.Get()) && view_;
    }

    bool fail(const char* why) {
        if (!closing_ && !failure_) { failure_ = why; close(); }
        return false;
    }

    bool allow(Action action, bool complete, std::string_view detail) const {
        try { return callbacks_.authorize(action, Page{generation_, complete}, detail); }
        catch (...) { return false; }
    }

    bool local(HWND window) const {
        DWORD pid = 0;
        return GetWindowThreadProcessId(window, &pid) == thread_ && pid == GetCurrentProcessId();
    }

    bool clipped() const {
        RECT child{}, client{};
        POINT top_left{};
        if (!local(panel_) || !local(viewport_) || GetParent(viewport_) != panel_ ||
            !(GetWindowLongPtrW(panel_, GWL_STYLE) & WS_CLIPCHILDREN) ||
            (GetWindowLongPtrW(viewport_, GWL_STYLE) & (WS_CHILD | WS_CLIPSIBLINGS)) != (WS_CHILD | WS_CLIPSIBLINGS) ||
            !GetWindowRect(viewport_, &child) || !GetClientRect(panel_, &client) || !ClientToScreen(panel_, &top_left)) return false;
        return child.left == top_left.x + viewport_left && child.right == top_left.x - 1 && child.top == top_left.y &&
            child.bottom - child.top == viewport_height && client.left == 0 && client.right > 0;
    }

    bool prepare_profile() {
        if (!local(panel_) || !profile_.create()) return false;
        viewport_ = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN |
            WS_CLIPSIBLINGS, viewport_left, 0, viewport_width, viewport_height, panel_, nullptr, GetModuleHandleW(nullptr), nullptr);
        return clipped();
    }

    void abort_buffer(const ComPtr<ICoreWebView2SharedBuffer>& buffer) {
        slot_.abort_stage();
        if (buffer && FAILED(buffer->Close())) fail("unposted buffer close");
    }

    void finish_released_buffer() {
        if (!slot_.close_released()) return;
        auto buffer = std::exchange(shared_, {});
        if (!buffer || FAILED(buffer->Close())) fail("released buffer close");
    }

    std::optional<Action> outgoing(const tunnel_web::Message& m) const {
        if (m.kind == Kind::prepare && phase_ == Phase::waiting && !revoked_) return Action::prepare;
        if (m.run != run_ || run_.empty()) return {};
        if (m.kind == Kind::begin && phase_ == Phase::prepared && !revoked_ && m.fields[1] == attempt_) return Action::begin;
        if (m.kind == Kind::stop && phase_ == Phase::stopping && !stop_written_) return Action::stop;
        if (m.kind == Kind::drained && phase_ == Phase::stopping && stop_written_ && !drain_.empty() &&
            m.fields[0] == drain_ && slot_.drained() && !shared_) return Action::drained;
        return {};
    }

    bool outgoing_result(Kind kind) const {
        return kind == Kind::stop || kind == Kind::drained || !revoked_;
    }

    void environment_completed(HRESULT status, ICoreWebView2Environment* environment) {
        environment_pending_ = false;
        if (closing_) return;
        Text folder;
        ComPtr<ICoreWebView2ControllerOptions> options;
        if (FAILED(status) || !environment || FAILED(environment->QueryInterface(IID_PPV_ARGS(&environment_))) ||
            FAILED(environment_->get_UserDataFolder(&folder.raw)) || folder.view() != profile_.path().native() ||
            FAILED(environment_->CreateCoreWebView2ControllerOptions(&options)) || !options ||
            FAILED(options->put_IsInPrivateModeEnabled(TRUE)) || !clipped() || !allow(Action::startup, false, attempt_) || closing_) {
            fail("verified InPrivate profile");
            return;
        }
        watching_ = SUCCEEDED(environment_->add_BrowserProcessExited(Callback<ICoreWebView2BrowserProcessExitedEventHandler>(
            [weak = weak_from_this()](ICoreWebView2Environment*, ICoreWebView2BrowserProcessExitedEventArgs* args) -> HRESULT {
                UINT32 pid = 0;
                if (const auto self = weak.lock(); self && SUCCEEDED(args->get_BrowserProcessId(&pid)) && pid &&
                    (!self->browser_pid_ || self->browser_pid_ == pid)) self->exited_pid_ = pid;
                return S_OK;
            }).Get(), &exit_token_));
        if (!watching_ || closing_) { fail("browser exit tracking"); return; }
        controller_requested_ = controller_pending_ = true;
        const auto completed = Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
            [weak = weak_from_this()](HRESULT result, ICoreWebView2Controller* controller) -> HRESULT {
                if (const auto self = weak.lock()) self->controller_completed(result, controller);
                else if (controller) controller->Close();
                return S_OK;
            });
        if (FAILED(environment_->CreateCoreWebView2ControllerWithOptions(viewport_, options.Get(), completed.Get()))) {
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
            fail("browser process identity");
            return;
        }
        browser_.reset(OpenProcess(SYNCHRONIZE, FALSE, browser_pid_));
        if (closing_) { controller->Close(); return; }
        controller_ = controller;
        if (!browser_ || FAILED(core.As(&view_)) || !open() || !settings() || !open() || !navigation() || !open() ||
            !resources() || !open() || !features() || !open() || !allow(Action::startup, false, attempt_) || !open() ||
            FAILED(core->Navigate(page))) fail("restricted host page startup");
    }

    bool settings() {
        ComPtr<ICoreWebView2Profile> base_profile;
        ComPtr<ICoreWebView2Profile9> options;
        ComPtr<ICoreWebView2Settings> base_settings;
        ComPtr<ICoreWebView2Settings6> settings;
        ComPtr<ICoreWebView2Controller4> controller;
        Text path;
        BOOL private_mode = FALSE;
        RECT bounds{};
        const auto view = view_;
        const auto native_controller = controller_;
        return SUCCEEDED(view->get_Profile(&base_profile)) && base_profile && SUCCEEDED(base_profile.As(&options)) &&
            SUCCEEDED(options->get_IsInPrivateModeEnabled(&private_mode)) && private_mode &&
            SUCCEEDED(options->get_ProfilePath(&path.raw)) && profile_.contains(path.view()) &&
            SUCCEEDED(options->put_AreWebViewScriptApisEnabledForServiceWorkers(FALSE)) &&
            SUCCEEDED(view->get_Settings(&base_settings)) && base_settings && SUCCEEDED(base_settings.As(&settings)) &&
            SUCCEEDED(settings->put_AreHostObjectsAllowed(FALSE)) && SUCCEEDED(settings->put_IsWebMessageEnabled(TRUE)) &&
            SUCCEEDED(settings->put_AreDevToolsEnabled(FALSE)) && SUCCEEDED(settings->put_AreDefaultContextMenusEnabled(FALSE)) &&
            SUCCEEDED(settings->put_AreBrowserAcceleratorKeysEnabled(FALSE)) && SUCCEEDED(settings->put_AreDefaultScriptDialogsEnabled(FALSE)) &&
            SUCCEEDED(settings->put_IsBuiltInErrorPageEnabled(FALSE)) && SUCCEEDED(settings->put_IsPasswordAutosaveEnabled(FALSE)) &&
            SUCCEEDED(settings->put_IsGeneralAutofillEnabled(FALSE)) && SUCCEEDED(native_controller.As(&controller)) &&
            SUCCEEDED(controller->put_AllowExternalDrop(FALSE)) && GetClientRect(viewport_, &bounds) && open() &&
            SUCCEEDED(controller->put_Bounds(bounds)) && open() && SUCCEEDED(controller->put_IsVisible(TRUE));
    }

    bool navigation() {
        const auto view = view_;
        EventRegistrationToken token{};
        const auto weak = weak_from_this();
        return SUCCEEDED(view->add_NavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>(
            [weak](ICoreWebView2* sender, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
                const auto self = weak.lock();
                Text target;
                UINT64 id = 0;
                BOOL redirected = FALSE;
                if (!self || !self->sender_is_view(sender) || !self->open() || self->navigation_id_ ||
                    FAILED(args->get_Uri(&target.raw)) || target.view() != page ||
                    FAILED(args->get_NavigationId(&id)) || !id || FAILED(args->get_IsRedirected(&redirected)) || redirected || !self->open()) {
                    if (self) self->fail("unexpected top-level navigation");
                    return args->put_Cancel(TRUE);
                }
                self->navigation_id_ = id;
                return S_OK;
            }).Get(), &token)) &&
            SUCCEEDED(view->add_NavigationCompleted(Callback<ICoreWebView2NavigationCompletedEventHandler>(
                [weak](ICoreWebView2* sender, ICoreWebView2NavigationCompletedEventArgs* args) -> HRESULT {
                    if (const auto self = weak.lock(); self && self->sender_is_view(sender) && self->open()) {
                        try { self->navigation_completed(args); } catch (...) { self->fail("navigation callback"); }
                    }
                    return S_OK;
                }).Get(), &token)) &&
            SUCCEEDED(view->add_SourceChanged(Callback<ICoreWebView2SourceChangedEventHandler>(
                [weak](ICoreWebView2* sender, ICoreWebView2SourceChangedEventArgs*) -> HRESULT {
                    if (const auto self = weak.lock(); self && self->sender_is_view(sender) && self->loaded_ && !self->current())
                        self->fail("host page source changed");
                    return S_OK;
                }).Get(), &token)) &&
            SUCCEEDED(view->add_FrameNavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>(
                [](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT { return args->put_Cancel(TRUE); }
                ).Get(), &token)) &&
            SUCCEEDED(view->add_WebMessageReceived(Callback<ICoreWebView2WebMessageReceivedEventHandler>(
                [weak](ICoreWebView2* sender, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                    if (const auto self = weak.lock(); self && self->sender_is_view(sender)) {
                        try { self->receive(args); } catch (...) { self->fail("bridge callback"); }
                    }
                    return S_OK;
                }).Get(), &token));
    }

    void navigation_completed(ICoreWebView2NavigationCompletedEventArgs* args) {
        UINT64 id = 0;
        BOOL success = FALSE;
        if (loaded_ || FAILED(args->get_NavigationId(&id)) || id != navigation_id_ || FAILED(args->get_IsSuccess(&success)) ||
            !success || !html_served_ || !script_served_ || !current()) { fail("embedded page did not load"); return; }
        loaded_ = true;
        if (std::exchange(ready_early_, false)) accept("H2 READY");
    }

    bool resources();
    bool features();
    std::optional<ComPtr<ICoreWebView2WebResourceResponse>> resource(ICoreWebView2WebResourceRequestedEventArgs* args);
    void receive(ICoreWebView2WebMessageReceivedEventArgs* args);
    void accept(std::string_view wire);

    const HWND panel_;
    const DWORD thread_;
    const std::uint64_t generation_;
    const std::string attempt_;
    const Callbacks callbacks_;
    const Package package_;
    const std::string control_pin_, media_pin_;
    const std::wstring control_, media_;
    HWND viewport_ = nullptr;
    PrivateProfile profile_;
    Handle browser_;
    ComPtr<ICoreWebView2Environment12> environment_;
    ComPtr<ICoreWebView2Controller> controller_;
    ComPtr<ICoreWebView2_22> view_;
    ComPtr<ICoreWebView2WebResourceResponse> html_, javascript_, blocked_;
    ComPtr<ICoreWebView2SharedBuffer> shared_;
    std::shared_ptr<std::atomic<Cleanup>> retirement_;
    EventRegistrationToken exit_token_{};
    FrameSlot slot_;
    Phase phase_ = Phase::initial;
    std::optional<Kind> posting_;
    std::optional<std::string> deferred_;
    std::string run_, drain_;
    const char* failure_ = nullptr;
    UINT64 navigation_id_ = 0, close_deadline_ = 0;
    UINT32 browser_pid_ = 0, exited_pid_ = 0;
    bool started_ = false, environment_pending_ = false, controller_requested_ = false, controller_pending_ = false;
    bool watching_ = false, html_served_ = false, script_served_ = false, loaded_ = false, ready_early_ = false;
    bool revoked_ = false, stop_written_ = false, closing_ = false;
};

bool Surface::State::resources() {
    const auto view = view_;
    const auto environment = environment_;
    const auto body = host_html(package_);
    const auto headers = host_headers(package_);
    const auto html_source = stream({reinterpret_cast<const BYTE*>(body.data()), body.size()});
    const auto js_source = stream(package_.javascript);
    const auto js_headers = std::wstring(quiet_headers) + L"Content-Type: application/javascript; charset=utf-8\r\n";
    if (!html_source || !js_source ||
        FAILED(environment->CreateWebResourceResponse(html_source.Get(), 200, L"OK", headers.c_str(), &html_)) ||
        FAILED(environment->CreateWebResourceResponse(js_source.Get(), 200, L"OK", js_headers.c_str(), &javascript_)) ||
        FAILED(environment->CreateWebResourceResponse(nullptr, 403, L"Blocked", quiet_headers, &blocked_)) ||
        !html_ || !javascript_ || !blocked_ || !open()) return false;
    EventRegistrationToken token{};
    return SUCCEEDED(view->AddWebResourceRequestedFilterWithRequestSourceKinds(L"*", COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
        COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL)) && SUCCEEDED(view->add_WebResourceRequested(
        Callback<ICoreWebView2WebResourceRequestedEventHandler>(
            [weak = weak_from_this(), blocked = blocked_](ICoreWebView2* sender, ICoreWebView2WebResourceRequestedEventArgs* args) -> HRESULT {
                const auto self = weak.lock();
                auto response = std::optional(blocked);
                if (self && self->sender_is_view(sender)) {
                    try { response = self->resource(args); } catch (...) { self->fail("resource policy"); }
                }
                if (!response) return S_OK;
                const auto result = args->put_Response(response->Get());
                if (FAILED(result)) {
                    if (self) self->fail("resource interception failed");
                    sender->Stop();
                }
                return result;
            }).Get(), &token));
}

std::optional<ComPtr<ICoreWebView2WebResourceResponse>> Surface::State::resource(ICoreWebView2WebResourceRequestedEventArgs* args) {
    ComPtr<ICoreWebView2WebResourceRequest> request;
    ComPtr<ICoreWebView2WebResourceRequestedEventArgs2> detail;
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT kind{};
    COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS source{};
    Text target, method;
    if (!open() || !navigation_id_ || FAILED(args->QueryInterface(IID_PPV_ARGS(&detail))) ||
        FAILED(detail->get_RequestedSourceKind(&source)) || source != COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_DOCUMENT ||
        FAILED(args->get_Request(&request)) || !request || FAILED(request->get_Method(&method.raw)) || method.view() != L"GET" ||
        FAILED(request->get_Uri(&target.raw)) || FAILED(args->get_ResourceContext(&kind)) || !open()) return blocked_;
    if (target.view() == page && kind == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT && !html_served_) {
        html_served_ = true;
        return html_;
    }
    if (target.view() == script && kind == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT && html_served_ && !script_served_) {
        script_served_ = true;
        return javascript_;
    }
    if (kind != COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET || phase_ != Phase::active || revoked_ || !loaded_) return blocked_;
    const bool control = target.view() == control_;
    if (!control && target.view() != media_) return blocked_;
    ComPtr<ICoreWebView2HttpRequestHeaders> request_headers;
    if (FAILED(request->get_Headers(&request_headers)) || !request_headers) return blocked_;
    for (const auto name : {L"Authorization", L"Cookie"}) {
        BOOL present = FALSE;
        if (FAILED(request_headers->Contains(name, &present)) || (present && FAILED(request_headers->RemoveHeader(name)))) return blocked_;
    }
    const auto checked = current();
    if (!checked || !checked->completed || !allow(control ? Action::control_socket : Action::media_socket, true,
        control ? control_pin_ : media_pin_) || !open() || revoked_ || phase_ != Phase::active) return blocked_;
    return std::nullopt;
}

bool Surface::State::features() {
    EventRegistrationToken token{};
    ComPtr<ICoreWebView2_27> view;
    return SUCCEEDED(view_.As(&view)) &&
        SUCCEEDED(view->add_ScreenCaptureStarting(Callback<ICoreWebView2ScreenCaptureStartingEventHandler>(
            [](ICoreWebView2*, ICoreWebView2ScreenCaptureStartingEventArgs* args) -> HRESULT {
                const auto handled = args->put_Handled(TRUE);
                const auto canceled = args->put_Cancel(TRUE);
                return FAILED(handled) ? handled : canceled;
            }).Get(), &token)) &&
        SUCCEEDED(view->add_NewWindowRequested(Callback<ICoreWebView2NewWindowRequestedEventHandler>(
            [](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT { return args->put_Handled(TRUE); }
            ).Get(), &token)) &&
        SUCCEEDED(view->add_LaunchingExternalUriScheme(Callback<ICoreWebView2LaunchingExternalUriSchemeEventHandler>(
            [](ICoreWebView2*, ICoreWebView2LaunchingExternalUriSchemeEventArgs* args) -> HRESULT { return args->put_Cancel(TRUE); }
            ).Get(), &token)) &&
        SUCCEEDED(view->add_DownloadStarting(Callback<ICoreWebView2DownloadStartingEventHandler>(
            [](ICoreWebView2*, ICoreWebView2DownloadStartingEventArgs* args) -> HRESULT {
                const auto canceled = args->put_Cancel(TRUE);
                const auto handled = args->put_Handled(TRUE);
                return FAILED(canceled) ? canceled : handled;
            }).Get(), &token)) &&
        SUCCEEDED(view->add_PermissionRequested(Callback<ICoreWebView2PermissionRequestedEventHandler>(
            [](ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs* args) -> HRESULT {
                ComPtr<ICoreWebView2PermissionRequestedEventArgs3> transient;
                const auto denied = args->put_State(COREWEBVIEW2_PERMISSION_STATE_DENY);
                return FAILED(denied) || FAILED(args->QueryInterface(IID_PPV_ARGS(&transient))) ? E_FAIL :
                    transient->put_SavesInProfile(FALSE);
            }).Get(), &token)) &&
        SUCCEEDED(view->add_BasicAuthenticationRequested(Callback<ICoreWebView2BasicAuthenticationRequestedEventHandler>(
            [](ICoreWebView2*, ICoreWebView2BasicAuthenticationRequestedEventArgs* args) -> HRESULT { return args->put_Cancel(TRUE); }
            ).Get(), &token)) &&
        SUCCEEDED(view->add_ClientCertificateRequested(Callback<ICoreWebView2ClientCertificateRequestedEventHandler>(
            [](ICoreWebView2*, ICoreWebView2ClientCertificateRequestedEventArgs* args) -> HRESULT {
                const auto canceled = args->put_Cancel(TRUE);
                const auto handled = args->put_Handled(TRUE);
                return FAILED(canceled) ? canceled : handled;
            }).Get(), &token)) &&
        SUCCEEDED(view->add_ProcessFailed(Callback<ICoreWebView2ProcessFailedEventHandler>(
            [weak = weak_from_this()](ICoreWebView2* sender, ICoreWebView2ProcessFailedEventArgs*) -> HRESULT {
                if (const auto self = weak.lock(); self && self->sender_is_view(sender)) self->fail("WebView2 process failed");
                return S_OK;
            }).Get(), &token));
}

void Surface::State::receive(ICoreWebView2WebMessageReceivedEventArgs* args) {
    if (!open() || !navigation_id_ || !script_served_) return;
    Text source, json;
    if (FAILED(args->get_Source(&source.raw)) || source.view() != page || FAILED(args->get_WebMessageAsJson(&json.raw))) return;
    const auto wire = wire_text(json.raw);
    if (!wire || !current()) return;
    if (!loaded_) {
        if (*wire == "H2 READY" && !ready_early_) ready_early_ = true;
        else fail("bridge before completed page");
        return;
    }
    accept(*wire);
}

void Surface::State::accept(std::string_view wire) {
    const auto m = decode(wire, Sender::web, package_.manifest);
    if (!m) { fail("invalid host bridge data"); return; }
    // A local COM post can pump callbacks. Its own reply must wait for the successful COM return.
    if ((posting_ == Kind::prepare && m->kind == Kind::prepared) || (posting_ == Kind::stop && m->kind == Kind::drain) ||
        (posting_ == Kind::drained && m->kind == Kind::ended)) {
        if (deferred_) fail("duplicate bridge reply during post");
        else deferred_ = wire;
        return;
    }
    const bool cleanup = m->kind == Kind::released || m->kind == Kind::drain || m->kind == Kind::ended;
    const auto checked = current();
    if (!checked || !checked->completed || !allow(cleanup ? Action::cleanup : Action::message, true, wire) || !open()) return;
    if (m->kind == Kind::ready) {
        if (phase_ != Phase::initial || revoked_) { fail("unexpected host readiness"); return; }
        phase_ = Phase::waiting;
    } else {
        if (m->run != run_ || phase_ == Phase::ended) { fail("unexpected host run"); return; }
        switch (m->kind) {
            case Kind::prepared:
                if (phase_ != Phase::preparing || revoked_) { fail("unexpected host preparation"); return; }
                phase_ = Phase::prepared;
                break;
            case Kind::grant: case Kind::frame: case Kind::input:
                if (phase_ != Phase::active || revoked_) return;
                break;
            case Kind::released:
                if (!slot_.release(m->numbers[0])) { fail("unexpected buffer release"); return; }
                finish_released_buffer();
                break;
            case Kind::drain:
                if (!drain_.empty() || phase_ == Phase::drained) { fail("unexpected host drain"); return; }
                revoke();
                drain_ = m->fields[0];
                break;
            case Kind::ended:
                if (phase_ != Phase::drained || !slot_.drained() || shared_) { fail("unexpected host completion"); return; }
                phase_ = Phase::ended;
                break;
            default: return;
        }
    }
    if (open()) callbacks_.message(*checked, wire);
}

std::unique_ptr<Surface> Surface::create(HWND panel, std::uint64_t generation, std::string attempt, Callbacks callbacks) {
    if (!panel || !generation || !tunnel_foreground::nonce_valid(attempt) || !callbacks.authorize || !callbacks.message || !sta()) return {};
    auto package = read_package(GetModuleHandleW(nullptr));
    if (!package) return {};
    return std::unique_ptr<Surface>(new Surface(std::make_shared<State>(panel, generation, std::move(attempt),
                                                                    std::move(callbacks), std::move(*package))));
}

Surface::~Surface() {
    try { state_->close(); state_->poll_cleanup(); }
    catch (...) { /* Preserve the profile if the ownership or exit evidence cannot be retained. */ }
}
bool Surface::start() { const auto state = state_; return state->start(); }
std::optional<Page> Surface::current() const { const auto state = state_; return state->current(); }
const char* Surface::failure() const { return state_->failure(); }
bool Surface::post(std::string_view command) { const auto state = state_; return state->post(std::string(command)); }
PixelPost Surface::post_pixels(std::string_view metadata, std::shared_ptr<const std::vector<std::uint8_t>> rgba) {
    const auto state = state_;
    return state->pixels(std::string(metadata), std::move(rgba));
}
void Surface::revoke() { state_->revoke(); }
void Surface::close() { const auto state = state_; state->close(); }
Cleanup Surface::poll_cleanup() { const auto state = state_; return state->poll_cleanup(); }

} // namespace frontera::staff_web
