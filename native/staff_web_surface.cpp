#include "staff_web_surface.hpp"
#include "staff_web_identity.hpp"
#include "staff_web_proof_state.hpp"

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

Time current_unix_ms() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr std::uint64_t unix_epoch_100ns = 116444736000000000ULL;
    if (uli.QuadPart <= unix_epoch_100ns) return 0;
    const auto ms = (uli.QuadPart - unix_epoch_100ns) / 10'000ULL;
    return ms <= static_cast<std::uint64_t>(tunnel_web::maximum_wire_integer) ? static_cast<Time>(ms) : 0;
}

} // namespace

class Surface::State : public std::enable_shared_from_this<State> {
public:
    State(HWND panel, HWND viewport, std::uint64_t generation, std::string attempt, Callbacks callbacks, Package package)
        : panel_(panel), viewport_(viewport), thread_(GetCurrentThreadId()), generation_(generation),
          attempt_(std::move(attempt)), callbacks_(std::move(callbacks)), package_(std::move(package)),
          control_pin_(package_.manifest.socket + std::string(control_path)),
          media_pin_(package_.manifest.socket + std::string(media_path)),
          control_(wide(control_pin_)), media_(wide(media_pin_)),
          proof_(package_.manifest, attempt_) {}

    bool start() {
        if (!on_sta() || started_ || closing_) return false;
        started_ = true;
        if (!clipped() || !clean_webview_runtime() || !allow(Action::startup, false, attempt_) || !prepare_profile())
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
        return Page{generation_, proof_.loaded()};
    }

    const char* failure() const { return on_sta() ? failure_ : "wrong owner thread"; }

    std::string socket_origin() const { return on_sta() ? package_.manifest.socket : std::string{}; }

    void pulse() {
        if (!on_sta() || !pulses_.due(GetTickCount64()) || !open() || !proof_.pulse_allowed(current_unix_ms())) return;
        const auto view = view_;
        const auto checked = current();
        if (!checked || !checked->completed || !allow(Action::message, true, {}) ||
            !open() || view_.Get() != view.Get() || !proof_.pulse_allowed(current_unix_ms())) return;
        const auto wire = pulses_.next(proof_.run(), GetTickCount64());
        // A missed wake-up is harmless. The existing timers and independent
        // expiry watchdog continue to run even if the renderer never replies.
        if (!wire.empty()) (void)view->PostWebMessageAsString(wide(wire).c_str());
    }

    PulseSample sample() const { return on_sta() ? pulses_.sample(GetTickCount64()) : PulseSample{}; }

    bool post(std::string_view wire, bool* dispatched) {
        if (dispatched) *dispatched = false;
        if (!on_sta()) return false;
        const auto cmd = decode_outgoing(wire, package_.manifest);
        if (!cmd) return false;
        if (cmd->is_stop()) revoke();
        if (cmd->is_idle() && !proof_.observe_time(current_unix_ms())) return false;
        const auto action = proof_.outgoing_action(*cmd, current_unix_ms());
        if (!action) return false;
        const auto checked = current();
        if (!checked || !checked->completed || !open()) return false;
        const auto view = view_;
        if (!view) return false;
        const auto text = wide(wire);
        if ((cmd->is_idle() && !proof_.observe_time(current_unix_ms())) ||
            proof_.outgoing_action(*cmd, current_unix_ms()) != action) return false;
        if (!allow(*action, true, wire)) return false;
        if (!open() || view_.Get() != view.Get() ||
            !proof_.begin_outgoing_post(*cmd, current_unix_ms())) return false;
        const auto result = view->PostWebMessageAsString(text.c_str());
        if (dispatched) *dispatched = SUCCEEDED(result);
        const auto post_page = SUCCEEDED(result) ? current() : std::optional<Page>{};
        const bool com_ok = SUCCEEDED(result) && open() && post_page && post_page->completed;
        proof_.finish_outgoing_post(*cmd, com_ok, current_unix_ms());
        if (!com_ok) return fail("native bridge write");
        replay_deferred();
        return open() && proof_.outgoing_result(cmd->kind);
    }

    PixelPost pixels(std::string_view wire, std::shared_ptr<const std::vector<std::uint8_t>> rgba) {
        if (!on_sta() || !rgba || proof_.post_busy()) return PixelPost::not_posted;
        const auto checked = current();
        if (!checked || !checked->completed) return PixelPost::not_posted;
        const auto bytes = proof_.stage_pixels(wire, rgba->size(), current_unix_ms());
        if (!bytes) return PixelPost::not_posted;
        const auto environment = environment_;
        const auto view = view_;
        if (!environment || !view) {
            abort_buffer(nullptr, "shared RGBA allocation");
            return PixelPost::not_posted;
        }
        ComPtr<ICoreWebView2SharedBuffer> buffer;
        UINT64 length = 0;
        BYTE* target = nullptr;
        if (FAILED(environment->CreateSharedBuffer(*bytes, &buffer)) || !buffer || FAILED(buffer->get_Size(&length)) ||
            length != *bytes || FAILED(buffer->get_Buffer(&target)) || !target) {
            abort_buffer(buffer, "shared RGBA allocation");
            return PixelPost::not_posted;
        }
        ComPtr<ICoreWebView2SharedBuffer> retained = buffer;
        std::wstring json(1, L'"');
        json.append(wide(wire)).push_back(L'"');
        const auto pre_copy = current();
        if (!pre_copy || !pre_copy->completed || !open() || shared_ || view_.Get() != view.Get() ||
            !proof_.staged_pixels_live(current_unix_ms())) {
            abort_buffer(buffer, nullptr);
            return PixelPost::not_posted;
        }
        std::memcpy(target, rgba->data(), *bytes);
        const auto post_auth = current();
        if (!post_auth || !post_auth->completed || !open() || shared_ || view_.Get() != view.Get() ||
            !proof_.staged_pixels_live(current_unix_ms()) ||
            !allow(Action::pixels, true, wire) ||
            !open() || shared_ || view_.Get() != view.Get() || !proof_.issue_staged_pixels(current_unix_ms())) {
            SecureZeroMemory(target, *bytes);
            abort_buffer(buffer, nullptr);
            return PixelPost::not_posted;
        }
        shared_.Swap(retained);
        const auto posted = SUCCEEDED(view->PostSharedBufferToScript(buffer.Get(), COREWEBVIEW2_SHARED_BUFFER_ACCESS_READ_ONLY,
                                                                    json.c_str()));
        proof_.finish_pixels_post(posted, current_unix_ms());
        if (!posted) {
            if (proof_.try_close_released_buffer()) {
                auto released_buffer = std::exchange(shared_, {});
                const bool closed = released_buffer && SUCCEEDED(released_buffer->Close());
                proof_.complete_buffer_close(closed, current_unix_ms());
            }
            fail("uncertain shared-buffer post");
            return PixelPost::unknown;
        }
        if (!open()) {
            if (!closing_ && !failure_) fail("borrowed viewport invalid");
            else flush_buffer_closed();
            return PixelPost::posted;
        }
        finish_released_buffer();
        flush_buffer_closed();
        return PixelPost::posted;
    }

    void revoke() {
        if (!on_sta()) return;
        proof_.revoke();
    }

    void close() {
        if (!on_sta() || closing_) return;
        proof_.on_close();
        closing_ = true;
        close_deadline_ = GetTickCount64() + 10'000;
        if (controller_) controller_->Close();
        view_.Reset();
        controller_.Reset();
        html_.Reset();
        javascript_.Reset();
        blocked_.Reset();
        flush_buffer_closed();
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
    bool on_sta() const { return GetCurrentThreadId() == thread_; }
    bool open() const { return on_sta() && !closing_ && !failure_ && view_ && controller_ && clipped(); }
    bool sender_is_view(ICoreWebView2* sender) const {
        const auto view = view_;
        return same_com_identity(sender, view.Get()) && view_;
    }

    bool fail(const char* why) {
        proof_.mark_failed(why);
        if (!closing_ && !failure_) {
            failure_ = why;
            close();
        } else {
            flush_buffer_closed();
        }
        return false;
    }

    bool allow(Action action, bool complete, std::string_view detail) const {
        try { return callbacks_.authorize(action, Page{generation_, complete}, detail); }
        catch (...) { return false; }
    }

    void deliver(Page page_info, std::string_view wire) {
        if (!open()) return;
        try { callbacks_.message(page_info, wire); }
        catch (...) { fail("bridge message callback"); }
    }

    void emit_buffer_closed(BufferCloseNotice notice) {
        if (!on_sta()) return;
        try {
            callbacks_.buffer_closed(BufferClosed{
                Page{generation_, proof_.loaded()},
                std::move(notice.run),
                notice.capture_grant,
                notice.frame_id,
                notice.disposition,
            });
        } catch (...) {
            fail("buffer close callback");
        }
    }

    void flush_buffer_closed() {
        while (auto notice = proof_.take_buffer_close_notice()) {
            emit_buffer_closed(std::move(*notice));
        }
    }

    bool clipped() const {
        return inspect_borrowed_viewport(panel_, viewport_, thread_);
    }

    bool prepare_profile() {
        return clipped() && profile_.create() && clipped();
    }

    void abort_buffer(const ComPtr<ICoreWebView2SharedBuffer>& buffer, const char* failure_reason) {
        const bool closed_ok = !buffer || SUCCEEDED(buffer->Close());
        proof_.abort_staged_pixels(closed_ok);
        if (!closed_ok) fail("unposted buffer close");
        else if (failure_reason) fail(failure_reason);
        flush_buffer_closed();
    }

    void finish_released_buffer() {
        if (!proof_.try_close_released_buffer()) return;
        auto buffer = std::exchange(shared_, {});
        const bool closed = buffer && SUCCEEDED(buffer->Close());
        if (!proof_.complete_buffer_close(closed, current_unix_ms())) {
            fail("released buffer close");
            return;
        }
        flush_buffer_closed();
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
                    (!self->browser_pid_ || self->browser_pid_ == pid)) {
                    self->exited_pid_ = pid;
                    if (self->browser_pid_ == pid && !self->closing_) self->fail("WebView2 browser process exited");
                }
                return S_OK;
            }).Get(), &exit_token_));
        if (!watching_ || closing_ || !clipped()) { fail("browser exit tracking"); return; }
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
        HWND parent_window = nullptr;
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
            SUCCEEDED(native_controller->get_ParentWindow(&parent_window)) && parent_window == viewport_ &&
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
                    if (const auto self = weak.lock(); self && self->sender_is_view(sender) && self->proof_.loaded() && !self->current())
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
        if (proof_.loaded() || FAILED(args->get_NavigationId(&id)) || id != navigation_id_ || FAILED(args->get_IsSuccess(&success)) ||
            !success || !html_served_ || !script_served_ || !current()) { fail("embedded page did not load"); return; }
        if (proof_.on_navigation_completed()) accept("H2 READY PROOF1");
    }

    bool resources();
    bool features();
    std::optional<ComPtr<ICoreWebView2WebResourceResponse>> resource(ICoreWebView2WebResourceRequestedEventArgs* args);
    void receive(ICoreWebView2WebMessageReceivedEventArgs* args);
    void replay_deferred();
    void accept(std::string_view wire, ProofState::OrderLease order_lease = {}, bool from_replay = false);

    const HWND panel_;
    const HWND viewport_;
    const DWORD thread_;
    const std::uint64_t generation_;
    const std::string attempt_;
    const Callbacks callbacks_;
    const Package package_;
    const std::string control_pin_, media_pin_;
    const std::wstring control_, media_;
    PrivateProfile profile_;
    Handle browser_;
    ComPtr<ICoreWebView2Environment12> environment_;
    ComPtr<ICoreWebView2Controller> controller_;
    ComPtr<ICoreWebView2_22> view_;
    ComPtr<ICoreWebView2WebResourceResponse> html_, javascript_, blocked_;
    ComPtr<ICoreWebView2SharedBuffer> shared_;
    std::shared_ptr<std::atomic<Cleanup>> retirement_;
    EventRegistrationToken exit_token_{};
    ProofState proof_;
    PulseTracker pulses_;
    const char* failure_ = nullptr;
    UINT64 navigation_id_ = 0, close_deadline_ = 0;
    UINT32 browser_pid_ = 0, exited_pid_ = 0;
    bool started_ = false, environment_pending_ = false, controller_requested_ = false, controller_pending_ = false;
    bool watching_ = false, html_served_ = false, script_served_ = false, closing_ = false;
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
    if (kind != COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET || !proof_.sockets_allowed(current_unix_ms()) || !proof_.loaded()) return blocked_;
    const bool control = target.view() == control_;
    if (!control && target.view() != media_) return blocked_;
    ComPtr<ICoreWebView2HttpRequestHeaders> request_headers;
    if (FAILED(request->get_Headers(&request_headers)) || !request_headers) return blocked_;
    for (const auto name : {L"Authorization", L"Cookie"}) {
        BOOL present = FALSE;
        if (FAILED(request_headers->Contains(name, &present)) || (present && FAILED(request_headers->RemoveHeader(name)))) return blocked_;
    }
    const auto checked = current();
    if (!checked || !checked->completed || !open() || !proof_.sockets_allowed(current_unix_ms()) ||
        !allow(control ? Action::control_socket : Action::media_socket, true, control ? control_pin_ : media_pin_) ||
        !open() || !proof_.sockets_allowed(current_unix_ms())) return blocked_;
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
    if (!wire) return;
    if (!proof_.loaded()) {
        if (!current()) return;
        if (!proof_.loaded()) {
            if (proof_.on_early_message(*wire) == Decision::fail) {
                const auto reason = proof_.failure_reason();
                fail(reason ? reason : "bridge before completed page");
            }
            return;
        }
    }
    if (wire->starts_with("H2 SAMPLE ")) {
        if (!proof_.pulse_allowed(current_unix_ms())) return;
        const auto checked = current();
        if (checked && checked->completed && allow(Action::message, true, *wire) &&
            open() && proof_.pulse_allowed(current_unix_ms())) {
            pulses_.record(*wire, proof_.run(), GetTickCount64());
        }
        return;
    }
    accept(*wire);
}

void Surface::State::replay_deferred() {
    while (open()) {
        auto deferred = proof_.take_deferred_reply();
        if (!deferred) break;
        accept(deferred->wire, std::move(deferred->order_lease), true);
    }
    if (!open()) proof_.clear_deferred_replies();
}

void Surface::State::accept(std::string_view wire, ProofState::OrderLease order_lease, bool from_replay) {
    if (!from_replay && !order_lease) {
        auto start = proof_.begin_incoming(wire, current_unix_ms());
        if (start.decision == Decision::defer || start.decision == Decision::reject) return;
        if (start.decision == Decision::fail) {
            fail(start.reason ? start.reason : "invalid host bridge data");
            return;
        }
        order_lease = std::move(start.lease);
    }
    bool had_order_lease = static_cast<bool>(order_lease);
    struct ScopeCleanup {
        ProofState::OrderLease& lease;
        ~ScopeCleanup() { lease.release(); }
    } cleanup{order_lease};
    const auto finish_order = [&] {
        order_lease.release();
        if (had_order_lease && !from_replay) {
            if (open()) replay_deferred();
            else proof_.clear_deferred_replies();
        }
    };
    const auto checked = current();
    if (!checked || !checked->completed) {
        finish_order();
        return;
    }
    const auto plan = proof_.prepare_incoming(wire, current_unix_ms(), order_lease.token());
    if (plan.order_token) {
        order_lease.adopt(proof_, plan.order_token);
        had_order_lease = true;
    }
    if (plan.decision == Decision::defer || plan.decision == Decision::reject) {
        finish_order();
        return;
    }
    if (plan.decision == Decision::fail) {
        order_lease.release();
        fail(plan.reason ? plan.reason : "invalid host bridge data");
        return;
    }
    if (!allow(plan.action, true, wire) || !open()) {
        finish_order();
        return;
    }
    const auto rechecked = current();
    if (!rechecked || !rechecked->completed) {
        finish_order();
        return;
    }
    const auto committed = proof_.commit_incoming(plan, current_unix_ms());
    if (committed == Decision::fail) {
        order_lease.release();
        const auto reason = proof_.failure_reason();
        fail(reason ? reason : "invalid host bridge data");
        return;
    }
    if (committed != Decision::accept) {
        finish_order();
        return;
    }
    order_lease.release();
    deliver(*rechecked, wire);
    if (plan.message.bridge && plan.message.bridge->kind == Kind::released) {
        if (!open()) {
            if (!closing_ && !failure_) fail("borrowed viewport invalid");
            else flush_buffer_closed();
        } else {
            finish_released_buffer();
        }
    }
    if (had_order_lease && !from_replay) {
        if (open()) replay_deferred();
        else proof_.clear_deferred_replies();
    }
}

std::unique_ptr<Surface> Surface::create(HWND panel, HWND viewport, std::uint64_t generation,
                                         std::string attempt, Callbacks callbacks) {
    if (!panel || !viewport || !generation || !tunnel_foreground::nonce_valid(attempt) ||
        !callbacks.authorize || !callbacks.message || !callbacks.buffer_closed || !sta() ||
        !inspect_borrowed_viewport(panel, viewport, GetCurrentThreadId())) return {};
    auto package = read_package(GetModuleHandleW(nullptr));
    if (!package) return {};
    return std::unique_ptr<Surface>(new Surface(std::make_shared<State>(panel, viewport, generation, std::move(attempt),
                                                                    std::move(callbacks), std::move(*package))));
}

Surface::~Surface() {
    try { state_->close(); state_->poll_cleanup(); }
    catch (...) { /* Preserve the profile if the ownership or exit evidence cannot be retained. */ }
}
bool Surface::start() { const auto state = state_; return state->start(); }
std::optional<Page> Surface::current() const { const auto state = state_; return state->current(); }
const char* Surface::failure() const { return state_->failure(); }
std::string Surface::socket_origin() const { return state_->socket_origin(); }
void Surface::pulse() { const auto state = state_; state->pulse(); }
PulseSample Surface::sample() const { return state_->sample(); }
bool Surface::post(std::string_view command, bool* dispatched) {
    const auto state = state_;
    return state->post(std::string(command), dispatched);
}
PixelPost Surface::post_pixels(std::string_view metadata, std::shared_ptr<const std::vector<std::uint8_t>> rgba) {
    const auto state = state_;
    return state->pixels(std::string(metadata), std::move(rgba));
}
void Surface::revoke() { state_->revoke(); }
void Surface::close() { const auto state = state_; state->close(); }
Cleanup Surface::poll_cleanup() { const auto state = state_; return state->poll_cleanup(); }

} // namespace frontera::staff_web
