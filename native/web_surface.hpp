#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <objbase.h>
#include <unknwn.h>
#include <WebView2.h>
#include <wrl/client.h>

#include <filesystem>
#include <functional>
#include <span>

#include "protocol.hpp"
#include "managed_host.hpp"

namespace frontera {

class WebSurface {
public:
    struct Events {
        // Receives a page packet with the snapshot that `ingress` returned as that message began to arrive.
        std::function<void(Packet, managed::Ingress)> packet;
        std::function<void()> ready;
        std::function<void()> failed;
        std::function<void(bool)> smoke_done;
        std::function<bool()> smoke_before_navigation{};
#ifdef FRONTERA_MANAGED_PANEL_SMOKE
        std::function<void(std::wstring_view)> panel_smoke_message{};
#endif
        // Asked once for each managed page message, before any WebView2 call for it, which can run a
        // callback. It must only read host state: no message is sent or dispatched inside it.
        std::function<managed::Ingress()> ingress{};
    };

    WebSurface(HWND window, std::filesystem::path ui, Events events, bool smoke = false, unsigned smoke_port = 0,
               std::optional<managed::RoutePins> route = std::nullopt);
    ~WebSurface();
    WebSurface(const WebSurface&) = delete;
    WebSurface& operator=(const WebSurface&) = delete;

    bool start();
    void layout(RECT bounds, bool visible);
    bool send(const wchar_t* packet);
    // `permitted` reads the access behind a post. It must not call WebView2 or run a callback.
    // Here it is asked before the page check and again directly before the ticket is posted.
    bool send_managed_begin(const wchar_t* packet, const std::function<bool()>& permitted);
    void end_managed();
    bool current() const;
    bool managed_rendering() const;
    // Here `permitted` is asked before any pixel is copied and again directly before the post. Once a
    // managed frame has asked for its buffer, a failure calls `refused` at once: after a rejected copy
    // is wiped, and before the buffer is closed or released, which can run a callback. An attended
    // frame never calls it. Neither ask ends anything: `posting` runs only on the post itself, directly before
    // the buffer is posted. Like `permitted`, it must not call WebView2 or run a callback.
    bool send_frame(std::span<const std::uint8_t> pixels, const std::function<bool()>& permitted = {},
                    const std::function<void()>& refused = {}, const std::function<void()>& posting = {});
    // Posts managed idle only while the page is delivered. `permitted` is asked after the view's own
    // check, directly before the post. Final messages after a stop still go through send().
    bool send_managed_idle(const std::function<bool()>& permitted);
    void close();
    bool remove_profile();
#ifdef FRONTERA_MANAGED_PANEL_SMOKE
    bool start_panel_smoke();
#endif

private:
    bool configure();
    bool secure_settings();
    bool lock_navigation();
    bool lock_resources();
    bool lock_features();
    void page_loaded();
    void smoke_page();
    void receive(ICoreWebView2WebMessageReceivedEventArgs* args);
    bool open() const;
    bool trusted() const;
    void fail();

    HWND window_;
    std::filesystem::path ui_;
    std::filesystem::path profile_;
    Events events_;
    bool smoke_;
    unsigned smoke_port_;
    const bool managed_;
    const std::wstring managed_socket_;
    managed::Page managed_page_ = managed::Page::loading;
    bool smoke_stop_armed_ = false;
    UINT32 browser_pid_ = 0;
    bool watching_browser_ = false;
    bool browser_requested_ = false;
    bool browser_exited_ = false;
    EventRegistrationToken browser_exit_token_{};
    bool closed_ = false;
    bool failed_ = false;
    bool navigating_ = false;
    bool loaded_ = false;
    RECT bounds_{};
    bool visible_ = false;
    Microsoft::WRL::ComPtr<ICoreWebView2Environment12> environment_;
    Microsoft::WRL::ComPtr<ICoreWebView2Controller> controller_;
    Microsoft::WRL::ComPtr<ICoreWebView2_22> web_;
};

} // namespace frontera
