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
        std::function<void(Packet)> packet;
        std::function<void()> ready;
        std::function<void()> failed;
        std::function<void(bool)> smoke_done;
        std::function<bool()> smoke_before_navigation{};
#ifdef FRONTERA_MANAGED_PANEL_SMOKE
        std::function<void(std::wstring_view)> panel_smoke_message{};
#endif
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
    // frame never calls it.
    bool send_frame(std::span<const std::uint8_t> pixels, const std::function<bool()>& permitted = {},
                    const std::function<void()>& refused = {});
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
