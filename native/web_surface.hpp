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
    };

    WebSurface(HWND window, std::filesystem::path ui, Events events, bool smoke = false, unsigned smoke_port = 0,
               std::optional<managed::RoutePins> route = std::nullopt);
    ~WebSurface();
    WebSurface(const WebSurface&) = delete;
    WebSurface& operator=(const WebSurface&) = delete;

    bool start();
    void layout(RECT bounds, bool visible);
    bool send(const wchar_t* packet);
    bool send_managed_begin(const wchar_t* packet);
    void end_managed();
    bool current() const;
    bool send_frame(std::span<const std::uint8_t> pixels);
    void close();
    bool remove_profile();

private:
    bool configure();
    bool secure_settings();
    bool lock_navigation();
    bool lock_resources();
    bool lock_features();
    void page_loaded();
    void smoke_page();
    void receive(ICoreWebView2WebMessageReceivedEventArgs* args);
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
