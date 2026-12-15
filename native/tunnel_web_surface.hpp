#pragma once

#include "tunnel_smoke_profile.hpp"
#include "tunnel_web_protocol.hpp"

#include <functional>
#include <memory>

namespace frontera::tunnel_smoke {

// One WebView generation on the fixture STA. Only PREPARE and cleanup can be posted
// by this revision. The selected loopback socket is data for PREPARE and the host meta.
class TunnelWebSurface {
public:
    struct Page {
        std::uint64_t generation;
        bool completed;
    };

    explicit TunnelWebSurface(HWND viewport, std::uint64_t generation, std::string socket);
    ~TunnelWebSurface();
    TunnelWebSurface(const TunnelWebSurface&) = delete;
    TunnelWebSurface& operator=(const TunnelWebSurface&) = delete;

    bool start();
    std::optional<Page> current() const;
    std::optional<std::string> take_message();
    const char* failure() const;
    bool post(tunnel_web::Kind kind, const std::function<std::string(Page)>& authorize);
    bool shutdown();

private:
    class State;
    std::shared_ptr<State> state_;
};

} // namespace frontera::tunnel_smoke
