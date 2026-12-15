#pragma once

#include "tunnel_smoke_profile.hpp"
#include "tunnel_web_protocol.hpp"

#include <functional>
#include <memory>

namespace frontera::tunnel_smoke {

// One WebView generation on the fixture STA. BEGIN and socket access require the test pin.
class TunnelWebSurface {
public:
    struct Page {
        std::uint64_t generation;
        bool completed;
    };

    using Spki = std::array<unsigned char, 32>;

    explicit TunnelWebSurface(HWND viewport, std::uint64_t generation, std::string socket, std::optional<Spki> pin);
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
