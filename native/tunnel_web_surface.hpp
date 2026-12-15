#pragma once

#include "tunnel_smoke_profile.hpp"
#include "tunnel_web_media.hpp"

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
    // Media cleanup ingress is authenticated by the surface before invoking the observer on this STA.
    bool set_media_cleanup_handler(std::function<void(std::string_view)> handler);
    std::unique_ptr<tunnel_web::SyntheticBuffer> allocate_synthetic_buffer();
    tunnel_web::PixelPost post_synthetic_pixels(tunnel_web::SyntheticBuffer& target,
        const tunnel_web::AuthorizeMediaPost& authorize);
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    struct FixtureTrace {
        std::uint64_t posts = 0, closes = 0;
        tunnel_web::Time posted_frame = 0, closed_frame = 0;
    };
    FixtureTrace fixture_trace() const;
    bool arm_fixture_fault(std::string_view run, std::string_view nonce, std::string_view mode);
#endif
    bool shutdown();

private:
    class State;
    std::shared_ptr<State> state_;
};

} // namespace frontera::tunnel_smoke
