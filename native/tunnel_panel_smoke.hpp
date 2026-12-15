#pragma once

#include "tunnel_smoke_profile.hpp"

#include <array>
#include <optional>

namespace frontera::tunnel_smoke {

enum class Scenario { startup_stop, idle_stop, preparing_stop, prepared_stop, preparation_expiry, watchdog, websocket_handshake };

struct WebSocketFixture {
    std::string socket, viewer, sid, binding, authority, control, media;
    std::array<unsigned char, 32> spki;
};

bool on_private_desktop(std::wstring_view expected);
bool run_panel(Scenario scenario, std::wstring_view desktop_name, std::optional<WebSocketFixture> handshake);

} // namespace frontera::tunnel_smoke
