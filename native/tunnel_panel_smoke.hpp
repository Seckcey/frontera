#pragma once

#include "tunnel_smoke_profile.hpp"

namespace frontera::tunnel_smoke {

enum class Scenario { startup_stop, idle_stop, preparing_stop, prepared_stop, preparation_expiry, watchdog };

bool on_private_desktop(std::wstring_view expected);
bool run_panel(Scenario scenario, std::wstring_view desktop_name);

} // namespace frontera::tunnel_smoke
