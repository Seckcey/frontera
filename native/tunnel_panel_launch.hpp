#pragma once

#include "foreground_protocol.hpp"
#include "tunnel_session_protocol.hpp"

namespace frontera::tunnel_panel {

inline constexpr std::wstring_view option = L"--frontera-tunnel-v2";
inline constexpr std::wstring_view pipe_prefix = L"\\\\.\\pipe\\8WestIT.Frontera.Foreground.v2.";
inline constexpr unsigned capability_resource = 42002;
#ifdef FRONTERA_STAFF_MEDIA
inline constexpr std::string_view capability = "FRONTERA-TUNNEL-2 STAFF-MEDIA 1";
#else
inline constexpr std::string_view capability = "FRONTERA-TUNNEL-2 PANEL-ONLY 1";
#endif
inline constexpr tunnel_foreground::Time offer_ms = 30'000;

enum class Route { legacy, panel, refused };

struct Arguments {
    Route route = Route::legacy;
    std::string attempt;
    std::string rendezvous;
};

inline std::string launch_nonce(std::wstring_view value) {
    if (value.size() != 32 || !std::all_of(value.begin(), value.end(), [](wchar_t c) {
        return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f');
    })) return {};
    std::string ascii;
    for (const auto c : value) ascii.push_back(static_cast<char>(c));
    if (!tunnel_foreground::nonce_valid(ascii)) ascii.clear();
    return ascii;
}

inline Arguments select_launch(int count, const wchar_t* const* args) {
    for (int index = 1; index < count; ++index) {
        if (!foreground::resembles_managed_option(args[index], L"fronteratunnel")) continue;
        if (index != 1 || count != 4 || args[1] != option) return {Route::refused, {}, {}};
        auto attempt = launch_nonce(args[2]);
        auto rendezvous = launch_nonce(args[3]);
        if (attempt.empty() || rendezvous.empty() || attempt == rendezvous) return {Route::refused, {}, {}};
        return {Route::panel, std::move(attempt), std::move(rendezvous)};
    }
    return {};
}

} // namespace frontera::tunnel_panel
