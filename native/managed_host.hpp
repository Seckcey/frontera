#pragma once

#include "session_protocol.hpp"
#include "ui_bundle.hpp"
#include "protocol.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace frontera::managed {

inline constexpr auto waiting_page = L"https://frontera-host.invalid/managed.html";

struct RoutePins {
    std::wstring_view origin;
    std::wstring_view relay;

    constexpr bool configured() const { return origin.starts_with(L"https://") && !relay.empty(); }
};

constexpr auto top_page(bool managed) { return managed ? waiting_page : ui_start_page; }

constexpr std::wstring_view bundled_url(bool managed, std::wstring_view url) {
    if (managed && url == ui_start_page) return {};
    return managed && url == waiting_page ? std::wstring_view(ui_start_page) : url;
}

inline std::wstring signal_socket(const RoutePins& route) {
    if (!route.configured()) return {};
    return std::wstring(L"wss://").append(route.origin.substr(8)).append(L"/ws");
}

constexpr bool permits_signal(std::wstring_view url, std::wstring_view pinned_socket, bool delivered) {
    return delivered && !pinned_socket.empty() && url == pinned_socket;
}

enum class Page { loading, waiting, delivered, ended };

constexpr bool permits_packet(Page page, PacketType packet) {
    return page == Page::delivered || (page != Page::ended && packet == PacketType::stop);
}

class Handoff {
public:
    constexpr std::optional<Role> role() const { return role_; }
    constexpr bool permits_pulse(std::optional<Role> role) const { return !stopped_ && role == role_; }
    constexpr bool has_ticket() const { return !stopped_ && role_.has_value(); }
    constexpr bool begin(Role role) {
        if (stopped_ || role_ || (role != Role::staff && role != Role::assigned)) return false;
        role_ = role;
        return true;
    }
    constexpr void stop() { stopped_ = true; }

private:
    std::optional<Role> role_;
    bool stopped_ = false;
};

class WindowLifetime {
public:
    constexpr WindowLifetime(Opening opening, std::uint64_t opened_at) : opening_(opening), opened_at_(opened_at) {}
    constexpr Opening opening() const { return opening_; }

    constexpr bool begin_expired(bool begun, std::uint64_t now) const {
        return opening_ == Opening::request && !begun && elapsed(opened_at_, now, 15'000);
    }

    constexpr bool complete_stop(std::uint64_t now, bool capture_finished, bool input_released) {
        if (completed_at_ || !capture_finished || !input_released) return false;
        completed_at_ = now;
        return true;
    }

    constexpr bool close_due(std::uint64_t now) const {
        return completed_at_ && elapsed(*completed_at_, now, 8'000);
    }

private:
    static constexpr bool elapsed(std::uint64_t start, std::uint64_t now, std::uint64_t duration) {
        return now >= start && now - start >= duration;
    }

    const Opening opening_;
    const std::uint64_t opened_at_;
    std::optional<std::uint64_t> completed_at_;
};

inline std::wstring begin_message(Role role, std::string_view session, std::string_view key, const RoutePins& route) {
    if (!route.configured() || !canonical_token(session, 16) || !canonical_token(key, 32)) return {};
    if (role != Role::staff && role != Role::assigned) return {};
    std::wstring message = role == Role::staff ? L"MANAGED STAFF " : L"MANAGED ASSIGNED ";
    message.reserve(message.size() + session.size() + key.size() + route.origin.size() + route.relay.size() + 3);
    message.append(session.begin(), session.end()).append(1, L' ').append(key.begin(), key.end())
        .append(1, L' ').append(route.origin).append(1, L' ').append(route.relay);
    return message;
}

} // namespace frontera::managed
