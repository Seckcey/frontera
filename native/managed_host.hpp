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

enum class RequestStacking { show_topmost, restore_normal };

class RequestPresentation {
public:
    explicit constexpr RequestPresentation(Opening opening) : requested_(opening == Opening::request) {}

    template <class Position>
    bool present(Position position) {
        if (!requested_ || stopped_ || stacking_ != Stacking::initial) return false;
        stacking_ = Stacking::raising;
        const bool shown = position(RequestStacking::show_topmost);
        stacking_ = Stacking::raised;
        if (shown && !stopped_) return true;
        stopped_ = true;
        restore(position);
        return false;
    }

    template <class Position, class Show, class Confirm>
    bool show_verified_banner(Position position, Show show, Confirm confirm) {
        if (stopped_ || banner_attempted_ || (requested_ && stacking_ != Stacking::raised)) return false;
        banner_attempted_ = true;
        // Demoting the main window also demotes its owned popup. Show the popup only afterward.
        if (!restore(position) || stopped_) return false;
        showing_banner_ = true;
        const bool verified = show() && !stopped_ && confirm() && !stopped_;
        showing_banner_ = false;
        return verified;
    }

    template <class Position>
    void stop(Position position) {
        stopped_ = true;
        restore(position);
    }

    bool restore_failed() const { return stacking_ == Stacking::restore_failed; }
    bool changing() const { return stacking_ == Stacking::raising || stacking_ == Stacking::restoring || showing_banner_; }
    bool may_start() const { return !stopped_ && (!requested_ || stacking_ == Stacking::raised); }

private:
    enum class Stacking { initial, raising, raised, restoring, restored, restore_failed };

    template <class Position>
    bool restore(Position& position) {
        if (stacking_ == Stacking::initial || stacking_ == Stacking::restored) return true;
        // SetWindowPos may dispatch Stop inline. Let the outer placement finish before restoring.
        if (stacking_ != Stacking::raised) return false;
        stacking_ = Stacking::restoring;
        const bool restored = position(RequestStacking::restore_normal);
        stacking_ = restored ? Stacking::restored : Stacking::restore_failed;
        return restored;
    }

    const bool requested_;
    Stacking stacking_ = Stacking::initial;
    bool banner_attempted_ = false;
    bool showing_banner_ = false;
    bool stopped_ = false;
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
