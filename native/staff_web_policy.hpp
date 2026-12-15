#pragma once

#include "tunnel_web_protocol.hpp"

#include <span>

namespace frontera::staff_web {

using tunnel_web::Kind;
using tunnel_web::Sender;
using tunnel_web::Time;

inline constexpr auto page = L"https://frontera-host.invalid/staff-tunnel-host.html";
inline constexpr auto script = L"https://frontera-host.invalid/staff-tunnel-host.js";
inline constexpr std::string_view control_path = "/frontera/v2/control";
inline constexpr std::string_view media_path = "/frontera/v2/media";
inline constexpr unsigned manifest_resource = 42003, script_resource = 42004;
inline constexpr std::size_t maximum_manifest = 768, maximum_script = 1'048'576;
using Digest = std::array<std::uint8_t, 32>;

inline bool domain_suffix(std::string_view host, std::string_view suffix) {
    return host == suffix || (host.size() > suffix.size() && host.ends_with(suffix) && host[host.size() - suffix.size() - 1] == '.');
}

inline std::optional<tunnel_foreground::Endpoint> public_origin(std::string_view value, std::string_view scheme) {
    const auto endpoint = tunnel_foreground::parse_endpoint(value, scheme);
    if (!endpoint || endpoint->host == "127.0.0.1") return {};
    constexpr std::string_view reserved[]{"alt", "arpa", "corp", "example", "home", "internal", "intranet", "invalid",
        "lan", "local", "localdomain", "localhost", "loopback", "mail", "onion", "private", "test",
        "localtest.me", "lvh.me", "nip.io", "sslip.io", "traefik.me", "vcap.me", "xip.io",
        "home.arpa", "example.com", "example.net", "example.org"};
    if (std::any_of(std::begin(reserved), std::end(reserved), [&](auto suffix) { return domain_suffix(endpoint->host, suffix); }))
        return {};
    return endpoint;
}

struct Manifest {
    std::string viewer, socket;
    std::size_t bytes;
    Digest digest;
    bool wasm;
};

inline std::optional<Digest> digest_hex(std::string_view hex) {
    if (hex.size() != Digest{}.size() * 2) return {};
    constexpr std::string_view digits = "0123456789abcdef";
    Digest value{};
    for (std::size_t i = 0; i < value.size(); ++i) {
        const auto high = digits.find(hex[i * 2]);
        const auto low = digits.find(hex[i * 2 + 1]);
        if (high == digits.npos || low == digits.npos) return {};
        value[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return value;
}

inline std::optional<Manifest> parse_manifest(std::string_view text) {
    constexpr std::string_view version = "FRONTERA-STAFF-HOST-1\n";
    if (text.size() > maximum_manifest || !text.starts_with(version)) return {};
    text.remove_prefix(version.size());
    const auto next = [&](std::string_view field) {
        const auto end = text.find('\n');
        if (end == text.npos || !text.starts_with(field) || end <= field.size()) return std::string_view{};
        const auto value = text.substr(field.size(), end - field.size());
        text.remove_prefix(end + 1);
        return value;
    };
    const auto viewer = next("viewer=");
    const auto socket = next("socket=");
    const auto raw_bytes = next("bytes=");
    const auto digest = digest_hex(next("sha256="));
    const auto wasm = next("wasm=");
    const auto viewer_origin = public_origin(viewer, "https://");
    const auto socket_origin = public_origin(socket, "wss://");
    const auto bytes = tunnel_foreground::positive_number(raw_bytes);
    if (!text.empty() || !viewer_origin || !socket_origin || viewer_origin->host == socket_origin->host ||
        !bytes || *bytes > static_cast<Time>(maximum_script) || !digest || (wasm != "0" && wasm != "1")) return {};
    return Manifest{std::string(viewer), std::string(socket), static_cast<std::size_t>(*bytes), *digest, wasm == "1"};
}

inline std::optional<tunnel_web::Message> decode(std::string_view wire, Sender sender, const Manifest& package) {
    return tunnel_web::detail::decode_bridge(wire, sender, [&](auto socket) { return socket == package.socket; },
        [&](auto viewer, auto socket) { return viewer == package.viewer && socket == package.socket; });
}

inline std::optional<std::size_t> rgba_bytes(Time width, Time height) {
    if (width < 1 || width > tunnel_web::maximum_width || height < 1 || height > tunnel_web::maximum_height) return {};
    return static_cast<std::size_t>(width * height * 4);
}

class FrameSlot {
public:
    bool stage(Time frame) {
        if (state_ != State::empty || uncertain_ || frame <= last_ || frame > tunnel_web::maximum_wire_integer) return false;
        last_ = frame;
        state_ = State::staged;
        return true;
    }

    void abort_stage() { if (state_ == State::staged) state_ = State::empty; }

    bool issue() {
        if (state_ != State::staged) return false;
        state_ = State::posting;
        return true;
    }

    void returned(bool success) {
        if (state_ == State::posting) state_ = State::waiting;
        else if (state_ == State::early_release) state_ = State::released;
        if (!success) uncertain_ = true;
    }

    bool release(Time frame) {
        if (frame != last_) return false;
        if (state_ == State::posting) state_ = State::early_release;
        else if (state_ == State::waiting) state_ = State::released;
        else return false;
        return true;
    }

    bool close_released() {
        if (state_ != State::released) return false;
        state_ = State::empty;
        return true;
    }

    bool drained() const { return state_ == State::empty && !uncertain_; }

private:
    enum class State { empty, staged, posting, early_release, waiting, released };
    State state_ = State::empty;
    Time last_ = 0;
    bool uncertain_ = false;
};

} // namespace frontera::staff_web
