#pragma once

// What one input event asks for, read out of its one allowed spelling, and how many of them may come. The media peer needs the
// first to keep keys in order and the helper to carry them out. Both count for themselves.

#include "staff_console_protocol.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace frontera::staff_console {

struct InputAction {
    enum class Kind : std::uint8_t { move, button, wheel, key, release } kind = Kind::release;
    std::uint32_t x = 0, y = 0; // move: 0 to 65,535 over the whole display
    std::uint8_t button = 0;    // 0 left, 1 middle, 2 right, as in a browser
    bool down = false;          // button, key
    std::int32_t wheel = 0;
    std::uint16_t key = 0;      // The browser's number. It says which key was let go, but not which character it made.
    char32_t character = 0;     // The one that the technician meant. Zero for a key that makes none.

    InputAction() = default;
    ~InputAction() { SecureZeroMemory(this, sizeof(*this)); }
    InputAction(const InputAction&) = default;
    InputAction& operator=(const InputAction&) = default;

    // One number for each key or button that can be held.
    std::uint32_t slot() const { return kind == Kind::button ? 0x1'0000u + button : kind == Kind::key ? key : 0; }

    // The helper presses such a key or button and lets go of it in one step, so nothing is ever held because of it, whatever the page does
    // then. The viewer says later that it was let go, and that is done already. Every key and every click on a lock or sign-in screen is
    // one of these, and on a desktop every key that makes a character. There a button is held, because that is how things are dragged.
    bool tap(bool ordinary) const { return (kind == Kind::key && (!ordinary || character != 0)) || (kind == Kind::button && !ordinary); }
};

namespace detail {

struct NamedKey { std::uint16_t key; std::string_view name; };
inline constexpr NamedKey named_keys[] = {{8, "Backspace"}, {13, "Enter"}, {16, "Shift"}, {35, "End"}, {36, "Home"}, {37, "ArrowLeft"}, {38, "ArrowUp"}, {39, "ArrowRight"}, {40, "ArrowDown"}, {46, "Delete"}};

} // namespace detail

// Nothing for text that a viewer does not write, and for a key that is neither one of ours nor exactly one character. "Dead" and
// "Unidentified" are such keys: nobody could say what they were meant to be.
inline std::optional<InputAction> read_action(Bytes text) {
    if (text.size() > max_input_bytes || !detail::InputText(text).valid()) return std::nullopt;
    std::string_view rest(reinterpret_cast<const char*>(text.data()), text.size());
    const auto skip = [&](std::string_view part) { if (!rest.starts_with(part)) return false; rest.remove_prefix(part.size()); return true; };
    const auto number = [&](auto& into) {
        const auto read = std::from_chars(rest.data(), rest.data() + rest.size(), into);
        if (read.ec != std::errc{}) return false;
        rest.remove_prefix(static_cast<std::size_t>(read.ptr - rest.data()));
        return true;
    };
    InputAction action;
    if (!skip("{\"type\":\"")) return std::nullopt;
    if (skip("release")) return action;
    if (skip("move\",\"x\":")) {
        action.kind = InputAction::Kind::move;
        if (!number(action.x) || !skip(",\"y\":") || !number(action.y)) return std::nullopt;
        return action;
    }
    if (skip("button\",\"button\":")) {
        action.kind = InputAction::Kind::button;
        if (!number(action.button) || !skip(",\"down\":")) return std::nullopt;
        action.down = rest.starts_with("true");
        return action;
    }
    if (skip("wheel\",\"delta\":")) {
        action.kind = InputAction::Kind::wheel;
        if (!number(action.wheel)) return std::nullopt;
        return action;
    }
    if (!skip("key\",\"key\":\"")) return std::nullopt;
    action.kind = InputAction::Kind::key;
    const auto name = rest; // Ends at the first quotation mark that has no backslash before it.
    std::size_t at = 0, characters = 0;
    while (at < name.size() && name[at] != '"') {
        if (name[at] == '\\') ++at;
        const auto lead = static_cast<std::uint8_t>(name[at]);
        const std::size_t length = lead < 0x80 ? 1 : lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : 2;
        char32_t point = length == 1 ? lead : lead & (0xFF >> (length + 1));
        for (std::size_t next = 1; next < length; ++next) point = point << 6 | (static_cast<std::uint8_t>(name[at + next]) & 0x3F);
        action.character = point;
        at += length;
        ++characters;
    }
    rest.remove_prefix(at);
    if (!skip("\",\"vk\":") || !number(action.key) || !skip(",\"down\":")) return std::nullopt;
    action.down = rest.starts_with("true");
    if (characters == 1) return action;
    action.character = 0;
    for (const auto& known : detail::named_keys) if (known.key == action.key && name.substr(0, at) == known.name) return action;
    return std::nullopt;
}

// How many events may come in a second, and how many at once. Letting go never counts, because it has to work always.
class InputRate {
public:
    explicit InputRate(double burst) : burst_(burst), left_{burst, burst, burst, burst} {}

    bool take(const InputAction& action, double now_ms) {
        using Kind = InputAction::Kind;
        if (action.kind == Kind::release || ((action.kind == Kind::key || action.kind == Kind::button) && !action.down)) return true;
        for (int at = 0; at < 4; ++at) left_[at] = std::min(burst_, left_[at] + std::max(0.0, now_ms - at_) * per_second[at] / 1'000);
        at_ = std::max(at_, now_ms);
        const int own = action.kind == Kind::key ? 1 : action.kind == Kind::button ? 2 : action.kind == Kind::wheel ? 3 : 0;
        // Each press pays for its end as well, like in the viewer.
        const double cost = own == 1 || own == 2 ? 2 : 1;
        if (left_[0] < cost || left_[own] < cost) return false;
        left_[0] -= cost;
        if (own) left_[own] -= cost;
        return true;
    }

private:
    static constexpr double per_second[4] = {120, 60, 30, 30}; // Everything, keys, buttons, the wheel.
    double burst_, left_[4], at_ = 0;
};

} // namespace frontera::staff_console
