#pragma once

// How the private records between our own processes are put into bytes: network order, no padding, nothing left over. Writing and
// reading walk over the same fields in the same order, so neither can drift from the other.

#include <algorithm>
#include <array>
#include <concepts>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace frontera::records {

// Bytes that are wiped whenever they are given back, also when they only move to a larger place. Records between our processes can
// carry what somebody typed.
template <class T> struct Wiping {
    using value_type = T;
    Wiping() = default;
    template <class U> Wiping(const Wiping<U>&) {}
    T* allocate(std::size_t count) { return std::allocator<T>{}.allocate(count); }
    void deallocate(T* memory, std::size_t count) noexcept { SecureZeroMemory(memory, count * sizeof(T)); std::allocator<T>{}.deallocate(memory, count); }
    template <class U> bool operator==(const Wiping<U>&) const { return true; }
};
using Buffer = std::vector<std::uint8_t, Wiping<std::uint8_t>>;

inline bool any(std::span<const std::uint8_t> bytes) { return std::any_of(bytes.begin(), bytes.end(), [](std::uint8_t byte) { return byte != 0; }); }
inline bool printable(std::string_view text) { return std::all_of(text.begin(), text.end(), [](char letter) { return letter > 0x20 && letter < 0x7F; }); }

template <class Into> struct WriterTo {
    Into& to;
    template <std::unsigned_integral T> bool number(const T& value) {
        for (int shift = static_cast<int>(sizeof(T)) * 8 - 8; shift >= 0; shift -= 8) to.push_back(static_cast<std::uint8_t>(value >> shift));
        return true;
    }
    template <std::size_t N> bool raw(const std::array<std::uint8_t, N>& value) { to.insert(to.end(), value.begin(), value.end()); return true; }
    bool bytes(const Buffer& value, std::size_t count) { to.insert(to.end(), value.begin(), value.end()); return value.size() == count; }
    bool text(const std::string& value, std::size_t) {
        number(static_cast<std::uint16_t>(value.size()));
        to.insert(to.end(), value.begin(), value.end());
        return true;
    }
    bool number(const std::int32_t& value) { return number(static_cast<std::uint32_t>(value)); }
    bool wide(const std::wstring& value, std::size_t) { // As Windows has it, in UTF-16.
        number(static_cast<std::uint16_t>(value.size()));
        for (const wchar_t unit : value) number(static_cast<std::uint16_t>(unit));
        return true;
    }
};
using Writer = WriterTo<std::vector<std::uint8_t>>;
struct Reader {
    std::span<const std::uint8_t> from;
    template <std::unsigned_integral T> bool number(T& value) {
        if (from.size() < sizeof(T)) return false;
        value = 0;
        for (std::size_t at = 0; at < sizeof(T); ++at) value = static_cast<T>(std::uint64_t{value} << 8 | from[at]);
        from = from.subspan(sizeof(T));
        return true;
    }
    template <std::size_t N> bool raw(std::array<std::uint8_t, N>& value) {
        if (from.size() < N) return false;
        std::copy_n(from.begin(), N, value.begin());
        from = from.subspan(N);
        return true;
    }
    bool bytes(Buffer& value, std::size_t count) {
        if (from.size() < count) return false;
        value.assign(from.begin(), from.begin() + count);
        from = from.subspan(count);
        return true;
    }
    bool text(std::string& value, std::size_t limit) {
        std::uint16_t size = 0;
        if (!number(size) || size > limit || from.size() < size) return false;
        value.assign(from.begin(), from.begin() + size);
        from = from.subspan(size);
        return true;
    }
    bool number(std::int32_t& value) {
        std::uint32_t read = 0;
        if (!number(read)) return false;
        value = static_cast<std::int32_t>(read);
        return true;
    }
    bool wide(std::wstring& value, std::size_t limit) {
        std::uint16_t size = 0;
        if (!number(size) || size > limit || from.size() < std::size_t{size} * 2) return false;
        value.resize(size);
        for (auto& unit : value) {
            std::uint16_t read = 0;
            number(read);
            unit = static_cast<wchar_t>(read);
        }
        return true;
    }
};

// Yes and no, and the small lists, are single bytes with nothing else allowed.
template <class F, class T> bool choice(F& fields, T& value, std::uint8_t largest) {
    if constexpr (requires { fields.to; }) return static_cast<std::uint8_t>(value) <= largest && fields.number(static_cast<std::uint8_t>(value));
    else {
        std::uint8_t read = 0;
        if (!fields.number(read) || read > largest) return false;
        value = static_cast<std::remove_const_t<T>>(read);
        return true;
    }
}

} // namespace frontera::records
