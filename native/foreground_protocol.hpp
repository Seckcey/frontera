#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace frontera::foreground {

constexpr std::string_view hello = "FRONTERA-FOREGROUND-1\n";
constexpr std::string_view stop = "STOP\n";
constexpr std::size_t max_frame = 64;
constexpr std::size_t max_checks = 1024;
constexpr std::uint64_t startup_ms = 5000;
constexpr std::uint64_t freshness_ms = 2000;

enum class Receipt { waiting, verified };
enum class Launch { attended, support, managed, request, refused };

inline bool resembles_managed_option(std::wstring_view item, std::wstring_view name) {
    const auto separator = [](wchar_t c) {
        return c == L'-' || c == L'_' || c == L'/' || c == L' ' || c == L'\t' ||
               (c >= L'\u2010' && c <= L'\u2015') || c == L'\u2212';
    };
    for (const auto intended : name) {
        while (!item.empty() && separator(item.front())) item.remove_prefix(1);
        if (item.empty()) return false;
        const auto character = item.front();
        if (character != intended && character != intended - (L'a' - L'A')) return false;
        item.remove_prefix(1);
    }
    return true;
}

inline Launch select_launch(int count, const wchar_t* const* arguments) {
    for (int i = 1; i < count; ++i) {
        const std::wstring_view item(arguments[i]);
        if (item == L"--support-status" || item.starts_with(L"--support-status=")) {
            return count == 2 && item == L"--support-status" ? Launch::support : Launch::refused;
        }
        if (resembles_managed_option(item, L"supportsession")) {
            return count == 2 && item == L"--support-session" ? Launch::managed : Launch::refused;
        }
        if (resembles_managed_option(item, L"supportrequest")) {
            return count == 2 && item == L"--support-request" ? Launch::request : Launch::refused;
        }
    }
    return Launch::attended;
}

struct Check {
    std::array<char, 32> nonce{};
    Receipt receipt = Receipt::waiting;
};

inline std::optional<Check> parse_check(std::string_view line) {
    constexpr std::string_view prefix = "CHECK ";
    constexpr auto nonce_end = prefix.size() + Check{}.nonce.size();
    if (!line.starts_with(prefix) || line.size() <= nonce_end) return std::nullopt;

    Check checked;
    const auto suffix = line.substr(nonce_end);
    if (suffix == " VERIFIED\n") checked.receipt = Receipt::verified;
    else if (suffix != " WAITING\n") return std::nullopt;

    const auto nonce = line.substr(prefix.size(), checked.nonce.size());
    if (!std::all_of(nonce.begin(), nonce.end(), [](char value) {
        return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
    })) return std::nullopt;
    std::copy(nonce.begin(), nonce.end(), checked.nonce.begin());
    return checked;
}

inline std::array<char, 41> visible_reply(const Check& checked) {
    constexpr std::string_view prefix = "VISIBLE ";
    std::array<char, 41> reply{};
    std::copy(prefix.begin(), prefix.end(), reply.begin());
    std::copy(checked.nonce.begin(), checked.nonce.end(), reply.begin() + prefix.size());
    reply.back() = '\n';
    return reply;
}

class Frame {
public:
    enum class State { partial, complete, invalid };

    State append(std::string_view bytes) {
        if (invalid_ || complete_ || bytes.size() > buffer_.size() - length_) return fail();
        for (const char value : bytes) {
            if (complete_ || (value != '\n' && (value < ' ' || value > '~'))) return fail();
            buffer_[length_++] = value;
            complete_ = value == '\n';
        }
        if (complete_) return State::complete;
        return length_ == buffer_.size() ? fail() : State::partial;
    }

    std::string_view line() const { return {buffer_.data(), length_}; }

private:
    State fail() { invalid_ = true; return State::invalid; }

    std::array<char, max_frame> buffer_{};
    std::size_t length_ = 0;
    bool complete_ = false;
    bool invalid_ = false;
};

class Lease {
public:
    explicit Lease(std::uint64_t opened_at) : deadline_(opened_at + startup_ms) {}

    bool current(std::uint64_t now) const { return !ended_ && now < deadline_; }
    std::uint64_t deadline() const { return deadline_; }

    bool accept(const Check& check, std::uint64_t now) {
        if (!current(now) || pending_ || used_ == history_.size()
            || (!receipt_ && check.receipt != Receipt::waiting)
            || (receipt_ == Receipt::verified && check.receipt != Receipt::verified)
            || std::find(history_.begin(), history_.begin() + used_, check.nonce) != history_.begin() + used_) {
            end();
            return false;
        }
        history_[used_++] = check.nonce;
        pending_ = check.receipt;
        return true;
    }

    bool visible(std::uint64_t now) {
        if (!current(now) || !pending_) {
            end();
            return false;
        }
        receipt_ = pending_;
        pending_.reset();
        deadline_ = now + freshness_ms;
        return true;
    }

    void end() { ended_ = true; }

private:
    std::uint64_t deadline_;
    std::array<std::array<char, 32>, max_checks> history_{};
    std::size_t used_ = 0;
    std::optional<Receipt> receipt_;
    std::optional<Receipt> pending_;
    bool ended_ = false;
};

} // namespace frontera::foreground
