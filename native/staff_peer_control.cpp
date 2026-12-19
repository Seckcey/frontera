#include "staff_peer_control.hpp"

#include <algorithm>
#include <concepts>
#include <type_traits>
#include <utility>

namespace frontera::staff_peer::control {
namespace {

constexpr std::uint64_t max_safe = (std::uint64_t{1} << 53) - 1, max_enrollment = std::uint64_t{1} << 60; // The second is Milepost's own limit.

bool any(std::span<const std::uint8_t> bytes) { return std::any_of(bytes.begin(), bytes.end(), [](std::uint8_t byte) { return byte != 0; }); }
bool printable(std::string_view text) { return std::all_of(text.begin(), text.end(), [](char letter) { return letter > 0x20 && letter < 0x7F; }); }

// Writing and reading walk over the same fields in the same order, so neither can drift from the other.
struct Writer {
    std::vector<std::uint8_t>& to;
    template <std::unsigned_integral T> bool number(const T& value) {
        for (int shift = static_cast<int>(sizeof(T)) * 8 - 8; shift >= 0; shift -= 8) to.push_back(static_cast<std::uint8_t>(value >> shift));
        return true;
    }
    template <std::size_t N> bool raw(const std::array<std::uint8_t, N>& value) { to.insert(to.end(), value.begin(), value.end()); return true; }
    bool text(const std::string& value, std::size_t) {
        number(static_cast<std::uint16_t>(value.size()));
        to.insert(to.end(), value.begin(), value.end());
        return true;
    }
};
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
    bool text(std::string& value, std::size_t limit) {
        std::uint16_t size = 0;
        if (!number(size) || size > limit || from.size() < size) return false;
        value.assign(from.begin(), from.begin() + size);
        from = from.subspan(size);
        return true;
    }
};

// Yes and no, and the small lists, are single bytes with nothing else allowed.
template <class F, class T> bool choice(F& fields, T& value, std::uint8_t largest) {
    if constexpr (std::is_same_v<F, Writer>) return static_cast<std::uint8_t>(value) <= largest && fields.number(static_cast<std::uint8_t>(value));
    else {
        std::uint8_t read = 0;
        if (!fields.number(read) || read > largest) return false;
        value = static_cast<std::remove_const_t<T>>(read);
        return true;
    }
}

template <class F, class M> bool walk(F& f, M& m) {
    const auto yes = [&](auto& value) { return choice(f, value, 1); };
    const auto word = [&](auto& value, std::size_t limit) { return f.text(value, limit) && !value.empty() && value.size() <= limit && printable(value); };
    const auto moment = [&](auto& value) { return f.number(value) && value && value <= max_safe; };
    switch (m.op) {
    case Op::open: return f.number(m.enrollment) && m.enrollment && m.enrollment <= max_enrollment && f.raw(m.connection) && any(m.connection);
    case Op::begin:
        return f.raw(m.run) && any(m.run) && f.raw(m.begin) && any(m.begin) && word(m.session, 22) && word(m.binding, 43) && word(m.authority, 43) && f.number(m.hard_expiry) && m.hard_expiry &&
               m.hard_expiry <= max_safe && word(m.viewer_origin, 512) && word(m.socket_target, 512) && word(m.control_ticket, 43) && word(m.media_ticket, 43);
    case Op::permit: {
        auto& p = m.permit;
        auto& s = p.seen;
        return f.number(p.version) && p.version && moment(p.seen_at) && moment(p.until) && yes(p.view) && yes(p.control) && (p.view || !p.control) && yes(s.console) && f.number(s.session) &&
               choice(f, s.lock, 2) && f.number(s.logon) && yes(s.prelogon) && choice(f, s.desktop, 2) && yes(s.uac) && f.number(s.context) && f.number(s.helper) && f.number(s.layout) &&
               f.number(s.width) && f.number(s.height) && choice(f, s.coverage, 2);
    }
    case Op::revoke: return f.number(m.version) && m.version;
    case Op::helper:
        return f.number(m.helper) && m.helper && f.number(m.process) && m.process && f.number(m.section) && m.section && f.number(m.size) && m.size && f.number(m.channel) && m.channel && m.channel != m.section;
    case Op::helper_gone: return f.number(m.helper) && m.helper;
    case Op::stop: return choice(f, m.reason, 2) && m.reason;
    case Op::closing:
    case Op::finish:
    case Op::finished: return true;
    case Op::keys: return f.raw(m.exchange_key) && any(m.exchange_key) && f.raw(m.signing_key) && any(m.signing_key) && m.exchange_key != m.signing_key;
    case Op::begun: return f.raw(m.begin) && any(m.begin);
    case Op::evidence: return choice(f, m.kind, 3) && m.kind && word(m.envelope, max_envelope);
    case Op::granted:
        return f.number(m.sequence) && m.sequence && m.sequence <= max_safe && moment(m.until) && f.number(m.wall) && m.wall && m.wall <= max_safe &&
               word(m.envelope, max_envelope) && word(m.other, max_envelope);
    case Op::screen: return f.number(m.version) && f.number(m.generation) && m.generation && f.number(m.mapping) && (m.version || !m.mapping);
    case Op::account:
    case Op::release: return f.number(m.generation) && yes(m.complete); // No generation when no screen was ever announced.
    case Op::settled: return f.number(m.generation) && m.generation && choice(f, m.kinds, 15) && m.kinds && yes(m.complete);
    case Op::ended: return yes(m.expired) && yes(m.is_signed) && yes(m.confirmed) && (m.is_signed || !m.confirmed) && f.number(m.wall) && m.wall <= max_safe && word(m.why, 64);
    }
    return false;
}

} // namespace

std::size_t record_size(std::span<const std::uint8_t, 8> start) {
    const std::size_t size = std::size_t{start[6]} << 8 | start[7];
    return start[0] == 'F' && start[1] == 'P' && start[2] == 'C' && start[3] == '1' && !start[5] && size >= header_bytes && size <= max_bytes ? size : 0;
}

std::optional<std::vector<std::uint8_t>> encode(const Message& message, const LaunchId& launch, const Id& attempt, std::uint32_t sequence) {
    if (!sequence || !any(launch) || !any(attempt)) return std::nullopt;
    std::vector<std::uint8_t> bytes{'F', 'P', 'C', '1', static_cast<std::uint8_t>(message.op), 0, 0, 0};
    Writer writer{bytes};
    writer.number(sequence);
    writer.raw(launch);
    writer.raw(attempt);
    if (!walk(writer, message) || bytes.size() > max_bytes) return std::nullopt;
    bytes[6] = static_cast<std::uint8_t>(bytes.size() >> 8);
    bytes[7] = static_cast<std::uint8_t>(bytes.size());
    return bytes;
}

std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LaunchId& launch, const Id& attempt, std::uint32_t sequence) {
    if (bytes.size() < header_bytes || record_size(bytes.first<8>()) != bytes.size() || !sequence) return std::nullopt;
    Reader reader{bytes.subspan(8)};
    std::uint32_t number = 0;
    LaunchId from_launch{};
    Id from_attempt{};
    if (!reader.number(number) || number != sequence || !reader.raw(from_launch) || from_launch != launch || !reader.raw(from_attempt) || from_attempt != attempt) return std::nullopt;
    Message message;
    message.op = static_cast<Op>(bytes[4]);
    if (!walk(reader, message) || !reader.from.empty()) return std::nullopt;
    return message;
}

bool Order::next(Op op) {
    if (finished_) return false;
    const auto once = [](bool& done, bool allowed) { return allowed && !std::exchange(done, true); };
    switch (op) {
    case Op::open: return once(opened_, true);
    case Op::begin: return once(begin_, keyed_ && !stopping_ && !finishing_);
    case Op::permit:
    case Op::helper: return opened_ && !stopping_ && !finishing_;
    case Op::revoke:
    case Op::helper_gone: return opened_ && !finishing_;
    case Op::stop: return once(stopping_, opened_ && !finishing_);
    case Op::release: return once(released_, accounted_ && !finishing_);
    case Op::finish: return once(finishing_, opened_);
    case Op::keys: return once(keyed_, opened_);
    case Op::begun: return once(begun_, begin_);
    case Op::granted:
    case Op::screen: return begun_ && !closing_;
    case Op::evidence: return begun_ && !ended_;
    case Op::settled: return begun_ && !accounted_;
    case Op::closing: return once(closing_, begun_);
    case Op::account: return once(accounted_, closing_);
    case Op::ended: return once(ended_, closing_);
    case Op::finished: return once(finished_, finishing_);
    }
    return false;
}

} // namespace frontera::staff_peer::control
