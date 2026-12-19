#include "secure_console_link.hpp"

#include "record_fields.hpp"

#include <utility>

namespace frontera::secure_console {
namespace {

using namespace records;

constexpr std::uint64_t max_safe = (std::uint64_t{1} << 53) - 1;

template <class M> std::optional<std::vector<std::uint8_t>> write(char kind, const M& message, const LinkId& link, std::uint32_t sequence, auto&& walk) {
    if (!sequence || !any(link)) return std::nullopt;
    std::vector<std::uint8_t> bytes{'F', 'H', static_cast<std::uint8_t>(kind), '1', static_cast<std::uint8_t>(message.op), 0, 0, 0};
    Writer writer{bytes};
    writer.number(sequence);
    writer.raw(link);
    if (!walk(writer, message) || bytes.size() > link_max_bytes) return std::nullopt;
    bytes[6] = static_cast<std::uint8_t>(bytes.size() >> 8);
    bytes[7] = static_cast<std::uint8_t>(bytes.size());
    return bytes;
}

template <class M> std::optional<M> read(char kind, std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence, auto&& walk) {
    if (bytes.size() < link_header_bytes || bytes.size() > link_max_bytes || bytes[0] != 'F' || bytes[1] != 'H' || bytes[2] != static_cast<std::uint8_t>(kind) || bytes[3] != '1' || bytes[5] ||
        (std::size_t{bytes[6]} << 8 | bytes[7]) != bytes.size() || !sequence) return std::nullopt;
    Reader reader{bytes.subspan(8)};
    std::uint32_t number = 0;
    LinkId from{};
    if (!reader.number(number) || number != sequence || !reader.raw(from) || from != link) return std::nullopt;
    M message;
    message.op = static_cast<decltype(message.op)>(bytes[4]);
    if (!walk(reader, message) || !reader.from.empty()) return std::nullopt;
    return message;
}

} // namespace

namespace agent_link {
namespace {

template <class F, class D> bool walk_display(F& f, D& d) {
    return f.number(d.adapter) && f.number(d.source) && f.number(d.target) && f.wide(d.monitor, max_monitor) && !d.monitor.empty() && d.monitor.size() <= max_monitor && f.number(d.left) && f.number(d.top) &&
           f.number(d.width) && f.number(d.height) && staff_console::valid_screen(d.width, d.height) && f.number(d.rotation) && d.rotation >= 1 && d.rotation <= 4 && f.number(d.dpi) && d.dpi;
}

constexpr auto walk = [](auto& f, auto& m) {
    const auto yes = [&](auto& value) { return choice(f, value, 1); };
    const auto moment = [&](auto& value) { return f.number(value) && value && value <= max_safe; };
    switch (m.op) {
    case Op::open:
        return f.number(m.helper) && m.helper && f.raw(m.peer_link) && any(m.peer_link) && f.number(m.section) && m.section && f.number(m.section_bytes) && m.section_bytes && f.number(m.channel) && m.channel &&
               m.channel != m.section && f.number(m.cancel) && m.cancel && m.cancel != m.section && m.cancel != m.channel;
    case Op::permit:
        return f.number(m.revision) && m.revision && moment(m.look) && moment(m.at) && f.number(m.stamp.generation) && f.number(m.stamp.mapping) && (m.stamp.generation || !m.stamp.mapping) &&
               f.number(m.context) && f.number(m.layout) && (m.layout || !m.stamp.mapping) && f.number(m.page_revision) && (m.stamp.mapping || !m.page_revision);
    case Op::revoke: return f.number(m.revision) && m.revision != 0;
    case Op::wake: return f.number(m.revision) && m.revision && moment(m.look) && moment(m.at) && f.number(m.session) && m.session && yes(m.prelogon);
    case Op::keep: return f.number(m.revision) && m.revision && yes(m.on) && moment(m.at);
    case Op::display: return f.number(m.revision) && m.revision && choice(f, m.woken, 8) && yes(m.on);
    case Op::finish:
    case Op::ready:
    case Op::finished: return true;
    case Op::look: {
        bool shown = m.display.has_value();
        if (!moment(m.look) || !moment(m.at) || !f.number(m.session) || !choice(f, m.desktop, 2) || !yes(m.ui_access) || !yes(shown)) return false;
        if (!shown) return true;
        if constexpr (!std::is_const_v<std::remove_reference_t<decltype(m)>>) if (!m.display) m.display.emplace();
        return walk_display(f, *m.display);
    }
    case Op::page: return moment(m.sequence) && moment(m.look) && moment(m.at) && f.number(m.page_revision) && choice(f, m.comparison, 3);
    case Op::account:
        return f.number(m.revision) && m.revision && f.number(m.stamp.generation) && f.number(m.stamp.mapping) && f.number(m.capture) && f.number(m.publication) && yes(m.work_settled) && yes(m.inputs_released) &&
               yes(m.private_wiped) && yes(m.shared_returned);
    }
    return false;
};

} // namespace

std::optional<std::vector<std::uint8_t>> encode(const Message& message, const LinkId& link, std::uint32_t sequence) { return write('C', message, link, sequence, walk); }
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence) { return read<Message>('C', bytes, link, sequence, walk); }

bool Order::next(Op op) {
    if (finished_) return false;
    const auto once = [](bool& done, bool allowed) { return allowed && !std::exchange(done, true); };
    switch (op) {
    case Op::open: return once(opened_, true);
    case Op::ready: return once(ready_, opened_);
    case Op::permit:
    case Op::revoke:
    case Op::keep: return ready_ && !finishing_;
    case Op::wake: return once(woken_, ready_ && !finishing_);
    case Op::finish: return once(finishing_, opened_);
    case Op::look:
    case Op::page:
    case Op::account:
    case Op::display: return ready_;
    case Op::finished: return once(finished_, finishing_);
    }
    return false;
}

} // namespace agent_link

namespace peer_link {
namespace {

constexpr auto walk = [](auto& f, auto& m) {
    const auto walk_ask = [&](auto& a) {
        return f.number(a.number) && a.number && f.number(a.stamp.generation) && a.stamp.generation && f.number(a.stamp.mapping) && a.stamp.mapping && f.number(a.context) && f.number(a.layout) && a.layout &&
               f.number(a.width) && f.number(a.height) && staff_console::valid_screen(a.width, a.height) && choice(f, a.desktop, 2) && a.desktop != Desktop::other && choice(f, a.page, 1);
    };
    switch (m.op) {
    case Op::ask: return walk_ask(m.ask);
    case Op::answer: return walk_ask(m.ask) && f.number(m.publication) && f.number(m.until) && m.until <= max_safe && (m.publication != 0) == (m.until != 0);
    case Op::give_back:
    case Op::wiped: return f.number(m.publication) && m.publication != 0;
    case Op::done:
    case Op::closing: return true;
    }
    return false;
};

} // namespace

std::optional<std::vector<std::uint8_t>> encode(const Message& message, const LinkId& link, std::uint32_t sequence) { return write('P', message, link, sequence, walk); }
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence) { return read<Message>('P', bytes, link, sequence, walk); }

bool Order::next(const Message& message) {
    if (done_) return false;
    switch (message.op) {
    case Op::ask:
        if (phase_ != Phase::idle || message.ask.number <= last_number_ || (closing_ && std::exchange(crossed_, true))) return false;
        if (closing_) { last_number_ = message.ask.number; return true; } // On its way when the helper closed.
        ask_ = message.ask;
        last_number_ = message.ask.number;
        phase_ = Phase::asked;
        return true;
    case Op::answer:
        if (phase_ != Phase::asked || message.ask != ask_ || (message.publication && message.publication != publication_ + 1)) return false;
        if (message.publication) publication_ = message.publication;
        phase_ = message.publication ? Phase::published : Phase::idle;
        return true;
    case Op::give_back:
        if (phase_ != Phase::published || message.publication != publication_) return false;
        phase_ = Phase::returned;
        return true;
    case Op::wiped:
        if (phase_ != Phase::returned || message.publication != publication_) return false;
        phase_ = Phase::idle;
        return true;
    case Op::closing:
        if (closing_ || (phase_ != Phase::idle && phase_ != Phase::asked)) return false;
        phase_ = Phase::idle;
        return closing_ = true;
    case Op::done: return closing_ && phase_ == Phase::idle ? done_ = true : false;
    }
    return false;
}

} // namespace peer_link
} // namespace frontera::secure_console
