#include "secure_console_link.hpp"

#include "record_fields.hpp"

#include <utility>

namespace frontera::secure_console {
namespace {

using namespace records;

constexpr std::uint64_t max_safe = (std::uint64_t{1} << 53) - 1;

template <class M> std::optional<Buffer> write(char kind, const M& message, const LinkId& link, std::uint32_t sequence, auto&& walk) {
    if (!sequence || !any(link)) return std::nullopt;
    Buffer bytes{'F', 'H', static_cast<std::uint8_t>(kind), '1', static_cast<std::uint8_t>(message.op), 0, 0, 0};
    WriterTo<Buffer> writer{bytes};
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
    const auto maybe = [&](auto& value) { return f.number(value) && value <= max_safe; };
    const auto position = [&](bool ordinary) {
        if constexpr (requires { f.from; }) {
            if (f.from.empty()) return true;
        } else if (!m.panel_position) return true;
        return ordinary && f.number(m.panel_position) && m.panel_position && m.panel_position <= 3'000'001;
    };
    const auto walk_panel = [&]() -> bool {
        if (!choice(f, m.panel, 3) || !maybe(m.panel_sequence) || !maybe(m.panel_at) || !m.panel_sequence != !m.panel_at) return false;
        return m.panel == Panel::none ? !m.panel_sequence : m.panel == Panel::starting || m.panel_sequence;
    };
    switch (m.op) {
    case Op::open:
        return f.number(m.helper) && m.helper && f.raw(m.peer_link) && any(m.peer_link) && f.number(m.section) && m.section && f.number(m.section_bytes) && m.section_bytes && f.number(m.channel) && m.channel &&
               m.channel != m.section && f.number(m.cancel) && m.cancel && m.cancel != m.section && m.cancel != m.channel && choice(f, m.role, 2) && m.role != Role::none && f.number(m.session) && m.session &&
               f.number(m.input_cancel) && m.input_cancel && m.input_cancel != m.section && m.input_cancel != m.channel && m.input_cancel != m.cancel &&
               position(m.role == Role::ordinary);
    case Op::permit:
        return f.number(m.revision) && m.revision && moment(m.look) && moment(m.at) && f.number(m.stamp.generation) && f.number(m.stamp.mapping) && (m.stamp.generation || !m.stamp.mapping) &&
               f.number(m.context) && f.number(m.layout) && (m.layout || !m.stamp.mapping) && f.number(m.page_revision) && (m.stamp.mapping || !m.page_revision) &&
               choice(f, m.kind, 4) && yes(m.prelogon) && yes(m.control) &&
               // What somebody may see is a lock curtain, a sign-in page or a desktop. Control needs a screen that somebody may see.
               (m.stamp.mapping ? m.kind <= staff_console::ScreenKind::ordinary && (!m.prelogon || m.kind == staff_console::ScreenKind::sign_in) : !m.control) &&
               f.raw(m.manifest) && f.raw(m.viewer) && any(m.manifest) == any(m.viewer) && (!m.control || any(m.viewer));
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
        if (shown) {
            if constexpr (!std::is_const_v<std::remove_reference_t<decltype(m)>>) if (!m.display) m.display.emplace();
            if (!walk_display(f, *m.display)) return false;
        }
        return walk_panel() && choice(f, m.keys, 3) && position(m.panel == Panel::visible);
    }
    case Op::page: return moment(m.sequence) && moment(m.look) && moment(m.at) && f.number(m.page_revision) && choice(f, m.comparison, 3);
    case Op::account:
        return f.number(m.revision) && m.revision && f.number(m.stamp.generation) && f.number(m.stamp.mapping) && f.number(m.capture) && f.number(m.publication) && yes(m.work_settled) && yes(m.inputs_released) &&
               yes(m.private_wiped) && yes(m.shared_returned) && f.number(m.last_dispatch) && f.number(m.started) && f.number(m.ended) && f.number(m.held) && yes(m.delivery_doubted);
    case Op::panel_end: return f.number(m.helper) && m.helper && maybe(m.look) && moment(m.at) && choice(f, m.panel_end, 6) && m.panel_end != PanelEnd::none;
    }
    return false;
};

} // namespace

std::optional<Buffer> encode(const Message& message, const LinkId& link, std::uint32_t sequence) { return write('C', message, link, sequence, walk); }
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
    case Op::panel_end: return once(panel_ended_, ready_);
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
    const auto yes = [&](auto& value) { return choice(f, value, 1); };
    const auto screen = [&]() -> bool { return f.number(m.stamp.generation) && m.stamp.generation && f.number(m.stamp.mapping) && m.stamp.mapping; };
    // The proof is complete and says what it has to, and the screen is the one in it. Whether it is signed is for the helper to see.
    const auto proves = [&](staff_console::Op op) -> bool {
        const auto read = staff_console::read_proof(m.proof);
        if (!read || read->message.op != op) return false;
        const staff_console::Stamp stamp{read->message.generation, read->message.mapping};
        if constexpr (std::is_const_v<std::remove_reference_t<decltype(m)>>) return m.stamp == stamp;
        else { m.stamp = stamp; return true; }
    };
    switch (m.op) {
    case Op::ask: return walk_ask(m.ask);
    case Op::answer:
        return walk_ask(m.ask) && f.number(m.publication) && f.number(m.until) && m.until <= max_safe && (m.publication != 0) == (m.until != 0) && f.raw(m.nonce) && any(m.nonce) == (m.publication != 0);
    case Op::paint: return f.bytes(m.proof, staff_console::signed_ack_bytes) && proves(staff_console::Op::ack);
    case Op::move_tab: return f.bytes(m.proof, staff_console::signed_ack_bytes + 1) && proves(staff_console::Op::move_tab);
    case Op::dispatch: {
        auto size = static_cast<std::uint16_t>(m.proof.size());
        return f.number(m.dispatch) && m.dispatch && f.number(m.until) && m.until && m.until <= max_safe && f.number(size) && size <= staff_console::max_signed_input_bytes && f.bytes(m.proof, size) &&
               proves(staff_console::Op::input);
    }
    case Op::fence:
    case Op::suspend: return screen() && f.number(m.dispatch);
    case Op::result:
        return screen() && f.number(m.dispatch) && m.dispatch && choice(f, m.outcome, 3) && m.outcome != InputOutcome::none && choice(f, m.placement, 4) &&
               (m.placement == InputPlacement::same || m.outcome == InputOutcome::delivered);
    case Op::input_closed: return screen();
    case Op::released: return screen() && f.number(m.dispatch) && yes(m.work_settled) && yes(m.inputs_released) && yes(m.delivery_doubted);
    case Op::suspended: return screen() && f.number(m.dispatch) && yes(m.inputs_released) && yes(m.delivery_doubted);
    case Op::give_back:
    case Op::wiped: return f.number(m.publication) && m.publication != 0;
    case Op::done:
    case Op::closing: return true;
    }
    return false;
};

} // namespace

std::optional<Buffer> encode(const Message& message, const LinkId& link, std::uint32_t sequence) { return write('P', message, link, sequence, walk); }
std::optional<Message> decode(std::span<const std::uint8_t> bytes, const LinkId& link, std::uint32_t sequence) { return read<Message>('P', bytes, link, sequence, walk); }

// Whether this screen has input, from now on if it did not yet. Never again one from before.
bool Order::enters(staff_console::Stamp stamp) {
    if (!settled_) return stamp == screen_;
    if (stamp.generation < screen_.generation || stamp.mapping <= screen_.mapping) return false;
    screen_ = stamp;
    painted_ = closed_ = fenced_ = settled_ = suspending_ = false;
    return true;
}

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
        if (closing_ || !settled_ || (phase_ != Phase::idle && phase_ != Phase::asked)) return false;
        phase_ = Phase::idle;
        return closing_ = true;
    case Op::done: return closing_ && phase_ == Phase::idle ? done_ = true : false;
    case Op::paint:
        if (closing_) return true; // On its way when the helper closed, like the three below. Nobody hears of them any more.
        if (!publication_ || !enters(message.stamp) || fenced_) return false;
        return painted_ = true;
    case Op::move_tab:
        return closing_ || (!settled_ && painted_ && !fenced_ && message.stamp == screen_);
    case Op::dispatch:
        if (closing_) return true;
        if (settled_ || fenced_ || !painted_ || message.stamp != screen_ || (sent_ && message.dispatch != sent_ + 1)) return false;
        if (!sent_) answered_ = message.dispatch - 1;
        sent_ = message.dispatch;
        return true;
    case Op::fence:
        if (closing_) return true;
        if (!enters(message.stamp) || message.dispatch != sent_) return false;
        return !std::exchange(fenced_, true);
    case Op::suspend:
        if (closing_) return true;
        if (!enters(message.stamp) || fenced_ || suspending_ || message.dispatch != sent_) return false;
        suspended_at_ = message.dispatch;
        return suspending_ = true;
    case Op::suspended:
        if (settled_ || message.stamp != screen_ || message.dispatch != suspended_at_ || answered_ < suspended_at_) return false;
        return std::exchange(suspending_, false);
    case Op::input_closed: return !closing_ && enters(message.stamp) && !std::exchange(closed_, true);
    case Op::result:
        if (settled_ || message.stamp != screen_ || answered_ == sent_ || message.dispatch != answered_ + 1) return false;
        answered_ = message.dispatch;
        return true;
    case Op::released: return !settled_ && message.stamp == screen_ && closed_ && fenced_ && answered_ == sent_ && message.dispatch == sent_ ? settled_ = true : false;
    }
    return false;
}

} // namespace peer_link
} // namespace frontera::secure_console
