#pragma once
// FC03 wire objects only. Decoding checks framing, never a signature, lease or AEAD tag.
// Caller supplies the authenticated sender and checks the current scope before use.
#include "staff_console_protocol.hpp"

namespace frontera::direct {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;
inline constexpr std::string_view payload = "frontera_console_v3";
inline constexpr std::size_t header_bytes = 50, piece_header_bytes = 182, receipt_bytes = 149;
inline constexpr std::uint64_t max_number = (1ull << 53) - 1;
inline constexpr std::uint8_t wss = 1, direct = 2, reserved_turn = 3;
enum class Role : std::uint8_t { viewer = 1, host = 2, authority = 3 };
enum class Op : std::uint8_t {
    hello = 1,
    open = 2,
    offer = 3,
    answer = 4,
    candidate = 5,
    gathered = 6,
    probe = 7,
    echo_probe = 8,
    direct_ready = 9,
    abandon = 10,
    barrier = 11,
    clear = 12,
    copy_from = 13,
    lease_seen = 14,
    pause_request = 15,
    pause = 16,
    resume = 17,
    input_refused = 18,
    need_whole = 19,
    wss_frame = 20,
    ack = 21,
    piece = 22,
    hint = 23,
    stop = 24,
    host_stopped = 25,
    viewer_stopped = 26,
    ended = 27,
    visibility = 28,
};

// Only the fields listed for the opcode in layout() are transmitted.
struct Record {
    Op op{};
    Role role{};
    std::uint8_t features{}, route{}, reason{}, recovery{}, codec{}, flags{};
    std::uint16_t chunk{}, lifetime{}, turn{}, width{}, height{}, config{}, part{}, count{}, settled{};
    std::uint32_t epoch{}, generation{}, mapping{}, next_epoch{}, request{}, pause{}, total{};
    std::uint64_t first{}, index{}, lease{}, started{}, deadline{}, ended{};
    Bytes digest{}, screen{}, fingerprint{}, sdp{}, offer_hash{}, candidate{}, token{};
    Bytes signature{}, highest{}, echo{}, frame{}, picture{}, proof{};
    Bytes base{}, whole_hash{}, sealed{}, challenge{}, evidence{};
};

namespace detail {

// One layout for both directions. Input slices are bounded before copying.
struct Reader {
    View rest;
    template<class T> bool number(T& n) {
        if (rest.size() < sizeof(T)) return false;
        n = 0;
        for (auto b : rest.first(sizeof(T))) n = static_cast<T>((n << 8) | b);
        rest = rest.subspan(sizeof(T));
        if constexpr (sizeof(T) == 8) return n <= max_number;
        else return true;
    }
    bool bytes(Bytes& out, std::size_t n) {
        if (rest.size() < n) return false;
        out.assign(rest.begin(), rest.begin() + n);
        rest = rest.subspan(n);
        return true;
    }
    bool tail(Bytes& out, std::size_t max, std::size_t after = 0) {
        return rest.size() >= after && rest.size() - after <= max && bytes(out, rest.size() - after);
    }
};
struct Writer {
    Bytes out;
    template<class T> bool number(T n) {
        if constexpr (sizeof(T) == 8) if (n > max_number) return false;
        for (int shift = (sizeof(T) - 1) * 8; shift >= 0; shift -= 8)
            out.push_back(static_cast<std::uint8_t>(n >> shift));
        return true;
    }
    bool bytes(View value, std::size_t n) {
        if (value.size() != n) return false;
        out.insert(out.end(), value.begin(), value.end());
        return true;
    }
    bool tail(View value, std::size_t max, std::size_t = 0) {
        return value.size() <= max && bytes(value, value.size());
    }
};

template<class Codec, class R> bool layout(Codec& c, R& r) {
    if (!(c.bytes(r.digest, 32) &&
               c.number(r.epoch) &&
               c.number(r.generation) &&
               c.number(r.mapping))) return false;
    const bool endpoint = r.role == Role::viewer || r.role == Role::host;
    switch (r.op) {
    case Op::hello:
        return endpoint &&
               c.number(r.features) &&
               c.number(r.chunk) &&
               c.number(r.lifetime) &&
               c.number(r.turn);
    case Op::open:
        return r.role == Role::host &&
               c.number(r.route) &&
               c.number(r.first) &&
               c.bytes(r.screen, 24);
    case Op::offer:
        return r.role == Role::host &&
               c.bytes(r.fingerprint, 32) &&
               c.tail(r.sdp, 12288);
    case Op::answer:
        return r.role == Role::viewer &&
               c.bytes(r.offer_hash, 32) &&
               c.bytes(r.fingerprint, 32) &&
               c.tail(r.sdp, 12288);
    case Op::candidate:
        return endpoint &&
               c.tail(r.candidate, 1024);
    case Op::gathered:
        return endpoint;
    case Op::probe:
        return endpoint &&
               c.bytes(r.token, 32) &&
               c.bytes(r.signature, 64);
    case Op::echo_probe:
        return endpoint &&
               c.bytes(r.token, 32) &&
               c.bytes(r.signature, 64);
    case Op::direct_ready:
        return r.role == Role::viewer;
    case Op::abandon:
        return endpoint &&
               c.number(r.reason);
    case Op::barrier:
        return r.role == Role::host &&
               c.number(r.next_epoch) &&
               c.number(r.route) &&
               c.bytes(r.highest, 24);
    case Op::clear:
        return r.role == Role::viewer &&
               c.number(r.next_epoch) &&
               c.number(r.route) &&
               c.bytes(r.highest, 24) &&
               c.bytes(r.signature, 64);
    case Op::copy_from:
        return r.role == Role::viewer &&
               c.number(r.index);
    case Op::lease_seen:
        return r.role == Role::viewer &&
               c.number(r.lease);
    case Op::visibility:
        return r.role == Role::viewer && c.number(r.flags);
    case Op::pause_request:
        return r.role == Role::viewer &&
               c.number(r.request);
    case Op::pause:
        return r.role == Role::host &&
               c.number(r.request) &&
               c.number(r.pause);
    case Op::resume:
        return r.role == Role::host &&
               c.number(r.pause) &&
               c.bytes(r.echo, 24) &&
               c.bytes(r.frame, 24);
    case Op::input_refused:
        return r.role == Role::host && c.number(r.request);
    case Op::need_whole:
        return r.role == Role::viewer;
    case Op::wss_frame:
        return r.role == Role::host &&
               c.number(r.pause) &&
               c.bytes(r.echo, 24) &&
               c.tail(r.picture, 245646);
    case Op::ack:
        return r.role == Role::viewer &&
               c.number(r.lease) &&
               c.number(r.pause) &&
               c.number(r.recovery) &&
               c.bytes(r.proof, 109);
    case Op::piece:
        return r.role == Role::host &&
               c.number(r.lease) &&
               c.bytes(r.frame, 24) &&
               c.number(r.width) &&
               c.number(r.height) &&
               c.number(r.codec) &&
               c.number(r.config) &&
               c.number(r.flags) &&
               c.bytes(r.base, 24) &&
               c.number(r.total) &&
               c.number(r.part) &&
               c.number(r.count) &&
               c.bytes(r.whole_hash, 32) &&
               c.bytes(r.echo, 24) &&
               c.number(r.pause) &&
               c.tail(r.sealed, 916);
    case Op::hint:
        return endpoint &&
               c.bytes(r.signature, 64);
    case Op::stop:
        return r.role == Role::authority &&
               c.bytes(r.challenge, 32) &&
               c.number(r.started) &&
               c.number(r.deadline) &&
               c.bytes(r.signature, 64);
    case Op::host_stopped:
        return r.role == Role::host &&
               c.bytes(r.challenge, 32) &&
               c.number(r.flags) &&
               c.number(r.settled) &&
               c.bytes(r.signature, 64);
    case Op::viewer_stopped:
        return r.role == Role::viewer &&
               c.bytes(r.challenge, 32) &&
               c.number(r.flags) &&
               c.number(r.settled) &&
               c.bytes(r.signature, 64);
    case Op::ended:
        return r.role == Role::authority &&
               c.bytes(r.challenge, 32) &&
               c.number(r.ended) &&
               c.number(r.reason) &&
               c.tail(r.evidence, 298, 64) &&
               c.bytes(r.signature, 64);
    default: return false;
    }
}

inline bool nz(View b) { return std::any_of(b.begin(), b.end(), [](auto x) { return x != 0; }); }
inline std::uint64_t sequence(View id) {
    std::uint64_t n = 0;
    for (auto x : id.first(8)) n = n << 8 | x;
    return n;
}
inline bool frame(View id, bool optional = false) {
    return id.size() == 24 && ((optional && !nz(id)) ||
        (sequence(id) && sequence(id) <= max_number && nz(id.subspan(8))));
}
inline bool earlier(View id, View current) { return frame(id, true) && sequence(id) < sequence(current); }
inline bool signal(View value, bool sdp) {
    std::string_view prefix = sdp ? "v=0\r\n" : "candidate:";
    if (value.size() <= prefix.size() || !std::equal(prefix.begin(), prefix.end(), value.begin())) return false;
    std::size_t line = 0;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (sdp && value[i] == '\r') {
            if (!line || ++i == value.size() || value[i] != '\n') return false;
            line = 0;
        } else if (value[i] < 32 || value[i] > 126 || ++line > 1024) return false;
    }
    return !sdp || !line;
}
inline bool inner(const Record& r, View msg, staff_console::Op op) {
    const auto direction = op == staff_console::Op::ack ? staff_console::Direction::viewer_to_host : staff_console::Direction::host_to_viewer;
    const auto m = staff_console::decode(msg, direction);
    return m && m->op == op && m->generation == r.generation && m->mapping == r.mapping &&
        !(op == staff_console::Op::screen && m->kind == staff_console::ScreenKind::uac && m->control);
}
inline bool signed_op(Op op) {
    return op == Op::probe || op == Op::echo_probe || op == Op::clear || (op >= Op::hint && op <= Op::ended);
}
} // namespace detail

inline std::optional<Record> decode(View wire, Role from);

namespace detail {
inline bool valid(const Record& r, bool signing = false) {
    if (!nz(r.digest) || (!signing && signed_op(r.op) && !nz(r.signature))) return false;
    if (r.op == Op::hello || r.op >= Op::hint) {
        if (r.epoch || r.generation || r.mapping) return false;
    } else if (!r.epoch || !r.generation || !r.mapping) return false;
    const bool route = r.route == wss || r.route == direct;
    switch (r.op) {
    case Op::hello: return (r.features == 7 || r.features == 15) && r.chunk == 900 && r.lifetime == 150 && !r.turn;
    case Op::open: return route && r.first && inner(r, r.screen, staff_console::Op::screen) &&
        (r.route == wss || r.screen[13] == 2);
    case Op::offer: case Op::answer:
        return (r.op == Op::offer || nz(r.offer_hash)) && nz(r.fingerprint) && signal(r.sdp, true);
    case Op::candidate: return signal(r.candidate, false);
    case Op::gathered: case Op::direct_ready: case Op::need_whole: case Op::hint: return true;
    case Op::probe: case Op::echo_probe: return nz(r.token);
    case Op::abandon: return r.reason >= 1 && r.reason <= 5;
    case Op::barrier: case Op::clear:
        return route && r.next_epoch > r.epoch && frame(r.highest, true);
    case Op::copy_from: return r.index && r.index < max_number;
    case Op::lease_seen: return r.lease != 0;
    case Op::visibility: return r.flags <= 1;
    case Op::pause_request: return r.request != 0;
    case Op::pause: return r.pause != 0;
    case Op::resume: return r.pause && frame(r.frame) && frame(r.echo) && earlier(r.echo, r.frame);
    case Op::input_refused: return r.request != 0;
    case Op::wss_frame:
        return (inner(r, r.picture, staff_console::Op::frame) ||
                (!r.pause && inner(r, r.picture, staff_console::Op::tiles) &&
                 std::equal(r.echo.begin(), r.echo.end(), r.picture.begin() + 37))) &&
            earlier(r.echo, View(r.picture).subspan(13, 24));
    case Op::ack:
        return r.lease && (r.recovery == 0 || (r.recovery == 1 && r.pause)) &&
            std::equal(r.proof.begin(), r.proof.begin() + 4, "FVI2") && !nz(View(r.proof).subspan(4, 4)) &&
            inner(r, View(r.proof).subspan(8, 37), staff_console::Op::ack) && nz(View(r.proof).last(64));
    case Op::piece:
        return r.lease && frame(r.frame) && staff_console::valid_screen(r.width, r.height) &&
            r.codec == 1 && r.config == 1 && r.flags == 1 && !nz(r.base) &&
            r.total > 37 && r.total <= 245760 && r.count == (r.total + 899) / 900 && r.part < r.count &&
            nz(r.whole_hash) && earlier(r.echo, r.frame) &&
            r.sealed.size() == 16 + std::min(900u, r.total - 900u * r.part);
    case Op::stop: return nz(r.challenge) && r.started && r.deadline > r.started && r.deadline - r.started <= 3000;
    case Op::host_stopped: case Op::viewer_stopped: return nz(r.challenge) && r.flags == 7 && r.settled < 2500;
    case Op::ended: {
        if (!r.ended || r.reason < 1 || r.reason > 7 || !nz(r.challenge)) return false;
        if (r.reason != 1) return r.evidence.empty();
        if (r.evidence.size() != 2 * receipt_bytes) return false;
        auto h = decode(View(r.evidence).first(receipt_bytes), Role::host);
        auto v = decode(View(r.evidence).last(receipt_bytes), Role::viewer);
        return h && v && h->op == Op::host_stopped && v->op == Op::viewer_stopped &&
            h->digest == r.digest && v->digest == r.digest && h->challenge == r.challenge && v->challenge == r.challenge;
    }
    default: return false;
    }
}
} // namespace detail

inline std::optional<Record> decode(View wire, Role from) {
    if (wire.size() < header_bytes || wire.size() > 245724 || !std::equal(wire.begin(), wire.begin() + 4, "FC03") ||
        wire[5] != static_cast<std::uint8_t>(from)) return std::nullopt;
    Record r{};
    r.op = static_cast<Op>(wire[4]);
    r.role = from;
    detail::Reader reader{wire.subspan(6)};
    if (!detail::layout(reader, r) || !reader.rest.empty() || !detail::valid(r)) return std::nullopt;
    return r;
}
inline std::optional<Bytes> encode(const Record& r) {
    detail::Writer c{{'F','C','0','3', static_cast<std::uint8_t>(r.op), static_cast<std::uint8_t>(r.role)}};
    if (!detail::layout(c, r) || !detail::valid(r)) return std::nullopt;
    return std::move(c.out);
}

enum class Lane { media, probe, picture, control };
inline Lane lane(Op op) {
    if (op >= Op::stop && op <= Op::ended) return Lane::control;
    if (op == Op::piece) return Lane::picture;
    if (op == Op::probe || op == Op::echo_probe || op == Op::hint) return Lane::probe;
    return Lane::media;
}
// Supply the expected active, proposed, retiring or session scope from local state.
inline std::optional<Record> scoped(View wire, Role from, Lane channel, View digest,
                                    std::uint32_t epoch, std::uint32_t generation, std::uint32_t mapping) {
    auto r = decode(wire, from);
    if (!r || lane(r->op) != channel || !std::equal(digest.begin(), digest.end(), r->digest.begin(), r->digest.end()) ||
        r->epoch != epoch || r->generation != generation || r->mapping != mapping) return std::nullopt;
    return r;
}
// Only against the locally stored, still owed barrier. Consume that debt once.
template<class Verify> bool cleared(View barrier, View clear, Verify verify) {
    const auto b = decode(barrier, Role::host);
    if (!b || b->op != Op::barrier) return false;
    const auto c = scoped(clear, Role::viewer, Lane::media, b->digest, b->epoch, b->generation, b->mapping);
    return c && c->op == Op::clear && c->next_epoch == b->next_epoch && c->route == b->route &&
        c->highest == b->highest && verify(Role::viewer, clear.first(clear.size() - 64), clear.last(64));
}

inline std::optional<Bytes> signing_bytes(Record r) {
    if (!detail::signed_op(r.op)) return std::nullopt;
    r.signature.resize(64);
    detail::Writer c{{'F','C','0','3', static_cast<std::uint8_t>(r.op), static_cast<std::uint8_t>(r.role)}};
    if (!detail::layout(c, r) || !detail::valid(r, true)) return std::nullopt;
    c.out.resize(c.out.size() - 64);
    return std::move(c.out);
}

// Caller seals once per (key, epoch, frame sequence, part). Retransmit only the saved wire.
struct PieceContext { Bytes aad, nonce; };
inline std::optional<PieceContext> piece_context(Record r) {
    if (r.op != Op::piece || !r.total || r.total > 245760 || r.part * 900u >= r.total) return std::nullopt;
    r.sealed.resize(16 + std::min(900u, r.total - 900u * r.part));
    auto aad = encode(r);
    if (!aad) return std::nullopt;
    aad->resize(piece_header_bytes);
    detail::Writer n{{'F','C','0','3','-','P','I','E','C','E'}};
    n.number(r.epoch);
    n.number(detail::sequence(r.frame));
    n.number(r.part);
    return PieceContext{std::move(*aad), std::move(n.out)};
}

// One HKDF-SHA256 block. The provider takes (key, data), fills a 32-byte output and reports success.
// Use the peer's wiped secret buffer for the intermediate and result.
enum class Purpose : std::uint8_t { stream = 1, picture = 2 };
template<class Hmac> bool derive(View direction_key, View digest, Role sender, Purpose use,
                                 Hmac hmac, std::span<std::uint8_t, 32> prk, std::span<std::uint8_t, 32> out) {
    if (digest.size() != 32 || !detail::nz(digest) || direction_key.size() != 32 || !detail::nz(direction_key) ||
        (sender != Role::host && sender != Role::viewer) ||
        (use != Purpose::stream && !(use == Purpose::picture && sender == Role::host))) return false;
    const std::uint8_t info[]{'F','C','0','3',static_cast<std::uint8_t>(sender),static_cast<std::uint8_t>(use),1};
    return hmac(digest, direction_key, prk) && hmac(prk, View(info), out);
}

// The local clock starts at the first Stop, even if the signed challenge arrives later.
// clean includes all prior switch debt, uninterrupted clocks and no contradictions.
inline constexpr std::uint64_t clock_skew_ms = 2000;
struct StopCheck { std::uint64_t now_ms, elapsed_ms; bool clean; };
template<class Verify>
bool confirmed(View digest, View stop, View ended, StopCheck clock, Verify verify) {
    if (!clock.clean || clock.elapsed_ms >= 3000 || digest.size() != 32) return false;
    const auto s = decode(stop, Role::authority), e = decode(ended, Role::authority);
    if (!s || !e || s->op != Op::stop || e->op != Op::ended || e->reason != 1 ||
        !std::equal(digest.begin(), digest.end(), s->digest.begin()) || s->digest != e->digest || s->challenge != e->challenge ||
        e->ended < s->started || e->ended >= s->deadline || clock.now_ms >= s->deadline || e->ended > clock.now_ms + clock_skew_ms) return false;
    const auto check = [&](Role role, View w) { return verify(role, w.first(w.size() - 64), w.last(64)); };
    return check(Role::authority, stop) && check(Role::authority, ended) &&
        check(Role::host, View(e->evidence).first(receipt_bytes)) && check(Role::viewer, View(e->evidence).last(receipt_bytes));
}

} // namespace frontera::direct
