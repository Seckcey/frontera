#pragma once

#include "capture_state.hpp"
#include "session_protocol.hpp"
#include "ui_bundle.hpp"
#include "protocol.hpp"

#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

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

class RequestPresentation {
public:
    template <class Verify>
    bool present(Verify verify) { return !shown_ && apply(verify); }

    template <class Verify>
    bool update(Verify verify) { return shown_ && apply(verify); }

    void stop() { stopped_ = true; }
    bool changing() const { return changing_; }
    bool may_start() const { return shown_ && !changing_ && !stopped_; }

private:
    template <class Verify>
    bool apply(Verify& verify) {
        if (changing_ || stopped_) return false;
        // SetWindowPos may dispatch Stop inline. Cleanup can finish when placement returns.
        changing_ = true;
        shown_ = verify();
        changing_ = false;
        stopped_ = stopped_ || !shown_;
        return !stopped_;
    }

    bool shown_ = false;
    bool changing_ = false;
    bool stopped_ = false;
};

enum class Release { settled, desktop_lost, blocked, busy };

// Held input is released only while the shared desktop is the input desktop. What cannot be
// released stays held and owed, so cleanup is not complete until this returns settled.
template <class Held, class Desktop>
Release release_held(Held& held, Desktop on_shared_desktop) {
    if (held.empty()) return Release::settled;
    if (!on_shared_desktop()) return Release::desktop_lost;
    return held.release() ? Release::settled : Release::blocked;
}

// Every release and every injected packet goes through this one guard. SendInput can run a callback
// before it returns, and what is held changes only afterward. A release asked for in between would repeat
// the up that is on its way, or miss the press that is. It therefore injects nothing and is `busy`, which
// is neither settled nor failed. Nothing waits: a release on the stack covers everything held, and a
// packet on the stack is followed directly by the release it owes.
class ReleaseGuard {
public:
    template <class Held, class Desktop>
    Release release(Held& held, Desktop on_shared_desktop) {
        if (injecting_) {
            owed_ = true;
            return Release::busy;
        }
        injecting_ = true;
        const auto result = release_held(held, on_shared_desktop);
        injecting_ = owed_ = false;
        return result;
    }

    template <class Inject, class Let>
    bool inject(Inject packet, Let release_owed) {
        const bool outer = std::exchange(injecting_, true);
        const bool injected = packet();
        injecting_ = outer;
        if (!outer && std::exchange(owed_, false)) release_owed();
        return injected;
    }

private:
    bool injecting_ = false;
    bool owed_ = false;
};

enum class Access { live, gone, worker_ended, session_expired, worker_expired, desktop_lost, link_ended };

// What a ticket depends on, read at one moment without running a callback. The link has its own
// deadline and can be cancelled before its notice arrives, so it is read directly, and last.
template <class Desktop, class Link>
Access ticket_access(bool blocked, Desktop on_shared_desktop, Link link_current) {
    if (blocked) return Access::gone;
    if (!on_shared_desktop()) return Access::desktop_lost;
    return link_current() ? Access::live : Access::link_ended;
}

// Everything that remote input and pixels depend on, read at one moment. A callback can finish a
// stop and destroy the worker, so the worker is compared before it is used.
template <class Worker, class Desktop, class Link>
Access managed_access(bool blocked, const Worker* expected, const Worker* current, Session& session,
                      std::uint64_t now, Desktop on_shared_desktop, Link link_current) {
    if (blocked || !expected || expected != current || session.phase() != Phase::active) return Access::gone;
    if (expected->terminal_reason() != CaptureEnd::none) return Access::worker_ended;
    if (!session.active(now)) return Access::session_expired;
    if (!expected->permitted(now)) return Access::worker_expired;
    return ticket_access(false, on_shared_desktop, link_current);
}

// Panel and WebView validation can run callbacks, so a fact checked before it is checked again after it.
template <class Check, class Validate>
bool valid_through(Check check, Validate validate) { return check() && validate() && check(); }

// Reads the view in steps. A step can call WebView2, which can run a callback that fails the view, or
// closes it and resets its interfaces, so `open` is asked again before the next step uses them.
template <class Open, class... Steps>
bool while_open(Open open, Steps... steps) { return ((open() && steps()) && ...); }

// Posts the one ticket. The page check calls WebView2, which can run a Stop or outlast the link, so
// `permitted` is read again after it, directly before the post. Nothing is retried.
template <class Permitted, class Current, class Post>
bool deliver_ticket(Page& page, Permitted permitted, Current current, Post post) {
    if (!valid_through(permitted, [&] { return current() && page == Page::waiting; })) return false;
    page = Page::delivered;
    if (post()) return true;
    page = Page::ended;
    return false;
}

// Posts one frame from its prepared buffer. Preparing the buffer and copying into it can each outlast
// the link or a lease, so `permitted` is read before any pixel is copied and again directly before the
// post. Pixels that were copied but not posted are wiped. Nothing is retried.
template <class Permitted, class Copy, class Post, class Wipe>
bool deliver_frame(Permitted permitted, Copy copy, Post post, Wipe wipe) {
    if (!permitted()) return false;
    copy();
    if (permitted() && post()) return true;
    wipe();
    return false;
}

// Takes one frame from the preparation of its shared buffer to the release of that buffer. Closing or
// releasing it can run a callback, even after a failed preparation. A frame that was not posted is
// therefore `refused` first, directly after any copy was wiped, so a click or WM_CLOSE inside the
// release cannot overtake the loss that was already observed.
template <class Prepare, class Deliver, class Refused, class Let>
bool carry_frame(Prepare prepare, Deliver deliver, Refused refused, Let release) {
    const bool sent = prepare() && deliver();
    if (!sent) refused();
    release();
    return sent;
}

// Counts the managed frames that are still on the stack, because a callback inside one can deliver
// another. A stop that begins there ends access and releases held input at once, but it may finish only
// after the outermost frame has released its buffer and wiped the host's own pixels.
class FrameFlight {
public:
    constexpr bool active() const { return depth_ != 0; }

    template <class Deliver, class Finish>
    void run(Deliver deliver, Finish finish) {
        ++depth_;
        deliver();
        if (--depth_ == 0) finish();
    }

private:
    unsigned depth_ = 0;
};

// One lease with the absolute deadline it had when the page sent it. The deadline cannot wrap.
struct LeaseGrant {
    std::uint32_t sequence = 0;
    std::uint32_t ttl = 0;
    std::uint64_t deadline = 0;
};

constexpr LeaseGrant received_lease(const Packet& packet, std::uint64_t now) {
    constexpr auto latest = std::numeric_limits<std::uint64_t>::max();
    return {packet.first, packet.second, latest - now > packet.second ? now + packet.second : latest};
}

// An up packet that cannot be injected releases everything held instead. It is never replayed.
constexpr bool releases_input(const Packet& packet) {
    return packet.type == PacketType::release ||
           ((packet.type == PacketType::key || packet.type == PacketType::button) && packet.second == 0);
}

enum class Inline { handle, defer, drop };

// Panel placement, or the checks for another packet, can deliver WebView messages inline. Only
// Stop is handled there. Presses and movement are dropped and never queued. A release or any up
// becomes one release of all held input. It completes as soon as the outermost placement or
// packet returns: after the press that started the placement, and before any other input. The
// page sends each lease once, so the newest one is kept with its original deadline. A frame
// demand, a verified offer and a link notification each become one obligation. Those and the
// lease drain from a posted message after the panel is verified again. Stop clears everything,
// and final cleanup then releases held input.
class InlineGate {
public:
    struct Drain {
        bool release = false;
        bool link = false;
        bool consent = false;
        bool frame = false;
        std::optional<LeaseGrant> lease;
    };

    constexpr bool busy(bool placing) const { return placing || running_; }

    constexpr Inline admit(const Packet& packet, std::uint64_t now) {
        if (packet.type == PacketType::stop) return Inline::handle;
        if (releases_input(packet)) return owe(release_);
        if (packet.type == PacketType::frame) return owe(frame_);
        if (packet.type == PacketType::consent) return owe(consent_);
        if (packet.type != PacketType::lease || (lease_ && packet.first <= lease_->sequence)) return Inline::drop;
        lease_ = received_lease(packet, now);
        return Inline::defer;
    }

    // The link keeps its command and its own deadlines during placement. Only the notification waits.
    constexpr bool defer_link(bool placing) {
        if (placing) link_ = true;
        return placing;
    }

    // Handles one packet, or one drain, to its end. An older release completes first, and one that
    // became owed meanwhile completes directly afterward.
    template <class Handle, class Let>
    void run(Handle handle, Let release) {
        settle(false, release);
        running_ = true;
        handle();
        running_ = false;
        settle(false, release);
    }

    // Completes an owed release once no placement or packet is still running. Windows can deliver
    // another packet before that release returns, so the gate stays busy until it does. The release
    // covers every up that arrives meanwhile. Its obligation, and no other, is cleared afterward.
    template <class Let>
    void settle(bool placing, Let release) {
        if (busy(placing) || !release_) return;
        running_ = true;
        release();
        running_ = release_ = false;
    }

    constexpr bool pending() const { return release_ || link_ || consent_ || frame_ || lease_; }

    // Nothing drains inside a later placement or packet. It posts the drain again when it returns.
    constexpr std::optional<Drain> take(bool placing) {
        if (busy(placing) || !pending()) return std::nullopt;
        const Drain drain{release_, link_, consent_, frame_, lease_};
        clear();
        return drain;
    }

    constexpr void clear() {
        release_ = link_ = consent_ = frame_ = false;
        lease_.reset();
    }

private:
    static constexpr Inline owe(bool& obligation) {
        obligation = true;
        return Inline::defer;
    }

    bool running_ = false;
    bool release_ = false;
    bool link_ = false;
    bool consent_ = false;
    bool frame_ = false;
    std::optional<LeaseGrant> lease_;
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
