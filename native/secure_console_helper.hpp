#pragma once

// What the helper does inside the Windows session, without the Windows calls themselves. It looks only while the Agent says so
// and only at what that permission names, puts one picture at a time into the memory that it shares with the media peer, and
// after every withdrawal gives the Agent its own account. It has no network, no keys, no commands and no input. Everything here
// runs on one thread and never waits.

#include "record_pipe.hpp"
#include "secure_console_capture.hpp"
#include "secure_console_link.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

namespace frontera::secure_console {

// One end of a link. Nothing that does not follow is ever given or sent.
template <class M> class LinkPort {
public:
    virtual ~LinkPort() = default;
    virtual std::optional<M> next() = 0;
    virtual bool send(const M& message) = 0; // False when it may not be sent, or when the other end is gone.
    virtual bool failed() const = 0;
};
using AgentPort = LinkPort<agent_link::Message>;
using PeerPort = LinkPort<peer_link::Message>;

// The real one, over a pipe that somebody else has verified.
class AgentEnd final : public AgentPort {
public:
    AgentEnd(HANDLE pipe, const LinkId& link) : link_(link), pipe_(pipe, {'F', 'H', 'C', '1'}, link_header_bytes, link_max_bytes, static_cast<std::uint8_t>(agent_link::Op::finish)) {}
    std::optional<agent_link::Message> next() override;
    bool send(const agent_link::Message& message) override;
    bool failed() const override { return broken_ || pipe_.failed(); }
    HANDLE ready() const { return pipe_.ready(); }
    bool sent(DWORD wait_ms) { return pipe_.sent(wait_ms); }

private:
    LinkId link_;
    agent_link::Order order_;
    std::uint32_t sent_ = 0, received_ = 0;
    bool broken_ = false;
    records::RecordPipe pipe_;
};

class PeerEnd final : public PeerPort {
public:
    PeerEnd(HANDLE pipe, const LinkId& link, bool helper) : link_(link), helper_(helper), pipe_(pipe, {'F', 'H', 'P', '1'}, link_header_bytes, link_max_bytes) {}
    std::optional<peer_link::Message> next() override;
    bool send(const peer_link::Message& message) override;
    bool failed() const override { return broken_ || pipe_.failed(); }
    HANDLE ready() const { return pipe_.ready(); }

private:
    LinkId link_;
    bool helper_;
    peer_link::Order order_;
    std::uint32_t sent_ = 0, received_ = 0;
    bool broken_ = false;
    records::RecordPipe pipe_;
};

// What the capture thread may ask at any moment. Changed on the helper's own thread.
class Allowance {
public:
    struct Now {
        bool open = false;
        std::uint64_t until = 0; // On the shared clock: the earliest of the permission's end and the age of the last look.
        CaptureRef ref;          // Everything except the number and the time.
    };
    void set(const Now& now) { const std::scoped_lock held(lock_); now_ = now; }
    void close() { const std::scoped_lock held(lock_); now_.open = false; }
    bool fits(const CaptureRef& ref, std::uint64_t at) const;

private:
    mutable std::mutex lock_;
    Now now_;
};

class ConsoleHelper {
public:
    static constexpr std::uint64_t fresh_us = 250'000, pace_us = 100'000, patience_us = 500'000, settle_us = 2'400'000;

    struct Attachment {                   // What the Agent's Open brings.
        std::unique_ptr<PeerPort> peer;   // Null when something about it was wrong.
        std::span<std::uint8_t> memory;   // Writable, and zero.
        std::shared_ptr<void> owner;      // Whatever keeps the two above alive.
    };
    using Attach = std::function<Attachment(const agent_link::Message& open)>;
    using Clock = std::function<std::uint64_t()>;

    ConsoleHelper(AgentPort& agent, Attach attach, std::unique_ptr<ScreenSource> source, Clock clock);
    ~ConsoleHelper();

    // From the thread that looks, at a steady pace. `at` was read before Windows was asked anything.
    void looked(const std::optional<SurfaceFacts>& facts, std::uint64_t at);

    void step();
    std::uint64_t next_wake(); // On the shared clock.
    bool started() const { return helper_ != 0; } // Looking may begin.
    bool over() const { return over_; }

private:
    struct Look { SurfaceFacts facts; std::uint64_t at = 0; };

    void take(const agent_link::Message& message);
    void take_looks();
    void take_peer();
    void take_capture();
    void begin_capture();
    void publish(const CaptureRef& ref);
    void answer_nothing();
    void withdraw();
    void hide();
    void account();
    void end();
    bool allowed() const; // The current permission still holds, for comparing at least.
    bool wanted() const;  // It also covers the picture that the peer waits for.
    void refresh();

    AgentPort& agent_;
    Attach attach_;
    Clock clock_;
    std::shared_ptr<Allowance> allowance_ = std::make_shared<Allowance>();
    ProtectedCapture capture_;
    Attachment attachment_;
    std::uint32_t helper_ = 0;

    std::mutex looks_lock_;
    std::vector<std::optional<Look>> arrived_;
    std::map<std::uint64_t, Look> looks_; // The last few that the Agent knows.
    std::optional<Look> latest_;

    std::optional<agent_link::Message> permit_;
    std::uint64_t revision_ = 0;
    std::uint32_t dead_context_ = 0; // The Agent numbers pages upwards. Up to this one they are gone, and none of them is ever shown again.

    std::optional<CaptureAsk> ask_;
    std::uint64_t asked_at_ = 0;
    std::uint32_t publication_ = 0, published_ = 0; // The last number used, and the one that is out or zero.
    std::size_t used_ = 0;

    std::uint32_t number_ = 0;
    std::optional<CaptureRef> working_;
    std::uint64_t began_at_ = 0;

    std::optional<std::uint64_t> owes_account_; // For this withdrawal.
    std::uint64_t withdrawn_at_ = 0;
    staff_console::Stamp last_stamp_;
    bool finishing_ = false, asked_to_finish_ = false, stopped_ = false, over_ = false;
    std::uint64_t finishing_at_ = 0;
};

} // namespace frontera::secure_console
