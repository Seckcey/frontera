#pragma once

// What the helper does inside the Windows session, without the Windows calls themselves. It looks only while the Agent says so
// and only at what that permission names, puts one picture at a time into the memory that it shares with the media peer, and
// after every withdrawal gives the Agent its own account. It has no network, no keys and no commands. Typing and clicking are
// secure_console_input.hpp's, and only what the technician's browser has signed. Everything here runs on one thread and never waits.
//
// A helper has one of two parts for its whole life. The protected one shows the lock curtain and the sign-in page. The ordinary one
// shows the open desktop, and only while its own Stop panel there is proven.

#include "record_pipe.hpp"
#include "secure_console_capture.hpp"
#include "secure_console_input.hpp"
#include "secure_console_link.hpp"
#include "secure_console_panel.hpp"

#include <atomic>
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
        std::shared_ptr<const PanelPort> panel; // It also has to be proven at the very moment of asking, and without a break since then.
        std::uint32_t breaks = 0;
    };
    void set(const Now& now) { const std::scoped_lock held(lock_); now_ = now; }
    void close() { const std::scoped_lock held(lock_); now_.open = false; }
    bool fits(const CaptureRef& ref, std::uint64_t at) const;
    // The Stop panel is proven, and has been ever since these breaks were counted: the number of interruptions that this proof holds
    // for. Nothing for a helper without a panel.
    std::optional<std::uint64_t> panel_proof(std::uint32_t breaks, const std::function<std::uint64_t()>& clock) const;

private:
    bool panel_fits_held(std::uint32_t breaks, std::uint64_t at) const;
    mutable std::mutex lock_;
    Now now_;
};

// The screen that a display is woken for. All of it has to be true right before the event.
struct WakeFor {
    Desktop desktop{};
    std::uint32_t session = 0;
    bool prelogon = false; // Nobody has signed in. Otherwise somebody has, and the PC is locked.
};

// The display of this PC, for the one thing that a helper may do to it. Every call returns at once.
class DisplayPort {
public:
    virtual ~DisplayPort() = default;
    // Wakes it with one event that moves nothing, once for each helper at most. `still` is asked right before that, on another
    // thread.
    virtual bool begin_wake(const WakeFor& screen, std::function<bool()> still) = 0;
    virtual std::optional<agent_link::Wake> finished() = 0; // Once.
    virtual bool idle() const = 0;                          // No wake is going on.
    virtual bool keep(bool on) = 0;                         // Asks Windows to leave it on, or takes that back. Gives what holds now.
};
std::unique_ptr<DisplayPort> windows_display();

class ConsoleHelper {
public:
    static constexpr std::uint64_t fresh_us = 250'000, pace_us = 100'000, patience_us = 500'000, settle_us = 2'400'000;
    // How old a picture may get, from before it is taken. It also needs leave at every step, without a gap since then. That leave is
    // never older than `fresh_us`, so what is given out was seen in front within that time.
    static constexpr std::uint64_t picture_us = 500'000;
    // For how long the panel goes on saying that the technician can control this PC, after leave has ended. One screen follows another
    // in less time than that, and the words do not change back and forth meanwhile.
    static constexpr std::uint64_t control_rests_us = 3'000'000;

    struct Attachment {                   // What the Agent's Open brings.
        std::shared_ptr<void> owner;      // Whatever keeps the two below alive. First, so that it goes last.
        std::unique_ptr<PeerPort> peer;   // Null when something about it was wrong.
        std::span<std::uint8_t> memory;   // Writable, and zero.
        std::function<bool()> cancelled;  // The Agent wants no wake any more. Asked on any thread.
        std::function<bool()> input_cancelled; // The Agent wants nothing typed or clicked now. Asked on any thread.
        std::shared_ptr<PanelPort> panel; // The Stop panel of an ordinary helper. Any other one has none.
    };
    // The second one is what the Stop panel asks, from its own thread: whether the Agent lets the technician type and click here.
    using Attach = std::function<Attachment(const agent_link::Message& open, std::function<bool()> control)>;
    using Clock = std::function<std::uint64_t()>;

    ConsoleHelper(AgentPort& agent, Attach attach, std::unique_ptr<ScreenSource> source, Clock clock, std::unique_ptr<DisplayPort> display = nullptr,
                  std::unique_ptr<ConsoleInput> input = nullptr); // Without one, nothing can be typed.
    ~ConsoleHelper();

    // From the thread that looks, at a steady pace. `at` was read before Windows was asked anything. `keys` is of the same moment.
    void looked(const std::optional<SurfaceFacts>& facts, std::uint64_t at, agent_link::Keys keys = agent_link::Keys::unknown);

    void step();
    std::uint64_t next_wake(); // On the shared clock.
    bool started() const { return helper_ != 0; } // Looking may begin.
    bool over() const { return over_; }
    bool capture_rests(); // Nothing is awaited from the capture's own thread. For tests, whose clock must not run ahead of it.
    std::uint64_t pages_told() const { return pages_told_; } // Goes up with each comparison. Worth a look at once, because the Agent judges both together.

private:
    struct Look { SurfaceFacts facts; std::uint64_t at = 0; PanelEvidence panel; agent_link::Keys keys{}; };

    void take(const agent_link::Message& message);
    void take_looks();
    void take_panel();
    bool panel_settled() const; // The Agent knows the last word of the panel.
    void take_peer();
    void take_capture();
    void begin_capture();
    void publish(const CaptureRef& ref);
    void answer_nothing();
    void withdraw();
    void hide();
    void account();
    void follow_display();
    void expire();
    void close_peer();
    void end();
    bool allowed() const; // The current permission still holds, for comparing at least.
    bool wanted() const;  // It also covers the picture that the peer waits for.
    bool panel_holds() const; // Proven now, and without a break that has not been dealt with. Always true for a helper without one.
    std::uint64_t limit() const; // When the first thing ends that the current permission rests on.
    void follow_leave();
    bool serves(const agent_link::Message& leave) const; // It is this helper's part to show such a screen.
    void refresh();

    AgentPort& agent_;
    Attach attach_;
    Clock clock_;
    std::shared_ptr<Allowance> allowance_ = std::make_shared<Allowance>();
    ProtectedCapture capture_;
    Attachment attachment_;
    std::uint32_t helper_ = 0;
    bool ordinary_ = false;
    bool position_requested_ = false; // A legacy Agent expects Look to end at Keys.
    std::uint32_t breaks_ = 0; // Of the panel, as far as they have been dealt with.
    std::uint32_t breaks_told_ = 0; // The Agent knows about these.
    PanelLoss panel_told_ = PanelLoss::none; // How the Agent was told that the panel ended. It can be told once.
    // Until when the panel says that the technician has control. Zero until the Agent has said so.
    static constexpr std::uint64_t while_permitted = ~std::uint64_t{0};
    std::shared_ptr<std::atomic<std::uint64_t>> control_until_ = std::make_shared<std::atomic<std::uint64_t>>(0);

    std::mutex looks_lock_;
    std::vector<std::optional<Look>> arrived_;
    std::map<std::uint64_t, Look> looks_; // The last few that the Agent knows.
    std::optional<Look> latest_;

    std::optional<agent_link::Message> permit_;
    std::uint64_t revision_ = 0;
    std::uint32_t dead_context_ = 0; // The Agent numbers pages upwards. Up to this one they are gone, and none of them is ever shown again.
    std::uint32_t page_ = 0;         // The page that was compared last and has not changed since. Zero when nobody can say that.
    std::uint64_t pages_told_ = 0;

    std::optional<CaptureAsk> ask_;
    std::uint64_t asked_at_ = 0;
    std::uint32_t publication_ = 0, published_ = 0; // The last number used, and the one that is out or zero.
    std::size_t used_ = 0;

    std::uint32_t number_ = 0;
    std::optional<CaptureRef> working_;
    std::uint64_t began_at_ = 0, began_revision_ = 0; // With the leave of this number.
    bool void_ = false;                               // Leave has ended since then. Whatever comes of it says nothing.
    std::uint64_t leave_until_ = 0;                   // As of the last look at it.
    bool gap_ = false;                                // There was a moment without leave since then, also when there is again. The picture is worthless.
    bool forget_ = false;                             // The page's first picture goes as soon as nothing uses it.
    static constexpr std::uint64_t renewal_us = 60'000; // How long a page waits for newer leave, so that its picture has time left.

    std::optional<std::uint64_t> owes_account_; // For this withdrawal.
    std::uint64_t withdrawn_at_ = 0;
    staff_console::Stamp last_stamp_;
    bool finishing_ = false, asked_to_finish_ = false, stopped_ = false, over_ = false;
    bool peer_closing_ = false, peer_done_ = false;

    std::unique_ptr<DisplayPort> display_;
    std::shared_ptr<std::atomic<bool>> may_wake_; // For the wake that is going on.
    std::uint64_t wake_revision_ = 0, keep_revision_ = 0, keep_until_ = 0;
    std::uint64_t finishing_at_ = 0;

    InputLane input_;
};

} // namespace frontera::secure_console
