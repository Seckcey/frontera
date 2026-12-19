#pragma once

// The technician's keyboard and mouse inside the helper. The Agent allows it, the technician's browser has signed every single
// event, and this decides at the very last moment whether it still belongs to the screen that the technician has seen. The
// media peer only carries events here and can make none. Nothing typed is ever kept, written down or said to anybody.
//
// ConsoleInput is the part that types. Every call returns at once, and Windows is asked on a thread of its own. InputLane puts
// it behind the link to the media peer and keeps the order in which a screen is closed and settled.

#include "secure_console_capture.hpp"
#include "secure_console_link.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <span>

namespace frontera::secure_console {

// What holds right now, from the Agent's own word and from what this helper has seen for it.
struct InputPermit {
    staff_console::Stamp stamp;
    staff_console::ScreenKind kind = staff_console::ScreenKind::unknown;
    bool prelogon = false, control = false;
    std::uint32_t session = 0, helper = 0, context = 0, page_revision = 0;
    Desktop desktop = Desktop::other;
    LayoutIdentity layout;
    std::uint64_t until = 0;                   // On the shared clock: the earliest end of all that this rests on.
    staff_console::Key32 manifest{}, viewer{}; // Who the technician is.
    std::function<bool()> cancelled;           // The Agent wants nothing typed right now, whatever is still on its way from it. From any thread.
};

// A picture that this helper has really given out, and all that it was of.
struct InputPicture {
    CaptureRef ref;
    LinkId nonce{};                 // The viewer's answer has to name it. Nobody else could know it before.
    std::uint64_t began_at = 0;     // On the shared clock.
    std::uint32_t page_revision = 0; // Only of a sign-in page.
    std::optional<FocusShape> focus; // Only of a sign-in page: what had the keyboard.
    std::function<bool()> unbroken; // Its desktop has had the input ever since. From any thread.
};

struct SignedAck { std::span<const std::uint8_t> proof; };
struct InputDispatch { std::uint32_t dispatch = 0; std::uint64_t until = 0; std::span<const std::uint8_t> proof; };
struct InputFence { staff_console::Stamp stamp; std::uint32_t last_dispatch = 0; };
struct InputResult { staff_console::Stamp stamp; std::uint32_t dispatch = 0; InputOutcome outcome = InputOutcome::refused; };

// Over this helper's whole life. Only numbers, never which keys.
struct InputAccount {
    bool work_settled = true, inputs_released = true, delivery_doubted = false;
    std::uint32_t last_dispatch = 0, started = 0, finished = 0; // The last one that it heard of, how many Windows was asked for, and how many of these have an end.
    std::uint16_t held = 0;
};

class ConsoleInput {
public:
    virtual ~ConsoleInput() = default;
    virtual void permit(const InputPermit& permit) = 0; // Again and again. Each one replaces the one before.
    virtual void published(const InputPicture& picture) = 0;
    virtual bool painted(const SignedAck& ack) = 0;        // True when this very picture is now the one that events may belong to.
    virtual bool dispatch(const InputDispatch& event) = 0; // False when it was refused at once. It has a result in either case.
    virtual void withdraw() = 0;                           // Nothing more is typed from here on, and everything that is held is let go.
    virtual void fence(const InputFence& fence) = 0;       // The last event that the peer has sent for this screen.
    virtual std::optional<InputResult> completed() = 0;    // Once for each event, in their order.
    virtual InputAccount account() const = 0;
    virtual void stop() = 0;                               // Like withdraw, and for good.
};

// Refuses everything. A helper that was given nothing better can never type.
std::unique_ptr<ConsoleInput> refusing_input();

class InputLane {
public:
    static constexpr std::uint64_t settle_us = 2'400'000;
    using Say = std::function<bool(const peer_link::Message&)>;

    InputLane(std::unique_ptr<ConsoleInput> input, Say say);

    void permit(const InputPermit& permit);
    void published(const InputPicture& picture) { input_->published(picture); }
    bool heard(const peer_link::Message& message, std::uint64_t now); // False when it is not about input.
    void withdraw(std::uint64_t now);
    void step(std::uint64_t now);           // Says what there is to say.
    bool settled() const { return !open_; } // Every screen that had input was closed and settled, also with the peer.
    bool busy() const { return open_ && (closing_ || !input_->account().work_settled); }
    InputAccount account() const { return input_->account(); }
    void stop(std::uint64_t now);

private:
    void begin(staff_console::Stamp stamp);

    std::unique_ptr<ConsoleInput> input_;
    Say say_;
    std::optional<staff_console::Stamp> open_; // The screen that has input, or that still has to be settled.
    bool closing_ = false, closed_told_ = false, fenced_ = false, stopped_ = false;
    std::uint32_t last_ = 0;
    std::uint64_t closing_at_ = 0;
};

} // namespace frontera::secure_console
