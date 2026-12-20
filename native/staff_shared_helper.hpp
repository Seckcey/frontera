#pragma once

// The media peer's end of one helper: asks for a picture, copies it once out of the shared memory, and gives the memory back.
// The memory is read-only here. A picture counts only when all that stands next to it is what was asked for. It also carries what
// the viewer has signed, and keeps the order in which a screen with input is left and settled.

#include "secure_console_helper.hpp"
#include "staff_console_attempt.hpp"

#include <deque>
#include <memory>
#include <span>

namespace frontera::staff_peer {

class SharedHelper final : public HelperPort {
public:
    SharedHelper(std::unique_ptr<secure_console::PeerPort> link, std::span<const std::uint8_t> memory, std::shared_ptr<void> owner = nullptr)
        : owner_(std::move(owner)), memory_(memory), link_(std::move(link)) {}

    bool begin(const CaptureAsk& ask) override;
    std::optional<CaptureAnswer> finished() override;
    void stop() override;
    bool given_back() override;

    void move_tab(staff_console::Stamp stamp, View proof) override;
    bool painted(staff_console::Stamp stamp, View proof) override;
    bool dispatch(staff_console::Stamp stamp, std::uint32_t number, std::uint64_t until_us, View proof) override;
    std::optional<InputAnswer> answered() override;
    bool suspend() override;
    bool let_go() override;
    void leave_input() override;
    std::optional<staff_console::Stamp> closed_screen() override;
    bool input_settled() override;
    bool input_lost() override;
    std::optional<bool> input_released() override;
    bool spent() override;
    bool input_closed(); // The helper has closed the screen that has input now, and it is not settled yet.

private:
    void poll();
    void hear_words();
    void hear_input(const secure_console::peer_link::Message& message);

    std::shared_ptr<void> owner_; // Keeps the memory and the pipe. First, so that it goes last.
    std::span<const std::uint8_t> memory_;
    std::unique_ptr<secure_console::PeerPort> link_;
    std::optional<CaptureAnswer> answer_; // Complete once the helper has wiped the memory.
    bool busy_ = false, ready_ = false, stopped_ = false, broken_ = false, closed_ = false;

    std::optional<staff_console::Stamp> screen_; // The one that has input, or that is not settled yet.
    bool left_ = false, shut_ = false, lost_ = false; // We have left it; the helper has closed it.
    std::optional<staff_console::Stamp> closed_screen_; // Not told yet. It can be settled by then.
    struct Account { std::uint32_t dispatch = 0; bool released = false; };
    std::optional<Account> account_;                    // What the helper said last about everything that was held, and up to which event that counts.
    bool suspending_ = false, let_go_ = false;        // It was asked to let go of everything, and has not answered yet; it has.
    std::uint32_t sent_ = 0, heard_ = 0;         // The last event that went to this helper, and the last one that came back.
    std::deque<InputAnswer> answers_;
    std::deque<secure_console::peer_link::Message> words_; // About input, that nobody has heard yet. See hear_words.
};

// Takes over the two handles that the Agent has put into this process. Null when anything about them is wrong. Both are closed
// in every case.
std::unique_ptr<HelperPort> open_shared_helper(const control::Message& helper);

} // namespace frontera::staff_peer
