#pragma once

// The media peer's end of one helper: asks for a picture, copies it once out of the shared memory, and gives the memory back.
// The memory is read-only here. A picture counts only when all that stands next to it is what was asked for.

#include "secure_console_helper.hpp"
#include "staff_console_attempt.hpp"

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

private:
    void poll();

    std::shared_ptr<void> owner_; // Keeps the memory and the pipe. First, so that it goes last.
    std::span<const std::uint8_t> memory_;
    std::unique_ptr<secure_console::PeerPort> link_;
    std::optional<CaptureAnswer> answer_; // Complete once the helper has wiped the memory.
    bool busy_ = false, ready_ = false, stopped_ = false, broken_ = false, closed_ = false;
};

// Takes over the two handles that the Agent has put into this process. Null when anything about them is wrong. Both are closed
// in every case.
std::unique_ptr<HelperPort> open_shared_helper(const control::Message& helper);

} // namespace frontera::staff_peer
