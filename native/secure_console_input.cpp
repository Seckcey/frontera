#include "secure_console_input.hpp"

#include <algorithm>
#include <deque>
#include <utility>

namespace frontera::secure_console {
namespace {

class Refusing final : public ConsoleInput {
public:
    void permit(const InputPermit&) override {}
    void published(const InputPicture&) override {}
    bool painted(const SignedAck&) override { return false; }
    bool dispatch(const InputDispatch& event) override {
        account_.last_dispatch = event.dispatch;
        const auto read = staff_console::read_proof(event.proof);
        results_.push_back({read ? staff_console::Stamp{read->message.generation, read->message.mapping} : staff_console::Stamp{}, event.dispatch, InputOutcome::refused});
        return false;
    }
    void withdraw() override {}
    void fence(const InputFence&) override {}
    std::optional<InputResult> completed() override {
        if (results_.empty()) return std::nullopt;
        const auto result = results_.front();
        results_.pop_front();
        return result;
    }
    InputAccount account() const override { return account_; }
    void stop() override {}

private:
    std::deque<InputResult> results_;
    InputAccount account_;
};

} // namespace

std::unique_ptr<ConsoleInput> refusing_input() { return std::make_unique<Refusing>(); }

InputLane::InputLane(std::unique_ptr<ConsoleInput> input, Say say) : input_(input ? std::move(input) : refusing_input()), say_(std::move(say)) {}

void InputLane::begin(staff_console::Stamp stamp) {
    open_ = stamp;
    closing_ = closed_told_ = fenced_ = false;
}

// No other screen gets input while the one before is not settled. The Agent says it again a moment later.
void InputLane::permit(const InputPermit& permit) {
    auto now = permit;
    if (stopped_ || !now.stamp.mapping || (open_ && (closing_ || *open_ != now.stamp))) now.control = false;
    if (now.control && !open_) begin(now.stamp);
    input_->permit(now);
}

bool InputLane::heard(const peer_link::Message& message, std::uint64_t now) {
    using peer_link::Op;
    switch (message.op) {
    case Op::paint:
        if (!open_) begin(message.stamp); // Allowed here or not, this screen is closed and settled like any other.
        input_->painted({message.proof});
        return true;
    case Op::dispatch:
        input_->dispatch({message.dispatch, message.until, message.proof});
        return true;
    case Op::fence:
        if (!open_) begin(message.stamp);
        fenced_ = true;
        last_ = message.dispatch;
        withdraw(now); // The peer has left this screen, whatever the Agent still allows on it.
        input_->fence({message.stamp, message.dispatch});
        return true;
    default: return false;
    }
}

void InputLane::withdraw(std::uint64_t now) {
    input_->withdraw();
    if (open_ && !std::exchange(closing_, true)) closing_at_ = now;
}

// First what became of every event, then that the screen is closed, and at last that everything came back, or that it did not.
void InputLane::step(std::uint64_t now) {
    while (const auto result = input_->completed()) {
        peer_link::Message news;
        news.op = peer_link::Op::result;
        news.stamp = result->stamp;
        news.dispatch = result->dispatch;
        news.outcome = result->outcome;
        say_(news);
    }
    if (!open_ || !closing_) return;
    peer_link::Message news;
    news.stamp = *open_;
    if (!std::exchange(closed_told_, true)) {
        news.op = peer_link::Op::input_closed;
        say_(news);
    }
    const auto account = input_->account();
    if (!fenced_ || (!(account.work_settled && account.inputs_released) && now - closing_at_ < settle_us)) return;
    news.op = peer_link::Op::released;
    news.dispatch = last_;
    news.work_settled = account.work_settled;
    news.inputs_released = account.inputs_released;
    news.delivery_doubted = account.delivery_doubted;
    say_(news);
    open_.reset();
}

void InputLane::stop(std::uint64_t now) {
    stopped_ = true;
    withdraw(now);
    input_->stop();
}

} // namespace frontera::secure_console
