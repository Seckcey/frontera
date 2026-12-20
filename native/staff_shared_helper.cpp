#include "staff_shared_helper.hpp"

#include <algorithm>
#include <cstring>

namespace frontera::staff_peer {

using secure_console::SlotHeader;
using PeerMessage = secure_console::peer_link::Message;
using SlotOp = secure_console::peer_link::Op;

bool SharedHelper::begin(const CaptureAsk& ask) {
    if (busy_ || stopped_ || broken_ || closed_) return false;
    PeerMessage message;
    message.op = SlotOp::ask;
    message.ask = ask;
    if (!link_->send(message)) return false;
    busy_ = true;
    ready_ = false;
    answer_.emplace();
    answer_->ask = ask;
    return true;
}

void SharedHelper::poll() {
    while (const auto message = link_->next()) {
        if (message->op == SlotOp::result || message->op == SlotOp::input_closed || message->op == SlotOp::released || message->op == SlotOp::suspended) {
            words_.push_back(*message);
            continue;
        }
        if (message->op == SlotOp::wiped) {
            busy_ = false;
            ready_ = true;
            continue;
        }
        if (message->op == SlotOp::closing) { // It takes nothing more. An ask that crossed this has no picture.
            closed_ = true;
            if (std::exchange(busy_, false)) ready_ = true;
            PeerMessage last;
            last.op = SlotOp::done;
            link_->send(last);
            continue;
        }
        if (!message->publication) { // There is no picture of that. Nothing was in the memory.
            busy_ = false;
            ready_ = true;
            continue;
        }
        SlotHeader header;
        if (memory_.size() >= sizeof(header)) std::memcpy(&header, memory_.data(), sizeof(header));
        const auto& ask = answer_->ask;
        const SlotHeader wanted{secure_console::slot_magic, message->publication, ask.number, ask.width, ask.height};
        const auto bytes = std::size_t{ask.width} * ask.height * 4;
        if (header == wanted && memory_.size() >= secure_console::slot_header_bytes + bytes && !stopped_ && answer_->picture.reserve(ask.width, ask.height))
        {
            std::memcpy(answer_->picture.pixels().data(), memory_.data() + secure_console::slot_header_bytes, bytes);
            answer_->until = static_cast<double>(message->until) / 1'000;
            answer_->nonce = message->nonce;
        }
        else if (!stopped_) broken_ = true; // Not what was asked for. It is still given back, and nothing is asked for any more.
        PeerMessage back;
        back.op = SlotOp::give_back;
        back.publication = message->publication;
        link_->send(back);
    }
    hear_words();
}

// One word after another, and none that came after a result before somebody has taken that result. Every question here can bring new
// words with it. So whoever asks whether a screen is settled, closed or lost already knows everything that was said before that.
void SharedHelper::hear_words() {
    while (answers_.empty() && !words_.empty()) {
        const auto word = std::move(words_.front());
        words_.pop_front();
        hear_input(word);
    }
}

// ---- input

bool SharedHelper::painted(staff_console::Stamp stamp, View proof) {
    poll();
    if (stopped_ || closed_ || link_->failed() || (screen_ && (*screen_ != stamp || left_ || shut_))) return false;
    PeerMessage message;
    message.op = SlotOp::paint;
    message.stamp = stamp;
    message.proof.assign(proof.begin(), proof.end());
    if (!link_->send(message)) return false;
    if (!screen_) {
        left_ = shut_ = suspending_ = let_go_ = false;
        account_.reset();
    }
    screen_ = stamp;
    return true;
}

void SharedHelper::move_tab(staff_console::Stamp stamp, View proof) {
    poll();
    if (stopped_ || closed_ || link_->failed() || screen_ != stamp || left_ || shut_ || suspending_) return;
    PeerMessage message;
    message.op = SlotOp::move_tab;
    message.stamp = stamp;
    message.proof.assign(proof.begin(), proof.end());
    link_->send(message);
}

bool SharedHelper::dispatch(staff_console::Stamp stamp, std::uint32_t number, std::uint64_t until_us, View proof) {
    poll();
    if (stopped_ || closed_ || link_->failed() || screen_ != stamp || left_ || shut_) return false;
    PeerMessage message;
    message.op = SlotOp::dispatch;
    message.stamp = stamp;
    message.dispatch = number;
    message.until = until_us;
    message.proof.assign(proof.begin(), proof.end());
    // Once it was accepted for sending, nobody can say any more that it never arrived. Its result says what became of it.
    if (!link_->send(message)) return false;
    sent_ = number;
    if (!heard_) heard_ = number - 1;
    return true;
}

void SharedHelper::hear_input(const PeerMessage& message) {
    if (message.op == SlotOp::result) {
        using staff_console::Delivery;
        using secure_console::InputOutcome;
        heard_ = message.dispatch;
        answers_.push_back({message.stamp, message.dispatch, message.outcome == InputOutcome::delivered ? Delivery::delivered : message.outcome == InputOutcome::refused ? Delivery::refused : Delivery::unknown,
                            message.placement});
        return;
    }
    if (message.op == SlotOp::suspended) {
        if (!message.inputs_released || message.delivery_doubted) lost_ = true;
        account_ = Account{message.dispatch, message.inputs_released};
        suspending_ = false;
        let_go_ = true;
        return;
    }
    if (message.op == SlotOp::input_closed) {
        if (!screen_) { // It had allowed this screen before the viewer has painted anything of it.
            screen_ = message.stamp;
            left_ = false;
        }
        shut_ = true;
        closed_screen_ = message.stamp;
        return leave_input();
    }
    account_ = Account{message.dispatch, message.inputs_released};
    if (!(message.work_settled && message.inputs_released) || message.delivery_doubted) lost_ = true; // Nothing later makes that good.
    screen_.reset();
    left_ = shut_ = suspending_ = let_go_ = false;
}

// A screen that the helper has not heard of yet has nothing that it could let go of.
bool SharedHelper::suspend() {
    poll();
    if (stopped_ || closed_ || link_->failed() || !screen_ || left_ || shut_ || suspending_) return false;
    PeerMessage message;
    message.op = SlotOp::suspend;
    message.stamp = *screen_;
    message.dispatch = sent_;
    if (!link_->send(message)) return false;
    let_go_ = false;
    return suspending_ = true;
}

bool SharedHelper::let_go() { poll(); return std::exchange(let_go_, false); }

void SharedHelper::leave_input() {
    if (!screen_ || std::exchange(left_, true)) return;
    PeerMessage message;
    message.op = SlotOp::fence;
    message.stamp = *screen_;
    message.dispatch = sent_;
    link_->send(message);
}

std::optional<InputAnswer> SharedHelper::answered() {
    poll();
    if (answers_.empty()) return std::nullopt;
    const auto answer = answers_.front();
    answers_.pop_front();
    return answer;
}

std::optional<staff_console::Stamp> SharedHelper::closed_screen() { poll(); return std::exchange(closed_screen_, std::nullopt); }
std::optional<bool> SharedHelper::input_released() { poll(); return account_ && account_->dispatch == sent_ ? std::optional(account_->released) : std::nullopt; } // It says nothing about an event after it.
bool SharedHelper::input_closed() { poll(); return screen_ && shut_; }

// What had arrived before the link broke is still read, so the link is asked first.
bool SharedHelper::spent() {
    const bool over = link_->failed();
    poll();
    return over;
}

bool SharedHelper::input_settled() { poll(); return !screen_ && answers_.empty(); }
bool SharedHelper::input_lost() { poll(); return lost_; }

// Our own copy goes at once, whatever the helper still has to say about the memory.
void SharedHelper::stop() {
    leave_input();
    stopped_ = true;
    if (answer_) answer_->picture.clear();
}

std::optional<CaptureAnswer> SharedHelper::finished() {
    poll();
    if (!ready_) return std::nullopt;
    ready_ = false;
    if (stopped_) answer_->picture.clear();
    return std::exchange(answer_, std::nullopt);
}

bool SharedHelper::given_back() {
    poll();
    return !busy_ && !(answer_ && answer_->picture); // After a failure this stays false, because nobody can say what became of the memory.
}

namespace {

struct Owned {
    HANDLE section = nullptr, channel = nullptr;
    const void* view = nullptr;
    ~Owned() {
        if (view) UnmapViewOfFile(view);
        if (section) CloseHandle(section);
        if (channel) CloseHandle(channel);
    }
};

} // namespace

std::unique_ptr<HelperPort> open_shared_helper(const control::Message& helper) {
    const auto owned = std::make_shared<Owned>();
    owned->section = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(helper.section));
    owned->channel = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(helper.channel));
    if (GetFileType(owned->channel) != FILE_TYPE_PIPE || helper.size < secure_console::slot_header_bytes || helper.size > secure_console::slot_bytes) return nullptr;
    owned->view = MapViewOfFile(owned->section, FILE_MAP_READ, 0, 0, helper.size);
    if (!owned->view) return nullptr;
    auto link = std::make_unique<secure_console::PeerEnd>(owned->channel, helper.link, false);
    return std::make_unique<SharedHelper>(std::move(link), std::span(static_cast<const std::uint8_t*>(owned->view), helper.size), owned);
}

} // namespace frontera::staff_peer
