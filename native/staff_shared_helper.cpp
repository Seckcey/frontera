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
}

// Our own copy goes at once, whatever the helper still has to say about the memory.
void SharedHelper::stop() {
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
