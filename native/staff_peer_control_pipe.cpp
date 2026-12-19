#include "staff_peer_control_pipe.hpp"

#include <algorithm>
#include <utility>

namespace frontera::staff_peer::control {
namespace {

constexpr ULONGLONG no_limit = ~0ULL;

} // namespace

ControlPipe::ControlPipe(HANDLE pipe, const LaunchId& launch) : pipe_(pipe), launch_(launch), reader_([this] { read(); }), writer_([this] { write(); }) {}

ControlPipe::~ControlPipe() {
    SetEvent(abort_.get());
    reader_.join(); // Both give up within a moment, see transfer.
    writer_.join();
}

void ControlPipe::fail() {
    const std::scoped_lock held(lock_);
    failed_ = true;
    SetEvent(ready_.get());
    SetEvent(abort_.get());
}

void ControlPipe::read() {
    for (std::uint32_t sequence = 1;; ++sequence) {
        std::vector<std::uint8_t> bytes(8);
        if (transfer(pipe_, abort_.get(), no_limit, bytes.data(), bytes.size(), true) != PeerFailure::none) return fail();
        const auto size = record_size(std::span(bytes).first<8>());
        if (!size) return fail();
        bytes.resize(size);
        if (transfer(pipe_, abort_.get(), no_limit, bytes.data() + 8, size - 8, true) != PeerFailure::none) return fail();
        if (!from_) { // The first record names the attempt. All others have to name the same one.
            from_.emplace();
            std::copy_n(bytes.begin() + 28, from_->size(), from_->begin());
        }
        auto message = decode(bytes, launch_, *from_, sequence);
        if (!message || message->op > Op::finish) return fail();
        const bool last = message->op == Op::finish;
        {
            const std::scoped_lock held(lock_);
            if (received_.size() < max_waiting && order_.next(message->op)) {
                received_.push_back(std::move(*message));
                SetEvent(ready_.get());
                if (last) return;
                continue;
            }
        }
        return fail();
    }
}

void ControlPipe::write() {
    for (;;) {
        std::vector<std::uint8_t> bytes;
        {
            const std::scoped_lock held(lock_);
            if (!waiting_.empty()) bytes = waiting_.front();
            else if (last_queued_) return;
        }
        if (bytes.empty()) {
            const HANDLE waits[] = {abort_.get(), wake_.get()};
            if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) return;
            continue;
        }
        if (transfer(pipe_, abort_.get(), no_limit, bytes.data(), bytes.size(), false) != PeerFailure::none) return fail();
        const std::scoped_lock held(lock_);
        waiting_.pop_front();
    }
}

std::optional<Message> ControlPipe::next() {
    const std::scoped_lock held(lock_);
    if (received_.empty()) return std::nullopt; // What arrived before a failure is still taken in order. Then failed() says the rest.
    auto message = std::move(received_.front());
    received_.pop_front();
    if (received_.empty() && !failed_) ResetEvent(ready_.get());
    if (message.op == Op::open) attempt_ = from_;
    return message;
}

bool ControlPipe::send(const Message& message) {
    {
        const std::scoped_lock held(lock_);
        if (failed_ || last_queued_ || !attempt_ || message.op < Op::keys) return false;
        const auto bytes = encode(message, launch_, *attempt_, sent_ + 1);
        if (!bytes || !order_.next(message.op)) return false;
        if (waiting_.size() < max_waiting && sent_ != ~std::uint32_t{0}) {
            ++sent_;
            waiting_.push_back(*bytes);
            last_queued_ = message.op == Op::finished;
            SetEvent(wake_.get());
            return true;
        }
    }
    fail(); // The Agent does not listen any more. Nothing may be lost in silence.
    return false;
}

bool ControlPipe::failed() const {
    const std::scoped_lock held(lock_);
    return failed_;
}

bool ControlPipe::finished(DWORD wait_ms) {
    {
        const std::scoped_lock held(lock_);
        if (failed_ || !last_queued_) return false;
    }
    return WaitForSingleObject(writer_.native_handle(), wait_ms) == WAIT_OBJECT_0 && WaitForSingleObject(reader_.native_handle(), wait_ms) == WAIT_OBJECT_0 && !failed();
}

} // namespace frontera::staff_peer::control
