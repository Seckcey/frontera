#include "record_pipe.hpp"

#include "staff_peer_link.hpp"

#include <algorithm>
#include <utility>

namespace frontera::records {
namespace {

using staff_peer::PeerFailure;
using staff_peer::transfer;
constexpr ULONGLONG no_limit = ~0ULL;

} // namespace

RecordPipe::RecordPipe(HANDLE pipe, std::array<char, 4> magic, std::size_t header, std::size_t largest, std::optional<std::uint8_t> last)
    : pipe_(pipe), magic_(magic), header_(header), largest_(largest), last_(last), reader_([this] { read(); }), writer_([this] { write(); }) {}

RecordPipe::~RecordPipe() {
    SetEvent(abort_.get());
    reader_.join(); // Both give up within a moment, see transfer.
    writer_.join();
}

void RecordPipe::fail() {
    const std::scoped_lock held(lock_);
    failed_ = true;
    SetEvent(ready_.get());
    SetEvent(abort_.get());
}

void RecordPipe::read() {
    for (;;) {
        std::vector<std::uint8_t> bytes(8);
        if (transfer(pipe_, abort_.get(), no_limit, bytes.data(), bytes.size(), true) != PeerFailure::none) return fail();
        const std::size_t size = std::size_t{bytes[6]} << 8 | bytes[7];
        if (!std::equal(magic_.begin(), magic_.end(), bytes.begin()) || size < header_ || size > largest_) return fail();
        bytes.resize(size);
        if (transfer(pipe_, abort_.get(), no_limit, bytes.data() + 8, size - 8, true) != PeerFailure::none) return fail();
        const bool last = last_ == bytes[4];
        {
            const std::scoped_lock held(lock_);
            if (received_.size() < max_waiting) {
                received_.push_back(std::move(bytes));
                SetEvent(ready_.get());
                if (last) return;
                continue;
            }
        }
        return fail();
    }
}

void RecordPipe::write() {
    for (;;) {
        std::vector<std::uint8_t> bytes;
        {
            const std::scoped_lock held(lock_);
            if (!waiting_.empty()) bytes = waiting_.front();
        }
        if (bytes.empty()) {
            const HANDLE waits[] = {abort_.get(), wake_.get()};
            if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) return;
            continue;
        }
        if (transfer(pipe_, abort_.get(), no_limit, bytes.data(), bytes.size(), false) != PeerFailure::none) return fail();
        const std::scoped_lock held(lock_);
        waiting_.pop_front();
        if (waiting_.empty()) SetEvent(empty_.get());
    }
}

std::optional<std::vector<std::uint8_t>> RecordPipe::next() {
    const std::scoped_lock held(lock_);
    if (received_.empty()) return std::nullopt;
    auto record = std::move(received_.front());
    received_.pop_front();
    if (received_.empty() && !failed_) ResetEvent(ready_.get());
    return record;
}

bool RecordPipe::send(std::vector<std::uint8_t> record) {
    {
        const std::scoped_lock held(lock_);
        if (failed_ || record.empty()) return false;
        if (waiting_.size() < max_waiting) {
            waiting_.push_back(std::move(record));
            ResetEvent(empty_.get());
            SetEvent(wake_.get());
            return true;
        }
    }
    fail(); // Nothing may be lost in silence.
    return false;
}

bool RecordPipe::failed() const {
    const std::scoped_lock held(lock_);
    return failed_;
}

bool RecordPipe::sent(DWORD wait_ms) { return WaitForSingleObject(empty_.get(), wait_ms) == WAIT_OBJECT_0; }

} // namespace frontera::records
