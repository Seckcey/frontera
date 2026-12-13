#pragma once

#include <atomic>
#include <cstdint>

namespace frontera {

enum class CaptureEnd {
    none, stopped, deadline, desktop, primary, duplication_open, duplication_read, delivery, internal
};

// Publish the first terminal cause before clearing the deadline. A concurrent renewal
// cannot make an ended worker eligible again.
class CaptureState {
public:
    explicit CaptureState(std::uint64_t deadline) : deadline_(deadline) {}

    bool renew(std::uint64_t deadline, std::uint64_t now) {
        if (deadline <= now) return false;
        auto previous = deadline_.load();
        while (now < previous && first_.load() == CaptureEnd::none) {
            if (deadline_.compare_exchange_weak(previous, deadline)) return first_.load() == CaptureEnd::none;
        }
        return false;
    }

    CaptureEnd reason(std::uint64_t now) const {
        const auto deadline = deadline_.load();
        const auto first = recorded();
        if (first != CaptureEnd::none) return first;
        return now < deadline ? CaptureEnd::none : CaptureEnd::deadline;
    }

    CaptureEnd recorded() const { return first_.load(); }

    void end(CaptureEnd reason) {
        if (reason == CaptureEnd::none) return;
        auto first = CaptureEnd::none;
        first_.compare_exchange_strong(first, reason);
        deadline_.store(0);
    }

private:
    std::atomic<std::uint64_t> deadline_;
    std::atomic<CaptureEnd> first_{CaptureEnd::none};
};

} // namespace frontera
