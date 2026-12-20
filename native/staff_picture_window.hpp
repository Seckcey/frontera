#pragma once
#include "staff_peer_records.hpp"
#include "staff_direct_contract.hpp"
#include <deque>

namespace frontera::staff_peer {

// Owned by the transport thread. A capture snapshots authority before leaving that thread.
// The encoder cannot choose an epoch, receipt, sequence or lease on completion.
struct PictureTicket {
    std::uint32_t epoch{}, pause{};
    std::uint64_t sequence{}, lease{};
    PictureId echo{};
    double began{};
};

struct IssuedPicture {
    PictureTicket ticket;
    PictureId id{};
    std::size_t bytes{};
    bool complete{};
};

class PictureWindow {
public:
    static constexpr std::size_t capacity = 128;
    void reset(double at) {
        sent_.clear();
        receipt_.reset();
        highest_ = {};
        painted_ = at;
        quiet_ = at;
        changed_ = false;
        acquired_ = -1e9;
        waiting_ = false;
    }
    void discard_pending() { sent_.clear(); }
    void expire(double now) {
        while (!sent_.empty() && now - sent_.front().ticket.began >= 12000) sent_.pop_front();
    }
    void issued(IssuedPicture picture) {
        if (sent_.size() == capacity) sent_.pop_front();
        highest_ = picture.id;
        changed_ = true;
        if (!picture.complete && sent_.size() >= 2) reduce();
        sent_.push_back(picture);
    }
    void completed(const PictureId& id) {
        if (!sent_.empty() && sent_.back().id == id) sent_.back().complete = true;
    }
    enum class Result { accepted, stale, invalid };
    Result accept(const PictureId& id, std::uint32_t pause, double now) {
        const auto seq = direct::detail::sequence(id);
        if (receipt_ && seq <= receipt_->ticket.sequence)
            return seq == receipt_->ticket.sequence && id != receipt_->id ? Result::invalid : Result::stale;
        const auto found = std::find_if(sent_.begin(), sent_.end(), [&](const auto& f) { return f.ticket.sequence == seq; });
        if (found == sent_.end() || found->id != id || !found->complete || found->ticket.pause != pause) return Result::invalid;
        if (now < found->ticket.began || now - found->ticket.began >= 12000) return Result::stale;
        const bool gap = found != sent_.begin();
        receipt_ = *found;
        sent_.erase(sent_.begin(), std::next(found));
        const double trip = now - receipt_->ticket.began;
        if (gap || (trip > 400 && ++slow_ >= 2)) reduce();
        else if (trip <= 400) {
            slow_ = 0;
            if (++clean_ == 3) {
                clean_ = 0;
                target_ = std::min<std::size_t>(40 * 1024, target_ + 8 * 1024);
            }
        } else clean_ = 0;
        // Only a saturated sample is an estimate of throughput. Idle overviews are not.
        // RTT includes propagation, decode, presentation and the return
        // queue. A slow ACK must not shrink the 80 ms budget below even the
        // smallest recovery picture: without a send there is no next sample.
        if (receipt_->bytes * 2 >= target_ && trip > 0)
            rate_ = std::clamp(static_cast<double>(receipt_->bytes) / trip, 8192.0 / 80, 512.0);
        painted_ = now;
        changed_ = !sent_.empty() || acquired_ > receipt_->ticket.began;
        return Result::accepted;
    }
    double input_until(const PictureId& id, double arrived, std::uint32_t dwell) const {
        if (!receipt_ || receipt_->id != id || arrived < painted_) return 0;
        const auto age = arrived - receipt_->ticket.began;
        const auto trip = age - dwell;
        if (age < 0 || age >= 4000 || trip < -5 || trip >= 1000) return 0;
        return std::min({arrived + 250, painted_ + 4000, acquired_ + 2000});
    }
    void reduce() {
        target_ = target_ > 16384 ? 16384 : 8192;
        clean_ = slow_ = 0;
    }
    // Reserve header + tag for every piece, including the last short one.
    std::size_t budget() const {
        const auto wire = std::min(target_, static_cast<std::size_t>(80 * rate_));
        return wire / 1098 * 900 + (wire % 1098 > 198 ? wire % 1098 - 198 : 0);
    }
    bool room(double now, std::size_t buffered, std::size_t bytes) {
        if (buffered >= 16384 && !waiting_) { reduce(); waiting_ = true; }
        if (waiting_ && buffered >= 4096) return false;
        waiting_ = false;
        const auto cap = std::max(1098.0, static_cast<double>(budget()));
        tokens_ = std::min(cap, tokens_ + std::max(0.0, now - quiet_) * rate_);
        quiet_ = now;
        if (tokens_ < static_cast<double>(bytes)) return false;
        tokens_ -= static_cast<double>(bytes);
        return true;
    }
    std::size_t outstanding() const { return sent_.size(); }
    PictureId echo() const { return receipt_ ? receipt_->id : PictureId{}; }
    const std::optional<IssuedPicture>& receipt() const { return receipt_; }
    double last_paint() const { return painted_; }
    void acquired(double at) { acquired_ = at; changed_ = true; }
    bool changed() const { return changed_; }
    double last_source() const { return acquired_; }
    PictureId highest() const { return highest_; }

private:
    std::deque<IssuedPicture> sent_;
    std::optional<IssuedPicture> receipt_;
    PictureId highest_{};
    double painted_{}, acquired_{}, quiet_{}, tokens_ = 40960, rate_ = 512;
    std::size_t target_ = 40960;
    int slow_{}, clean_{};
    bool waiting_{}, changed_{};
};

} // namespace frontera::staff_peer
