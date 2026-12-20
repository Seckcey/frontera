#pragma once
// Offline fixture only. Never include this port in a product build.
#include "staff_rtc_peer.hpp"
#include <deque>

namespace frontera::staff_peer {
struct PlayedRtc final : RtcPort {
    std::deque<RtcEvent> events;
    std::vector<Bytes> frames, probes;
    bool closed{}, done = true;
    std::size_t backlog{};
    bool start(const RtcProfile& p) override { return p.qualified(); }
    Bytes expected;
    bool answer(View wire) override { return !closed && !expected.empty() && crypto::same(wire, expected); }
    bool candidate(std::string_view, std::string_view mid) override { return mid == "0"; }
    std::optional<RtcEvent> next() override {
        if (events.empty()) return {};
        auto first = std::move(events.front());
        events.pop_front();
        return first;
    }
    std::size_t buffered() override { return backlog; }
    bool send(View wire, bool probe) override {
        if (closed) return false;
        (probe ? probes : frames).emplace_back(wire.begin(), wire.end());
        return true;
    }
    void close() override { closed = true; }
    bool settled() override { return closed && done; }
};
} // namespace frontera::staff_peer
