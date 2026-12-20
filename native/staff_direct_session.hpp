#pragma once
#include "staff_picture_window.hpp"
#include "staff_rtc_peer.hpp"
#include <map>
#include <set>

namespace frontera::staff_peer {

// All state belongs to one manifest, including the WSS index and the trial counter.
// No network callbacks hold a pointer to this object.
struct DirectSession {
    using Record = direct::Record;
    struct Lease { double until; std::int64_t wall; bool known = false; };
    struct Barrier {
        Bytes wire;
        std::uint32_t next{};
        double began{};
        bool to_direct{}, screen_change{}, cleared{}, settled{}, cancelled{};
    };
    struct Tail {
        Record piece;
        Bytes plain;
        PictureId id{};
        double until{};
        ~Tail() { crypto::wipe(plain.data(), plain.size()); }
    };
    struct Trial {
        std::uint32_t epoch{};
        double until{};
        std::optional<RtcDescription> local, remote;
        Bytes offer_hash, token, other;
        std::set<std::string> own, theirs;
        bool local_end{}, remote_end{}, paired{}, echoed{}, ready{};
    };
    explicit DirectSession(RtcOptions options) : rtc(std::move(options)) {}
    RtcOptions rtc;
    std::unique_ptr<RtcPort> port;
    std::optional<Trial> trial;
    std::optional<Barrier> barrier;
    std::optional<Tail> tail;
    PictureWindow window;
    bool picture_timeout(double now) const {
        return active && window.changed() && now - window.last_paint() >= 5000;
    }
    std::optional<PictureTicket> taking;
    std::uint64_t tried_tenure{};
    double retry_at{}, backoff = 5000;
    std::set<crypto::Digest> credentials;
    std::map<std::uint64_t, Lease> leases;
    std::deque<crypto::Digest> copies;
    crypto::Secret<32> picture;
    std::uint64_t next = 1, tenure{}, copy_from{};
    std::int64_t mandatory{};
    std::uint32_t epoch{}, allocated{}, prepared{}, pause{}, last_pause{}, request{}, retired_trial{};
    bool media_closed{}, hello{}, eligible{}, active{}, need_whole{}, stopped{}, unclean{}, closing{};
    double source_after{}, stop_at{}, last_tick{}, release_by{};
    std::int64_t last_wall{}, stop_wall{};
    double input_by{};
    std::optional<double> settled_at;
    Bytes notice, receipt;
    std::optional<direct::Record> challenge;
    std::optional<PictureId> recovery;
    double heard{};
    bool live(std::uint64_t id, double now, std::int64_t wall) const {
        const auto it = leases.find(id);
        return it != leases.end() && it->second.known && now < it->second.until && wall < it->second.wall;
    }
    bool learn(std::uint64_t id, double now, std::int64_t wall) {
        const auto it = leases.find(id);
        if (it == leases.end() || now >= it->second.until || wall >= it->second.wall) return false;
        it->second.known = true;
        return true;
    }
    std::uint64_t newest(double now, std::int64_t wall) const {
        for (auto it = leases.rbegin(); it != leases.rend(); ++it)
            if (live(it->first, now, wall)) return it->first;
        return 0;
    }
};
} // namespace frontera::staff_peer
