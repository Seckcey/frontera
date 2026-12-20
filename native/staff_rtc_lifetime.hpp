#pragma once
#include "staff_rtc_peer.hpp"
#include <atomic>
#include <thread>

namespace frontera::staff_peer {
// The library holds raw callback pointers until cleanup returns. The session
// may finish unconfirmed before that, so transfer the entire connection,
// including its callback target, to the worker. No session pointers cross.
template<class Connection>
class RtcOwner final : public RtcPort {
    std::shared_ptr<std::atomic<bool>> done_ = std::make_shared<std::atomic<bool>>(false);
    std::unique_ptr<Connection> connection_ = std::make_unique<Connection>();
public:
    ~RtcOwner() override { close(); }
    bool start(const RtcProfile& p) override { return connection_ && connection_->start(p); }
    bool answer(View s) override { return connection_ && connection_->answer(s); }
    bool candidate(std::string_view v, std::string_view mid) override { return connection_ && connection_->candidate(v, mid); }
    std::optional<RtcEvent> next() override { return connection_ ? connection_->next() : std::nullopt; }
    std::size_t buffered() override { return connection_ ? connection_->buffered() : 0; }
    bool send(View b, bool probe) override { return connection_ && connection_->send(b, probe); }
    void close() override {
        auto* connection = connection_.release();
        if (!connection) return;
        connection->retire();
        try {
            std::thread([connection, done = done_] {
                const bool clean = connection->destroy();
                delete connection;
                done->store(clean);
            }).detach();
        } catch (...) {
            // Keep the inert callback target alive until peer exit if no worker
            // can be started. This never settles and cannot confirm or retry.
        }
    }
    bool settled() override { return done_->load(); }
};
} // namespace frontera::staff_peer
