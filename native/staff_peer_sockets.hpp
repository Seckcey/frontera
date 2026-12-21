#pragma once

// The two encrypted WebSocket lanes of one attempt, through Windows' own HTTP stack and with its normal certificate checks.
// Windows reports on its own threads. Everything is queued here, and the owner takes it on one thread.

#include "staff_peer_transport.hpp"

#define NOMINMAX
#include <windows.h>

#include <array>
#include <functional>
#include <limits>
#include <memory>

namespace frontera::staff_peer {

struct SocketOptions {
    bool use_proxy = true; // The system's own setting. A loopback address never goes through one.
#ifdef FRONTERA_TEST_CERTIFICATE
    // Only in test builds: the one self-made certificate to accept, by its SHA-256. Checked before anything is sent.
    std::optional<std::array<std::uint8_t, 32>> test_certificate;
#endif
};

class PeerSockets final : public TransportPort {
public:
    explicit PeerSockets(SocketOptions options = {});
    ~PeerSockets() override; // Closes everything at once.

    Clock sample() override;
    bool connect(Lane lane, const SocketAddress& address, std::string_view path, std::string_view origin) override;
    bool send(Lane lane, bool text, Bytes data, double until = std::numeric_limits<double>::infinity()) override;
    std::size_t buffered(Lane lane) override;
    // Media is cut at once. What was already sent on the control lane still goes out, for at most a second.
    void close(Lane lane) override;

    HANDLE ready() const { return ready_; } // Signaled while something waits in the queue.
    bool deliver(PeerTransport& transport); // Gives the next event to the transport. False when there is none.
    bool flushed(DWORD wait_ms);            // The control lane has sent its last words, or is gone.

private:
    struct Lane_;
    struct Queue;
    std::shared_ptr<Queue> queue_;
    std::array<std::shared_ptr<Lane_>, 2> lanes_;
    SocketOptions options_;
    void* session_ = nullptr;
    HANDLE ready_ = nullptr;
};

// Runs one started attempt on this thread until it has ended. `asked` is called whenever `wake` is signaled.
void run_attempt(PeerTransport& transport, PeerSockets& sockets, HANDLE wake, const std::function<void()>& asked);

} // namespace frontera::staff_peer
