#pragma once

// Optional test transport port. Go owns two TLS WebSockets to the test relay
// and forwards whole messages over this child's private pipes. The real
// PeerTransport on this side still generates and checks every record.
#include "../../../native/staff_peer_transport.hpp"
#include "line_desktop.hpp"
#include <chrono>
#include <iostream>
#include <sstream>

namespace frontera::staff_peer {

struct LineSockets final : TransportPort {
    bool closed[2]{};
    std::size_t pending[2]{};
    std::function<double()> monotonic;

    Clock sample() override { return {monotonic(), line_desktop::now()}; }
    bool connect(Lane lane, const SocketAddress&, std::string_view, std::string_view) override {
        std::cout << "socket " << static_cast<int>(lane) << " open" << std::endl;
        return true;
    }
    bool send(Lane lane, bool text, Bytes data, double until) override {
        const int i = static_cast<int>(lane);
        if (closed[i] || monotonic() >= until) return false;
        pending[i] += data.size();
        std::cout << "socket " << i << (text ? " text " : " binary ") << to_base64url(data) << std::endl;
        return true;
    }
    std::size_t buffered(Lane lane) override { return pending[static_cast<int>(lane)]; }
    void close(Lane lane) override {
        const int i = static_cast<int>(lane);
        if (!closed[i]) std::cout << "socket " << i << " close" << std::endl;
        closed[i] = true;
    }
    bool receive(PeerTransport& peer, std::istream& words) {
        int i = -1;
        std::string op, body;
        if (!(words >> i >> op) || i < 0 || i > 1) return false;
        if (closed[i]) return true;
        const auto lane = static_cast<Lane>(i);
        if (op == "open") peer.opened(lane);
        else if (op == "close") peer.closed(lane);
        else if (op == "sent") {
            std::size_t bytes = 0;
            if (!(words >> bytes) || bytes > pending[i]) return false;
            pending[i] -= bytes;
        } else {
            if (!(words >> body)) return false;
            const auto bytes = from_base64url_up_to(body, 1u << 20);
            if (!bytes) return false;
            if (op == "text") peer.text(lane, std::string_view(reinterpret_cast<const char*>(bytes->data()), bytes->size()));
            else if (op == "binary") peer.binary(lane, *bytes);
            else return false;
        }
        return true;
    }
};

} // namespace frontera::staff_peer
