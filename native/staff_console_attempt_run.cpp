#include "staff_console_attempt.hpp"
#include "staff_peer_sockets.hpp"

#include <algorithm>
#include <cmath>

namespace frontera::staff_peer {

void run_console_attempt(ConsoleAttempt& attempt, PeerSockets& sockets, HANDLE message) {
    while (!attempt.over()) {
        // The Agent comes before every packet, and the limits after a few. So a flood holds up neither a Stop nor a deadline.
        const bool listening = attempt.listening();
        const int limit = attempt.transport() && attempt.transport()->v3() ? 8 : 64;
        for (int turn = 0; turn < limit && attempt.transport(); ++turn)
            if ((listening && WaitForSingleObject(message, 0) == WAIT_OBJECT_0) || !sockets.deliver(*attempt.transport())) break;
        attempt.step();
        if (attempt.over()) break;
        const auto left = static_cast<DWORD>(std::clamp(std::ceil(attempt.next_wake() - sockets.now().monotonic), 0.0, 1'000.0));
        const HANDLE waits[] = {sockets.ready(), message}; // Without the Agent its handle stays signaled and says nothing new.
        WaitForMultipleObjects(attempt.listening() ? 2 : 1, waits, FALSE, left);
    }
    sockets.flushed(1'000);
}

} // namespace frontera::staff_peer
