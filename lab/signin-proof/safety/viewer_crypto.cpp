// TEST ONLY. Plays the viewer against the real encryption in staff_peer_crypto.cpp.

#include "../../../native/staff_peer_crypto.hpp"

#include <sodium.h>

namespace frontera::staff_peer::crypto {

bool viewer_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& host) {
    return crypto_kx_client_session_keys(receive.fill(), send.fill(), own.open.data(), own.secret.data(), host.data()) == 0;
}

} // namespace frontera::staff_peer::crypto
