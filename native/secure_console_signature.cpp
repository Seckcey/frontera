// The one thing in the helper that needs libsodium: whether the technician's browser has signed this. No key that could sign
// anything is ever in here.

#include "secure_console_input.hpp"

#include <sodium.h>

namespace frontera::secure_console {

bool signed_by(const staff_console::Key32& signer, staff_console::Bytes text, const std::array<std::uint8_t, staff_console::signature_bytes>& signature) {
    static_assert(crypto_sign_PUBLICKEYBYTES == 32 && crypto_sign_BYTES == staff_console::signature_bytes);
    static const bool ready = sodium_init() >= 0;
    return ready && crypto_sign_verify_detached(signature.data(), text.data(), text.size(), signer.data()) == 0;
}

} // namespace frontera::secure_console
