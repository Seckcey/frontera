// TEST ONLY. For a helper that is built without libsodium. It believes nobody, so such a helper can never type.

#include "../../../native/secure_console_input.hpp"

namespace frontera::secure_console {

bool signed_by(const staff_console::Key32&, staff_console::Bytes, const std::array<std::uint8_t, staff_console::signature_bytes>&) { return false; }

} // namespace frontera::secure_console
