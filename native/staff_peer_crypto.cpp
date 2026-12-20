#include "staff_peer_crypto.hpp"

#include "staff_direct_contract.hpp"
#include <sodium.h>

#include <algorithm>

namespace frontera::staff_peer::crypto {
namespace {

using State = crypto_secretstream_xchacha20poly1305_state;
static_assert(sizeof(State) <= 64 && alignof(State) <= 16);
static_assert(crypto_secretstream_xchacha20poly1305_ABYTES == stream_extra_bytes && crypto_secretstream_xchacha20poly1305_HEADERBYTES == 24 &&
              crypto_secretstream_xchacha20poly1305_KEYBYTES == 32);
static_assert(crypto_kx_PUBLICKEYBYTES == 32 && crypto_kx_SECRETKEYBYTES == 32 && crypto_kx_SESSIONKEYBYTES == 32);
static_assert(crypto_sign_PUBLICKEYBYTES == 32 && crypto_sign_SECRETKEYBYTES == 64 && crypto_sign_BYTES == 64 && crypto_hash_sha256_BYTES == 32);

State* state_of(std::array<std::uint8_t, 64>& storage) { return reinterpret_cast<State*>(storage.data()); }

} // namespace

bool ready() { return sodium_init() >= 0; }
void wipe(void* data, std::size_t size) noexcept { sodium_memzero(data, size); }
void random(std::span<std::uint8_t> into) { randombytes_buf(into.data(), into.size()); }
bool same(View left, View right) noexcept { return left.size() == right.size() && sodium_memcmp(left.data(), right.data(), left.size()) == 0; }

Digest sha256(View data) {
    Digest digest{};
    crypto_hash_sha256(digest.data(), data.data(), data.size());
    return digest;
}

bool make(KeyPair& pair) { return crypto_kx_keypair(pair.open.data(), pair.secret.fill()) == 0 && !sodium_is_zero(pair.open.data(), pair.open.size()); }
bool make(SigningPair& pair) { return crypto_sign_keypair(pair.open.data(), pair.secret.fill()) == 0 && !sodium_is_zero(pair.open.data(), pair.open.size()); }

bool sign(Signature& signature, View message, const Secret<64>& secret) {
    return secret && crypto_sign_detached(signature.data(), nullptr, message.data(), message.size(), secret.data()) == 0;
}

bool verify(const Signature& signature, View message, const Key& key) {
    return crypto_sign_verify_detached(signature.data(), message.data(), message.size(), key.data()) == 0;
}

bool host_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& viewer) {
    return own.secret && crypto_kx_server_session_keys(receive.fill(), send.fill(), own.open.data(), own.secret.data(), viewer.data()) == 0 &&
           !sodium_is_zero(receive.data(), 32) && !sodium_is_zero(send.data(), 32) && !same(receive.view(), send.view());
}

bool valid_signer(const Key& key) { return crypto_core_ed25519_is_valid_point(key.data()) == 1; }

bool separate(Secret<32>& receive, Secret<32>& send, Secret<32>& picture, const Digest& digest) {
    using direct::Role;
    using direct::Purpose;
    Secret<32> prk, rx, tx;
    const auto expand = [&](const Secret<32>& in, Role from, Purpose use, Secret<32>& out) {
        const auto hmac = [](View key, View data, std::span<std::uint8_t, 32> mac) {
            return crypto_auth_hmacsha256(mac.data(), data.data(), data.size(), key.data()) == 0;
        };
        return in && direct::derive(in.view(), digest, from, use, hmac, std::span<std::uint8_t, 32>(prk.fill(), 32),
                                    std::span<std::uint8_t, 32>(out.fill(), 32)) && !sodium_is_zero(out.data(), 32);
    };
    if (same(receive.view(), send.view()) || !expand(receive, Role::viewer, Purpose::stream, rx) ||
        !expand(send, Role::host, Purpose::stream, tx) || !expand(send, Role::host, Purpose::picture, picture) ||
        same(rx.view(), tx.view()) || same(rx.view(), picture.view()) || same(tx.view(), picture.view())) return false;
    receive = std::move(rx);
    send = std::move(tx);
    return true;
}

bool seal_piece(Bytes& sealed, View plain, View aad, View nonce, const Secret<32>& picture) {
    if (!picture || plain.empty() || plain.size() > 900 || aad.size() != direct::piece_header_bytes || nonce.size() != 24) return false;
    sealed.resize(plain.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    return crypto_aead_xchacha20poly1305_ietf_encrypt(sealed.data(), nullptr, plain.data(), plain.size(), aad.data(), aad.size(),
                                                      nullptr, nonce.data(), picture.data()) == 0;
}

bool Stream::start_sending(StreamHeader& header, const Secret<32>& key) {
    return key && crypto_secretstream_xchacha20poly1305_init_push(state_of(state_), header.data(), key.data()) == 0;
}

bool Stream::start_receiving(const StreamHeader& header, const Secret<32>& key) {
    return key && crypto_secretstream_xchacha20poly1305_init_pull(state_of(state_), header.data(), key.data()) == 0;
}

bool Stream::seal(std::uint8_t* into, View plain, View context) {
    return crypto_secretstream_xchacha20poly1305_push(state_of(state_), into, nullptr, plain.data(), plain.size(), context.data(), context.size(),
                                                      crypto_secretstream_xchacha20poly1305_TAG_MESSAGE) == 0;
}

bool Stream::open(Bytes& into, View sealed, View context) {
    if (sealed.size() < stream_extra_bytes) return false;
    into.assign(sealed.size() - stream_extra_bytes + 1, 0); // Never an empty buffer, which the library would not write to.
    unsigned char tag = 0xFF;
    Stream trial;
    trial.state_ = state_;
    const bool opened = crypto_secretstream_xchacha20poly1305_pull(state_of(trial.state_), into.data(), nullptr, &tag, sealed.data(), sealed.size(), context.data(), context.size()) == 0 &&
                        tag == crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
    if (opened) state_ = trial.state_;
    into.pop_back();
    return opened;
}

} // namespace frontera::staff_peer::crypto
