// TEST ONLY. Stands in for staff_peer_crypto.cpp so that the connection's decisions can be tested without the library.
// It protects nothing. It only behaves the same from outside: wrong keys, changed bytes and wrong order are refused.

#include "../../../native/staff_peer_crypto.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <map>
#include <mutex>

namespace frontera::staff_peer::crypto {
namespace {

std::mutex lock;
std::map<Key, Key> signing_secrets; // By open key, so that a check can repeat the signature.

Digest hash(std::initializer_list<View> parts) {
    Bytes all;
    for (const auto part : parts) all.insert(all.end(), part.begin(), part.end());
    return sha256(all);
}

Key open_of(View secret) { const std::uint8_t mark[] = {'o'}; return hash({mark, secret}); }

struct FakeState { Key key; std::uint64_t count; };

} // namespace

bool ready() { return true; }
void wipe(void* data, std::size_t size) noexcept { SecureZeroMemory(data, size); }
void random(std::span<std::uint8_t> into) { BCryptGenRandom(nullptr, into.data(), static_cast<ULONG>(into.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG); }
bool same(View left, View right) noexcept { return std::equal(left.begin(), left.end(), right.begin(), right.end()); }

Digest sha256(View data) {
    Digest digest{};
    BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), digest.data(), static_cast<ULONG>(digest.size()));
    return digest;
}

bool valid_signer(const Key& key) {
    const std::scoped_lock held(lock);
    return signing_secrets.contains(key);
}

bool separate(Secret<32>& receive, Secret<32>& send, Secret<32>& picture, const Digest& digest) {
    if (!receive || !send || same(receive.view(), send.view())) return false;
    const std::uint8_t stream[] = {1}, image[] = {2};
    const auto rx = hash({receive.view(), digest, stream}), tx = hash({send.view(), digest, stream});
    const auto pixels = hash({send.view(), digest, image});
    std::copy(rx.begin(), rx.end(), receive.fill());
    std::copy(tx.begin(), tx.end(), send.fill());
    std::copy(pixels.begin(), pixels.end(), picture.fill());
    return true;
}

bool seal_piece(Bytes& sealed, View plain, View aad, View nonce, const Secret<32>& picture) {
    if (!picture || plain.empty() || plain.size() > 900 || aad.size() != 182 || nonce.size() != 24) return false;
    const auto tag = hash({picture.view(), nonce, aad, plain});
    sealed.assign(plain.begin(), plain.end());
    sealed.insert(sealed.end(), tag.begin(), tag.begin() + 16);
    return true;
}

bool make(KeyPair& pair) {
    random({pair.secret.fill(), 32});
    pair.open = open_of(pair.secret.view());
    return true;
}

bool make(SigningPair& pair) {
    random({pair.secret.fill(), 64});
    Key secret{};
    std::copy_n(pair.secret.data(), 32, secret.begin());
    pair.open = open_of(secret);
    const std::scoped_lock held(lock);
    signing_secrets[pair.open] = secret;
    return true;
}

bool sign(Signature& signature, View message, const Secret<64>& secret) {
    if (!secret) return false;
    const auto half = hash({View(secret.data(), 32), message});
    std::copy(half.begin(), half.end(), signature.begin());
    std::copy(half.begin(), half.end(), signature.begin() + 32);
    return true;
}

bool verify(const Signature& signature, View message, const Key& key) {
    const std::scoped_lock held(lock);
    const auto found = signing_secrets.find(key);
    if (found == signing_secrets.end()) return false;
    const auto half = hash({found->second, message});
    return same(half, View(signature).first(32)) && same(half, View(signature).subspan(32));
}

// Both ends reach the same two keys from the two open ones.
bool host_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& viewer) {
    if (!own.secret || own.open != open_of(own.secret.view())) return false;
    const std::uint8_t in[] = {'v'}, out[] = {'h'};
    const auto from = hash({in, viewer, own.open}), to = hash({out, viewer, own.open});
    std::copy(from.begin(), from.end(), receive.fill());
    std::copy(to.begin(), to.end(), send.fill());
    return true;
}

bool viewer_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& host) {
    const std::uint8_t in[] = {'v'}, out[] = {'h'};
    const auto from = hash({out, own.open, host}), to = hash({in, own.open, host});
    std::copy(from.begin(), from.end(), receive.fill());
    std::copy(to.begin(), to.end(), send.fill());
    return true;
}

static FakeState* state_of(std::array<std::uint8_t, 64>& storage) { return reinterpret_cast<FakeState*>(storage.data()); }

bool Stream::start_sending(StreamHeader& header, const Secret<32>& key) {
    random(header);
    return start_receiving(header, key);
}

bool Stream::start_receiving(const StreamHeader& header, const Secret<32>& key) {
    if (!key) return false;
    *state_of(state_) = {hash({key.view(), header}), 0};
    return true;
}

static Digest tag_of(const FakeState& state, View plain, View context) {
    return hash({state.key, View(reinterpret_cast<const std::uint8_t*>(&state.count), sizeof(state.count)), context, plain});
}

bool Stream::seal(std::uint8_t* into, View plain, View context) {
    auto& state = *state_of(state_);
    const auto tag = tag_of(state, plain, context);
    ++state.count;
    std::transform(plain.begin(), plain.end(), into, [](std::uint8_t byte) { return static_cast<std::uint8_t>(byte ^ 0x5A); });
    std::copy_n(tag.begin(), stream_extra_bytes, into + plain.size());
    return true;
}

bool Stream::open(Bytes& into, View sealed, View context) {
    if (sealed.size() < stream_extra_bytes) return false;
    const auto body = sealed.first(sealed.size() - stream_extra_bytes);
    into.resize(body.size());
    std::transform(body.begin(), body.end(), into.begin(), [](std::uint8_t byte) { return static_cast<std::uint8_t>(byte ^ 0x5A); });
    auto& state = *state_of(state_);
    const auto tag = tag_of(state, into, context);
    if (!same(View(tag).first(stream_extra_bytes), sealed.subspan(body.size()))) return false;
    ++state.count;
    return true;
}

} // namespace frontera::staff_peer::crypto
