#pragma once

// The only encryption calls the peer makes, one function each, so that nothing else depends on the library. They are libsodium's
// standard ones, the same that the browser viewer uses. staff_peer_crypto.cpp has them. Secrets wipe themselves.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace frontera::staff_peer {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

namespace crypto {

using Key = std::array<std::uint8_t, 32>;
using Digest = std::array<std::uint8_t, 32>;
using Signature = std::array<std::uint8_t, 64>;
using StreamHeader = std::array<std::uint8_t, 24>;
inline constexpr std::size_t stream_extra_bytes = 17;

bool ready(); // Call once before anything else.
void wipe(void* data, std::size_t size) noexcept;
void random(std::span<std::uint8_t> into);
bool same(View left, View right) noexcept; // Takes the same time wherever they differ.
Digest sha256(View data);

template <std::size_t Size>
class Secret {
public:
    Secret() = default;
    ~Secret() { clear(); }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    Secret(Secret&& other) noexcept { take(other); }
    Secret& operator=(Secret&& other) noexcept { if (this != &other) take(other); return *this; }

    std::uint8_t* fill() { held_ = true; return bytes_.data(); }
    const std::uint8_t* data() const { return bytes_.data(); }
    View view() const { return bytes_; }
    explicit operator bool() const { return held_; }
    void clear() noexcept { wipe(bytes_.data(), Size); held_ = false; }

private:
    void take(Secret& other) noexcept { bytes_ = other.bytes_; held_ = other.held_; other.clear(); }
    std::array<std::uint8_t, Size> bytes_{};
    bool held_ = false;
};

struct KeyPair { Key open{}; Secret<32> secret; };
struct SigningPair { Key open{}; Secret<64> secret; };

bool make(KeyPair& pair);
bool make(SigningPair& pair);
bool sign(Signature& signature, View message, const Secret<64>& secret);
bool verify(const Signature& signature, View message, const Key& key);
// The host's two directions with this viewer. False for weak keys.
bool host_keys(Secret<32>& receive, Secret<32>& send, const KeyPair& own, const Key& viewer);

// One direction of an ordered encrypted stream.
bool separate(Secret<32>& receive, Secret<32>& send, Secret<32>& picture, const Digest& digest);
bool seal_piece(Bytes& sealed, View plain, View aad, View nonce, const Secret<32>& picture);
bool valid_signer(const Key& key);

class Stream {
public:
    Stream() = default;
    ~Stream() { wipe(state_.data(), state_.size()); }
    Stream(const Stream&) = delete;
    Stream& operator=(const Stream&) = delete;

    bool start_sending(StreamHeader& header, const Secret<32>& key);
    bool start_receiving(const StreamHeader& header, const Secret<32>& key);
    bool seal(std::uint8_t* into, View plain, View context); // Writes plain.size() + stream_extra_bytes.
    bool open(Bytes& into, View sealed, View context);

private:
    alignas(16) std::array<std::uint8_t, 64> state_{};
};

} // namespace crypto
} // namespace frontera::staff_peer
