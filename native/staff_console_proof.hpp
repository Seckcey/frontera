#pragma once

// What the technician's browser signs about one picture or one event: ASCII "FVI2", how many milliseconds ago the picture was
// painted (4 bytes), the whole FC02 message exactly as it is, and an Ed25519 signature (64 bytes). The signature covers a fixed
// word, the digest of the manifest of this one connection, and everything before itself. The media peer only carries it, so it can
// neither make an event nor change one. The same format is in web/src/staff-console-proof.ts.

#include "staff_console_protocol.hpp"

#include <array>
#include <cstring>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace frontera::staff_console {

using Key32 = std::array<std::uint8_t, 32>;

inline constexpr std::string_view proof_magic = "FVI2", viewer_domain = "frontera-console-viewer-v2";
inline constexpr std::size_t proof_head_bytes = 8, signature_bytes = 64, frame_message_bytes = header_bytes + 24;
inline constexpr std::size_t signed_ack_bytes = proof_head_bytes + frame_message_bytes + signature_bytes; // Also of a cleared receipt and of a resync.
inline constexpr std::size_t max_signed_input_bytes = proof_head_bytes + frame_message_bytes + 8 + max_input_bytes + signature_bytes;
static_assert(signed_ack_bytes == 109 && max_signed_input_bytes == 309);

// Wipes what was typed as soon as nobody needs it any more.
struct ViewerProof {
    std::uint32_t painted_ms = 0; // How long ago the picture was painted, by the viewer's own clock. Zero for everything but an event.
    Message message;
    std::array<std::uint8_t, signature_bytes> signature{};

    ViewerProof() = default;
    ~ViewerProof() { if (!message.body.empty()) SecureZeroMemory(message.body.data(), message.body.size()); }
    ViewerProof(ViewerProof&&) = default;
    ViewerProof& operator=(ViewerProof&&) = delete;
};

// Only the one way in which a viewer writes it. Whether the signature is right is another question.
inline std::optional<ViewerProof> read_proof(Bytes proof) {
    if (proof.size() < signed_ack_bytes || proof.size() > max_signed_input_bytes || std::memcmp(proof.data(), proof_magic.data(), proof_magic.size()) != 0) return std::nullopt;
    auto message = decode(proof.subspan(proof_head_bytes, proof.size() - proof_head_bytes - signature_bytes), Direction::viewer_to_host);
    if (!message) return std::nullopt;
    ViewerProof read;
    read.painted_ms = detail::read32(proof, 4);
    read.message = std::move(*message);
    std::copy_n(proof.end() - signature_bytes, signature_bytes, read.signature.begin());
    const auto extra = read.message.op == Op::quality || read.message.op == Op::move_tab ? 1u : 0u;
    if (read.message.op != Op::input && (read.painted_ms || proof.size() != signed_ack_bytes + extra)) return std::nullopt;
    return read;
}

// What the signature covers, wiped afterwards.
struct SignedText {
    std::array<std::uint8_t, viewer_domain.size() + 32 + max_signed_input_bytes> bytes{};
    std::size_t size = 0;
    SignedText(const Key32& manifest, Bytes proof) {
        const auto add = [&](const void* from, std::size_t count) { std::memcpy(bytes.data() + size, from, count); size += count; };
        add(viewer_domain.data(), viewer_domain.size());
        add(manifest.data(), manifest.size());
        add(proof.data(), std::clamp(proof.size(), signature_bytes, max_signed_input_bytes) - signature_bytes);
    }
    ~SignedText() { SecureZeroMemory(bytes.data(), bytes.size()); }
    SignedText(const SignedText&) = delete;
    SignedText& operator=(const SignedText&) = delete;
    Bytes view() const { return Bytes(bytes).first(size); }
};

} // namespace frontera::staff_console
