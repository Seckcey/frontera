#pragma once

// Why an attempt has ended, in the fixed words that the Agent and the viewer share (design 48, D5.1). The connection and the attempt
// say it more exactly among themselves. That goes to the Agent as a number next to the word, which is the place in this list. So
// words are only ever added at the end.

#include <cstddef>
#include <iterator>
#include <string_view>

namespace frontera::staff_peer {

struct EndWord { std::string_view said, trigger; };

inline constexpr EndWord end_words[] = {
    // Somebody wanted it.
    {"local_stop", "local_stop"}, {"remote_stop", "remote_stop"}, {"revoked", "revoked"}, {"shutdown", "shutdown"},
    {"stop_confirmed", "remote_stop"}, {"stop_unconfirmed", "remote_stop"}, // Signed by the relay, and nothing was said before.
    // A limit.
    {"lease_expired", "lease_expired"}, {"hard_expiry", "hard_expiry"}, {"authority_expired", "authority_expired"}, {"progress_timeout", "progress_timeout"},
    {"join_timeout", "join_timeout"}, {"first_frame_timeout", "first_frame_timeout"}, {"frame_timeout", "frame_timeout"}, {"picture_stale", "picture_stale"},
    // The connection.
    {"lane_dropped", "lane_dropped"}, {"socket_open_failed", "lane_dropped"}, {"control_admission_failed", "control_send_failed"}, {"control_send_failed", "control_send_failed"},
    {"media_admission_failed", "media_send_failed"}, {"media_send_failed", "media_send_failed"}, {"screen_not_sent", "media_send_failed"},
    // Windows, its helper and the pictures.
    {"codec_error", "codec_error"}, {"wrong_picture", "invalid_picture"}, {"panel_lost", "panel_broken"}, {"helper_lost", "helper_lost"}, {"second_helper", "helper_lost"},
    {"helper_refused", "helper_lost"}, {"agent_lost", "agent_lost"}, {"remote_session", "remote_session"}, {"session_replaced", "session_replaced"},
    {"identity_changed", "identity_changed"}, {"signed_out", "signed_out"},
    // Something did not come back.
    {"input_unsettled", "input_unsettled"}, {"helper_unsettled", "helper_unsettled"}, {"peer_unsettled", "peer_unsettled"}, {"viewer_unsettled", "viewer_unsettled"},
    // Somebody said something wrong.
    {"invalid_lease", "invalid_lease"}, {"unsolicited_lease", "invalid_lease"}, {"invalid_peer_ready_lease", "invalid_lease"}, {"invalid_peer_lease_renewal", "invalid_lease"},
    {"unauthenticated_peer_epoch", "invalid_lease"}, {"invalid_authority_signature", "invalid_signature"}, {"invalid_viewer_signature", "invalid_signature"},
    {"media_decrypt_failed", "invalid_signature"}, {"invalid_manifest", "invalid_manifest"}, {"duplicate_manifest", "invalid_manifest"}, {"message_before_manifest", "invalid_manifest"},
    {"invalid_console_message", "invalid_console_message"}, {"invalid_resync", "invalid_console_message"}, {"invalid_frame_ack", "invalid_frame_ack"}, {"forged_frame_ack", "invalid_frame_ack"},
    {"invalid_cleared_receipt", "invalid_frame_ack"}, {"invalid_remote_input", "invalid_input"}, {"input_before_first_frame_ack", "invalid_input"},
    {"permit_clock", "clock_error"}, {"clock_error", "clock_error"}, {"sequence_exhausted", "sequence_exhausted"}, {"sequence_overflow", "sequence_exhausted"},
    {"invalid_control_message", "protocol_error"}, {"invalid_control_ready", "protocol_error"}, {"unknown_control_type", "protocol_error"}, {"invalid_challenge_state", "protocol_error"},
    {"duplicate_challenge_nonce", "protocol_error"}, {"pre_ready_buffer_overflow", "protocol_error"}, {"invalid_media_size", "protocol_error"}, {"invalid_media_frame_type", "protocol_error"},
    {"invalid_stream_header", "protocol_error"}, {"expected_encrypted_ready", "protocol_error"}, {"unexpected_media_record", "protocol_error"}, {"forbidden_viewer_record", "protocol_error"},
    {"invalid_stop_notice", "protocol_error"}, {"duplicate_stop_notice", "protocol_error"}, {"invalid_ended_notice", "protocol_error"}, {"permit_order", "protocol_error"},
    {"release_order", "protocol_error"}, {"bootstrap", "protocol_error"},
    // This program.
    {"keys", "internal_error"}, {"crypto_error", "internal_error"}, {"kx_derivation_failed", "internal_error"}, {"callback_error", "internal_error"}, {"agent_refused", "internal_error"},
};

// From one on, or zero for something that is not in the list.
constexpr std::size_t end_code(std::string_view said) {
    for (std::size_t at = 0; at < std::size(end_words); ++at) if (end_words[at].said == said) return at + 1;
    return 0;
}
constexpr std::string_view end_trigger(std::string_view said) {
    const auto code = end_code(said);
    return code ? end_words[code - 1].trigger : std::string_view("unknown");
}

} // namespace frontera::staff_peer
