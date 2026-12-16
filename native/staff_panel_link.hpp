#pragma once

#include "staff_media_protocol.hpp"
#include "tunnel_panel_pipe.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace frontera::staff_panel {

using Time = staff_media::Time;
using Clocks = staff_media::Clocks;
using WriteCookie = std::uint64_t;
std::optional<Clocks> local_clocks();

inline constexpr std::size_t max_wire_bytes = staff_media::maximum_line_bytes;
static_assert(max_wire_bytes == tunnel_foreground::maximum_frame,
              "staff media and foreground N2 line limits must match");

inline constexpr std::size_t default_max_inbound_queue = 64;
inline constexpr std::size_t default_max_outbound_queue = 64;
inline constexpr std::size_t default_max_cleanup_queue = 64;
inline constexpr std::size_t default_max_crossed_cleanup_frames = 32;
inline constexpr Time default_write_timeout_ms = tunnel_foreground::visibility_ms;
inline constexpr Time default_cleanup_timeout_ms = tunnel_web::drain_ms;
inline constexpr Time default_shutdown_wait_ms = 200;

enum class WakeKind {
    normal,
    priority,
};

enum class StopReason {
    none,
    local_cancel,
    service_revoked,
    peer_eof,
    inbound_overflow,
    outbound_overflow,
    deadline_expired,
    peer_trust_lost,
    protocol_violation,
    ambiguous_write,
    transport_error,
    shutdown,
};

enum class OutboundKind {
    panel_visible,
    foreground_reply,
    media_grant,
    foreground_stop,
    media_evidence,
    media_settled,
};

inline constexpr bool is_cleanup_outbound(OutboundKind kind) {
    return kind == OutboundKind::foreground_stop
        || kind == OutboundKind::media_evidence
        || kind == OutboundKind::media_settled;
}

enum class WriteOutcome {
    completed,
    suppressed_after_stop,
    ambiguous_partial,
    failed,
};

struct PeerSnapshot {
    foreground::PipePeer service{};
    std::uint32_t console_session = MAXDWORD;

    bool operator==(const PeerSnapshot&) const = default;
};

struct StopInfo {
    std::uint64_t generation = 0;
    StopReason reason = StopReason::none;
    Clocks at{};
    bool transport_closed = false;
    unsigned site = 0;
};

struct ConnectedEvent {
    std::uint64_t generation = 0;
    Clocks connected_at{};
    Clocks authenticated_at{};
    PeerSnapshot peer{};
};

struct ForegroundCommandEvent {
    std::uint64_t generation = 0;
    tunnel_foreground::Kind kind = tunnel_foreground::Kind::hello;
    std::string nonce;
    std::string wire;
    Clocks arrived_at{};
    PeerSnapshot peer{};
};

struct MediaStageEvent {
    std::uint64_t generation = 0;
    staff_media::StageMessage stage{};
    std::string wire;
    Clocks arrived_at{};
    PeerSnapshot peer{};
};

struct MediaActiveEvent {
    std::uint64_t generation = 0;
    staff_media::ActiveMessage active{};
    std::string wire;
    Clocks arrived_at{};
    PeerSnapshot peer{};
};

struct WriteCompletedEvent {
    std::uint64_t generation = 0;
    WriteCookie cookie = 0;
    OutboundKind kind = OutboundKind::panel_visible;
    WriteOutcome outcome = WriteOutcome::failed;
    Clocks completed_at{};
    PeerSnapshot peer{};
    std::optional<tunnel_foreground::Kind> foreground_command;
    std::string nonce;
    std::optional<Time> visible_at;
    bool indeterminate = false;
};

struct ServiceRevokeEvent {
    std::uint64_t generation = 0;
    staff_media::RevokeMessage revoke{};
    std::string wire;
    Clocks arrived_at{};
    PeerSnapshot peer{};
};

struct StopAckEvent {
    std::uint64_t generation = 0;
    std::string nonce;
    std::string wire;
    Clocks arrived_at{};
    PeerSnapshot peer{};
};

struct LinkClosedEvent {
    std::uint64_t generation = 0;
    StopReason reason = StopReason::none;
    Clocks closed_at{};
    bool cleanup_overflow = false;
    // The first stop reason is preserved above. A later pipe failure can
    // independently prevent the service from receiving cleanup evidence.
    StopReason transport_reason = StopReason::none;
};

struct LinkEvent {
    using Payload = std::variant<
        ConnectedEvent,
        ForegroundCommandEvent,
        MediaStageEvent,
        MediaActiveEvent,
        WriteCompletedEvent,
        ServiceRevokeEvent,
        StopAckEvent,
        LinkClosedEvent>;

    Payload payload;

    std::uint64_t generation() const {
        return std::visit([](const auto& item) { return item.generation; }, payload);
    }

    bool is_live() const {
        if (std::holds_alternative<ConnectedEvent>(payload)
            || std::holds_alternative<ForegroundCommandEvent>(payload)
            || std::holds_alternative<MediaStageEvent>(payload)
            || std::holds_alternative<MediaActiveEvent>(payload)) {
            return true;
        }
        if (const auto* write = std::get_if<WriteCompletedEvent>(&payload)) {
            return !is_cleanup_outbound(write->kind) && write->outcome == WriteOutcome::completed;
        }
        return false;
    }
};

using WakeCallback = std::function<void(std::uint64_t generation, WakeKind kind)>;

struct LinkConfig {
    std::uint64_t generation = 0;
    std::string attempt;
    std::string rendezvous;
    std::uint32_t process = 0;
    std::uint32_t session = MAXDWORD;
    Time dispatched_at = 0;
    Time startup_deadline_mono = 0; // 0 => dispatched_at + tunnel_foreground::startup_ms
    std::size_t max_inbound_queue = default_max_inbound_queue;
    std::size_t max_outbound_queue = default_max_outbound_queue;
    std::size_t max_cleanup_queue = default_max_cleanup_queue;
    std::size_t max_crossed_cleanup_frames = default_max_crossed_cleanup_frames;
    Time write_timeout_ms = default_write_timeout_ms;
    Time cleanup_timeout_ms = default_cleanup_timeout_ms;
    Time shutdown_wait_ms = default_shutdown_wait_ms;
};

// Local OS identity query hooks used by the production factory.
// Production StaffPanelLink::create() always binds the real Win32 APIs
// (GetCurrentProcessId, ProcessIdToSessionId, WTSGetActiveConsoleSessionId).
struct LocalIdentityProbe {
    std::function<std::uint32_t()> current_process_id;
    std::function<bool(std::uint32_t process_id, std::uint32_t& session_id)> process_id_to_session_id;
    std::function<std::uint32_t()> active_console_session_id;
};

// Abstract overlapped byte-pipe transport seam. Production code always constructs the
// real Win32 named-pipe transport via StaffPanelLink::create(). Offline tests inject a
// synthetic Transport via StaffPanelLink::create_with_transport().
class Transport {
public:
    struct ConnectResult {
        bool ok = false;
        bool trust_failed = false;
        Clocks connected_at{};
        Clocks authenticated_at{};
        PeerSnapshot peer{};
    };

    enum class IoWaitResult {
        woke,
        read_ready,
        write_ready,
        timeout,
        error,
    };

    enum class ReadStatus {
        data,
        eof,
        canceled,
        error,
    };

    struct ReadCompletion {
        ReadStatus status = ReadStatus::error;
        std::size_t bytes = 0;
    };

    enum class WriteStatus {
        completed,
        not_written,
        partial_or_ambiguous,
        broken,
        error,
    };

    struct WriteCompletion {
        WriteStatus status = WriteStatus::error;
        std::size_t bytes = 0;
    };

    virtual ~Transport() = default;

    virtual std::optional<Clocks> now() = 0;
    virtual ConnectResult connect_and_verify(
        std::string_view rendezvous,
        std::uint32_t expected_session,
        Time dispatched_at,
        const std::atomic<bool>& stop_requested) = 0;
    virtual std::optional<PeerSnapshot> verify_peer_and_console(std::uint32_t expected_session) = 0;

    virtual bool start_read(char* buffer, std::size_t capacity) = 0;
    virtual bool read_pending() const = 0;
    virtual bool read_ready() const { return false; }
    virtual ReadCompletion finish_read() = 0;
    virtual void cancel_read() = 0;

    virtual bool start_write(const char* buffer, std::size_t size) = 0;
    virtual bool write_pending() const = 0;
    virtual bool write_ready() const { return false; }
    virtual WriteCompletion finish_write() = 0;
    virtual void cancel_write() = 0;

    virtual void signal_wake() = 0;
    virtual IoWaitResult wait_io(std::uint32_t timeout_ms) = 0;
    virtual void close_and_drain() = 0;
};

// Attended staff panel transport for the STA session owner.
// The STA remains the sole owner of tunnel_foreground::Host and MediaState.
// One joinable I/O thread services one overlapped byte pipe with strict peer/console checks,
// LF line splitting via Line::next, bounded queues, atomic stop latch, and priority wake.
class StaffPanelLink {
public:
    // Production factory: validates actual GetCurrentProcessId(), ProcessIdToSessionId(),
    // and active console session against config before constructing the real Win32
    // overlapped pipe transport (with tunnel_panel::server_peer, foreground::verify_service,
    // tunnel_panel::same_service, and active console session checks).
    static std::unique_ptr<StaffPanelLink> create(LinkConfig config, WakeCallback wake);

    // Explicit transport injection for offline synthetic tests (preserves synthetic
    // config.process / config.session identity in the fake seam).
    static std::unique_ptr<StaffPanelLink> create_with_transport(
        LinkConfig config,
        WakeCallback wake,
        std::unique_ptr<Transport> transport);

    // Production-factory identity-validation seam for offline mismatch/mapping-failure
    // tests without connecting. The real Win32 transport still enforces real OS
    // process/session/console checks before any CreateFileW call.
    static std::unique_ptr<StaffPanelLink> create_with_identity_probe(
        LinkConfig config,
        WakeCallback wake,
        const LocalIdentityProbe& probe);

    ~StaffPanelLink();
    StaffPanelLink(const StaffPanelLink&) = delete;
    StaffPanelLink& operator=(const StaffPanelLink&) = delete;

    bool start();
    void shutdown() noexcept;

    std::uint64_t generation() const { return generation_; }
    bool matches_generation(std::uint64_t value) const { return value != 0 && value == generation_; }
    bool stopped() const;
    std::optional<StopInfo> stop_info() const;
    std::optional<tunnel_foreground::Peer> make_peer(
        const PeerSnapshot& snapshot,
        bool visible,
        bool stop_visible) const;

    // Deadline controls owned by STA (replaces legacy panel-only prepare+2s hardcoding).
    void set_live_deadline(Time mono_ms);
    void set_cleanup_deadline(Time mono_ms);

    // Immediate local revocation: atomically latches stop, suppresses all queued live
    // inbound/outbound dispatch, cancels any in-flight live write, and priority-wakes STA
    // while preserving cleanup/ACK/evidence exchange on the still-trusted pipe.
    void revoke_local(StopReason reason = StopReason::local_cancel);

    // Outbound live messages (suppressed immediately once stop latches).
    // Returns a monotonically unique non-zero WriteCookie on enqueue, or 0 if rejected.
    WriteCookie send_panel_visible();
    WriteCookie send_foreground_reply(
        std::string wire,
        tunnel_foreground::Kind command_kind,
        std::string nonce,
        std::optional<Time> visible_at = std::nullopt);
    WriteCookie send_media_grant(std::string wire);
    WriteCookie send_media_grant(const staff_media::GrantMessage& message);

    // Outbound cleanup / evidence messages (preserved after soft revoke while stream is clean).
    // send_foreground_stop() immediately latches stop if not already latched.
    WriteCookie send_foreground_stop(std::string wire);
    WriteCookie send_media_evidence(std::string wire);
    WriteCookie send_media_evidence(const staff_media::EvidenceMessage& message);
    WriteCookie send_media_settled(std::string wire);
    WriteCookie send_media_settled(const staff_media::SettledMessage& message);

    // STA event draining. Once stopped(), all queued live events are suppressed and only
    // terminal/cleanup events remain deliverable.
    std::vector<LinkEvent> drain_events();

    template <class Handler>
    void dispatch_events(Handler&& handler) {
        auto batch = drain_events();
        for (auto& event : batch) {
            if (event.is_live() && stopped()) {
                continue;
            }
            handler(event);
        }
    }

private:
    struct Core;

    StaffPanelLink(std::shared_ptr<Core> core, std::uint64_t generation);

    static bool normalize_config(LinkConfig& config);

    const std::uint64_t generation_;
    std::shared_ptr<Core> core_;
};

} // namespace frontera::staff_panel
