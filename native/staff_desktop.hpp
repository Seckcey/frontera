#pragma once

#include "desktop.hpp"
#include "managed_host.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace frontera::staff_desktop {

inline constexpr std::uint32_t max_output_width = 1920;
inline constexpr std::uint32_t max_output_height = 1080;
inline constexpr std::uint64_t max_output_bytes =
    std::uint64_t{max_output_width} * std::uint64_t{max_output_height} * 4ull;
inline constexpr std::uint32_t default_stop_pump_steps = 64;
inline constexpr std::uint64_t default_stop_pump_budget_ms = 500;

inline void secure_zero(void* data, std::size_t size) noexcept {
    if (data && size != 0) {
        SecureZeroMemory(data, size);
    }
}

// Dual-clock timestamp for adapter inputs and checks:
// monotonic_ms is in the Win32 GetTickCount64() tick domain (distinct from QPC),
// and wall_ms is UTC epoch milliseconds (GetSystemTimeAsFileTime).
struct DualTime {
    std::uint64_t monotonic_ms = 0;
    std::uint64_t wall_ms = 0;

    constexpr bool valid() const noexcept {
        return monotonic_ms != 0 && wall_ms != 0;
    }

    constexpr bool operator==(const DualTime&) const = default;
};

struct DualDeadline {
    std::uint64_t monotonic_ms = 0;
    std::uint64_t wall_ms = 0;

    constexpr bool valid() const noexcept {
        return monotonic_ms != 0 && wall_ms != 0;
    }

    constexpr bool any_set() const noexcept {
        return monotonic_ms != 0 || wall_ms != 0;
    }

    constexpr bool active(const DualTime& now) const noexcept {
        return now.valid() && valid() && now.monotonic_ms < monotonic_ms && now.wall_ms < wall_ms;
    }

    constexpr bool operator==(const DualDeadline&) const = default;
};

constexpr DualDeadline tighten_deadline(const DualDeadline& a, const DualDeadline& b) noexcept {
    return DualDeadline{
        a.monotonic_ms < b.monotonic_ms ? a.monotonic_ms : b.monotonic_ms,
        a.wall_ms < b.wall_ms ? a.wall_ms : b.wall_ms,
    };
}

struct Grant {
    std::uint64_t sequence = 0;
    DualDeadline deadline{};

    constexpr bool operator==(const Grant&) const = default;
};

struct Dimensions {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    bool downscaled = false;

    constexpr bool operator==(const Dimensions&) const = default;
};

enum class FrameKind : std::uint8_t {
    idle = 0,
    rgba = 1,
};

// Fixed-size, bounded metadata for an issued RGBA frame or forwarded static idle.
struct FrameMetadata {
    FrameKind kind = FrameKind::idle;
    std::uint64_t generation = 0;
    std::uint64_t grant_sequence = 0;
    std::uint64_t frame_id = 0;
    std::uint32_t source_width = 0;
    std::uint32_t source_height = 0;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint32_t stride = 0;
    std::uint32_t byte_size = 0;
    std::uint64_t captured_monotonic_ms = 0;
    std::uint64_t captured_wall_ms = 0;
    bool downscaled = false;

    constexpr bool operator==(const FrameMetadata&) const = default;
};

enum class FrameAck : std::uint8_t {
    none = 0,
    released = 1, // Local buffer release only; insufficient for remote input.
    painted = 2,  // Caller-verified live matching encrypted PAINTED.
};

struct PaintedFrameState {
    FrameAck ack = FrameAck::none;
    bool encrypted_verified = false;
    bool live_matching = false;
    std::uint64_t generation = 0;
    std::uint64_t grant_sequence = 0;
    std::uint64_t frame_id = 0;
};

// Snapshot returned by the STA owner's nonpumping callback.
// The callback must only read live owner state; it must never pump messages,
// call COM/WebView2, or reenter the adapter.
struct OwnerSnapshot {
    bool sharing_allowed = false;
    bool stop_visible = false;
    bool consent_active = false;
    DualDeadline consent_deadline{};
    std::uint64_t generation = 0;
    std::uint64_t grant_sequence = 0;
    DualDeadline grant_deadline{};
    DualDeadline session_cutoff{};
    PaintedFrameState painted{};
    DualDeadline visibility_deadline{};
};

enum class AdapterState : std::uint8_t {
    idle = 0,
    active,
    pausing,
    paused,
    stopping,
    stopped,
};

enum class StopReason : std::uint8_t {
    none = 0,
    local_stop,
    paused,
    desktop_unavailable,
    display_changed,
    stop_not_visible,
    consent_lost,
    grant_expired,
    clock_invalid,
    generation_mismatch,
    crossed_grant,
    worker_failed,
    worker_start_failed,
    missing_frame,
    missing_buffer,
    frame_delivery_failed,
    input_failed,
    release_failed,
};

// Actual observed settlement reported back to the STA owner.
// The owner uses this state to manage proof and DRAINED.
struct Settlement {
    bool sharing_disabled = false;
    bool worker_stopped = false;
    bool worker_finished = false;
    bool worker_joined = false;
    bool worker_blocked = false;
    managed::Release release = managed::Release::settled;
    bool held_input_remaining = false;
    bool owed_release_pending = false;
    bool missing_frame = false;
    bool missing_buffer = false;
    bool buffer_outstanding = false;
    std::uint32_t outstanding_buffers = 0;
    StopReason reason = StopReason::none;
    CaptureEnd worker_end = CaptureEnd::none;

    constexpr bool release_settled() const noexcept {
        return release == managed::Release::settled && !held_input_remaining && !owed_release_pending;
    }

    constexpr bool drained() const noexcept {
        return sharing_disabled && worker_finished && worker_joined && release_settled() && !buffer_outstanding;
    }
};

enum class StartResult : std::uint8_t {
    started = 0,
    invalid_dependencies,
    invalid_state,
    invalid_generation,
    invalid_session,
    invalid_grant,
    invalid_clock,
    denied_owner,
    denied_consent,
    denied_stop_visibility,
    denied_desktop,
    denied_display,
    worker_start_failed,
};

enum class FrameRequestResult : std::uint8_t {
    requested = 0,
    already_pending,
    not_active,
    reentrant,
    denied_clock,
    denied_worker,
    denied_owner,
    denied_generation,
    denied_grant,
    denied_grant_expired,
    denied_consent,
    denied_stop_visibility,
    denied_desktop,
    denied_display,
};

enum class CaptureHandleResult : std::uint8_t {
    none = 0,
    forwarded_idle,
    issued_pixels,
    no_worker,
    ignored_inactive,
    unexpected_result,
    worker_failed,
    rejected_clock,
    rejected_owner,
    rejected_generation,
    rejected_crossed_grant,
    rejected_cutoff_expired,
    rejected_grant_expired,
    rejected_consent,
    rejected_stop_visibility,
    rejected_desktop,
    rejected_display,
    missing_frame,
    missing_buffer,
    delivery_failed,
};

struct InputRequest {
    Packet packet{PacketType::release};
    std::uint64_t generation = 0;
    std::uint64_t grant_sequence = 0;
};

enum class InputResult : std::uint8_t {
    injected = 0,
    released,
    release_busy,
    release_desktop_lost,
    release_blocked,
    rejected_inactive,
    rejected_reentrant,
    rejected_invalid_packet,
    rejected_clock,
    rejected_worker,
    rejected_owner,
    rejected_generation,
    rejected_crossed_grant,
    rejected_not_painted,
    rejected_consent,
    rejected_stop_visibility,
    rejected_grant_expired,
    rejected_desktop,
    rejected_display,
    dispatch_failed,
};

struct StartConfig {
    std::uint64_t generation = 0;
    Grant grant{};
    DWORD console_session = 0;
    HWND notify_window = nullptr;
    UINT notify_message = 0;
};

struct AcquiredBuffer {
    std::uint8_t* data = nullptr;
    std::size_t size = 0;
    std::uint64_t token = 0;
};

enum class CommitResult : std::uint8_t {
    failed = 0,
    committed_released,
    committed_retained,
};

// Provides GetTickCount64()-domain monotonic milliseconds (distinct from QPC)
// and UTC epoch wall milliseconds (GetSystemTimeAsFileTime).
class Clock {
public:
    virtual ~Clock() = default;
    virtual DualTime now() = 0;
};

class DesktopEnvironment {
public:
    virtual ~DesktopEnvironment() = default;
    virtual std::optional<Screen> primary_screen() = 0;
    virtual bool desktop_available(DWORD session) = 0;
    virtual bool screen_unchanged(const Screen& screen) = 0;
};

class InputBackend {
public:
    virtual ~InputBackend() = default;
    virtual bool dispatch(const Packet& packet, const Screen& screen) = 0;
    virtual bool release() = 0;
    virtual bool empty() const = 0;
};

class CaptureBackend {
public:
    virtual ~CaptureBackend() = default;
    virtual void request_frame() = 0;
    virtual bool renew(std::uint64_t monotonic_deadline_ms, std::uint64_t monotonic_now_ms) = 0;
    virtual bool permitted(std::uint64_t monotonic_now_ms) const = 0;
    virtual CaptureEnd terminal_reason() const = 0;
    virtual void stop() = 0;
    virtual bool finished() const = 0;
    virtual CaptureWorker::Result take_result(std::vector<std::uint8_t>& pixels) = 0;
    // Called only on adapter teardown if finished() is still false.
    // Implementations must never join an uncompleted worker on the STA thread.
    virtual void abandon_uncompleted() = 0;
};

class CaptureFactory {
public:
    virtual ~CaptureFactory() = default;
    virtual std::unique_ptr<CaptureBackend> create(HWND window, UINT message, const Screen& screen,
                                                   DWORD session, std::uint64_t monotonic_deadline_ms) = 0;
};

// Nonblocking owner for abandoned uncompleted capture workers.
// Ownership moves into a pre-allocated Node before any asynchronous reaper scheduling attempt,
// so failed thread launches neither synchronously destroy/join an unfinished worker on the STA
// thread nor lose ownership of it.
class NonblockingWorkerReaper {
public:
    using EntryFn = void (*)(void*) noexcept;
    using ScheduleFn = std::function<void(EntryFn, void*)>;

    struct Node {
        Node* next = nullptr;
        void* worker = nullptr;
        bool (*is_finished)(const void*) noexcept = nullptr;
        void (*stop_worker)(void*) noexcept = nullptr;
        void (*destroy_worker)(void*) noexcept = nullptr;
        std::shared_ptr<void> state_keepalive;
    };

    explicit NonblockingWorkerReaper(ScheduleFn schedule = {});
    ~NonblockingWorkerReaper();
    NonblockingWorkerReaper(const NonblockingWorkerReaper&) = delete;
    NonblockingWorkerReaper& operator=(const NonblockingWorkerReaper&) = delete;

    static std::unique_ptr<Node> allocate_node();
    void adopt(std::unique_ptr<Node> node) noexcept;
    std::size_t reap_finished() noexcept;
    std::size_t retry_pending() noexcept;
    std::size_t pending_count() const noexcept;

private:
    struct State;
    static void reap_entry(void* raw) noexcept;
    static void default_schedule(EntryFn entry, void* arg);

    std::shared_ptr<State> state_;
};

// CaptureBackend wrapper that pre-allocates nonblocking reaper ownership before a worker is adopted.
template <class Worker>
class ReapableCaptureBackend final : public CaptureBackend {
public:
    explicit ReapableCaptureBackend(std::shared_ptr<NonblockingWorkerReaper> reaper)
        : reaper_(std::move(reaper)),
          reaper_node_(NonblockingWorkerReaper::allocate_node()) {
        if (!reaper_ || !reaper_node_) {
            throw std::invalid_argument("NonblockingWorkerReaper required");
        }
    }

    ~ReapableCaptureBackend() override {
        if (worker_) {
            if (worker_->finished()) {
                worker_.reset();
            } else {
                abandon_uncompleted();
            }
        }
    }

    // Adopts a constructed worker without allocating or throwing.
    void adopt_worker(std::unique_ptr<Worker> worker) noexcept {
        worker_ = std::move(worker);
    }

    void request_frame() override {
        if (worker_) worker_->request_frame();
    }

    bool renew(std::uint64_t monotonic_deadline_ms, std::uint64_t monotonic_now_ms) override {
        return worker_ && worker_->renew(monotonic_deadline_ms, monotonic_now_ms);
    }

    bool permitted(std::uint64_t monotonic_now_ms) const override {
        return worker_ && worker_->permitted(monotonic_now_ms);
    }

    CaptureEnd terminal_reason() const override {
        return worker_ ? worker_->terminal_reason() : CaptureEnd::stopped;
    }

    void stop() override {
        if (worker_) worker_->stop();
    }

    bool finished() const override {
        return !worker_ || worker_->finished();
    }

    CaptureWorker::Result take_result(std::vector<std::uint8_t>& pixels) override {
        return worker_ ? worker_->take_result(pixels) : CaptureWorker::Result::none;
    }

    void abandon_uncompleted() override {
        if (!worker_) return;
        try {
            worker_->stop();
        } catch (...) {
        }
        if (worker_->finished()) {
            worker_.reset();
            return;
        }
        if (!reaper_node_) {
            (void)worker_.release();
            return;
        }
        reaper_node_->worker = worker_.release();
        reaper_node_->is_finished = &is_finished_thunk;
        reaper_node_->stop_worker = &stop_thunk;
        reaper_node_->destroy_worker = &destroy_thunk;
        reaper_->adopt(std::move(reaper_node_));
    }

private:
    static bool is_finished_thunk(const void* raw) noexcept {
        try {
            return static_cast<const Worker*>(raw)->finished();
        } catch (...) {
            return false;
        }
    }

    static void stop_thunk(void* raw) noexcept {
        try {
            static_cast<Worker*>(raw)->stop();
        } catch (...) {
        }
    }

    static void destroy_thunk(void* raw) noexcept {
        delete static_cast<Worker*>(raw);
    }

    std::shared_ptr<NonblockingWorkerReaper> reaper_;
    std::unique_ptr<NonblockingWorkerReaper::Node> reaper_node_;
    std::unique_ptr<Worker> worker_;
};

// Allocates the backend wrapper and nonblocking reaper node before constructing the capture worker,
// so wrapper or reaper allocation failure cannot start and synchronously join an unfinished worker.
template <class Worker, class AllocateBackend, class CreateWorker>
std::unique_ptr<CaptureBackend> create_reapable_capture_backend(
    AllocateBackend&& allocate_backend, CreateWorker&& create_worker) noexcept {
    try {
        std::unique_ptr<ReapableCaptureBackend<Worker>> backend = allocate_backend();
        if (!backend) return nullptr;
        std::unique_ptr<Worker> worker = create_worker();
        if (!worker) return nullptr;
        backend->adopt_worker(std::move(worker));
        return backend;
    } catch (...) {
        return nullptr;
    }
}

class FrameSink {
public:
    virtual ~FrameSink() = default;
    virtual std::optional<AcquiredBuffer> acquire_buffer(std::size_t byte_size) = 0;
    virtual CommitResult commit_frame(const AcquiredBuffer& buffer, const FrameMetadata& metadata) = 0;
    virtual bool close_buffer(const AcquiredBuffer& buffer) = 0;
    virtual bool on_idle(const FrameMetadata& metadata) = 0;
};

struct Dependencies {
    std::unique_ptr<Clock> clock;
    std::unique_ptr<DesktopEnvironment> desktop;
    std::unique_ptr<InputBackend> input;
    std::unique_ptr<CaptureFactory> capture_factory;
    std::unique_ptr<FrameSink> frame_sink;
    // Nonpumping owner state callback checked on request, worker result, final pixel issue, and input.
    std::function<OwnerSnapshot()> owner_snapshot;
    // Optional COM/WebView teardown hook invoked only after sharing is disabled, worker stopped, and release attempted.
    std::function<void()> disable_com;
    // Bounded STA message pump step used during Stop/Pause/Settle while waiting for worker finished().
    std::function<bool()> pump;
    std::uint32_t max_stop_pump_steps = default_stop_pump_steps;
    std::uint64_t stop_pump_budget_ms = default_stop_pump_budget_ms;
};

// Pure helpers exposed for deterministic verification and STA use.
bool valid_screen(const Screen& screen) noexcept;
bool valid_input_packet(const Packet& packet) noexcept;
std::optional<Dimensions> compute_output_dimensions(std::uint32_t source_width,
                                                    std::uint32_t source_height) noexcept;
bool downscale_rgba(const std::uint8_t* src, std::uint32_t src_w, std::uint32_t src_h,
                    std::uint8_t* dst, std::uint32_t dst_w, std::uint32_t dst_h) noexcept;
bool valid_frame_metadata(const FrameMetadata& meta) noexcept;

// Builds production Win32 dependencies wrapping existing CaptureWorker, HeldInput, and desktop.cpp checks.
Dependencies make_live_dependencies(std::function<OwnerSnapshot()> owner_snapshot,
                                    std::unique_ptr<FrameSink> frame_sink,
                                    std::function<void()> disable_com = {},
                                    std::function<bool()> pump = {});

class StaffDesktopAdapter {
public:
    explicit StaffDesktopAdapter(Dependencies deps);
    ~StaffDesktopAdapter();
    StaffDesktopAdapter(const StaffDesktopAdapter&) = delete;
    StaffDesktopAdapter& operator=(const StaffDesktopAdapter&) = delete;
    StaffDesktopAdapter(StaffDesktopAdapter&&) = delete;
    StaffDesktopAdapter& operator=(StaffDesktopAdapter&&) = delete;

    StartResult start(const StartConfig& config);
    bool renew(const Grant& next_grant);
    bool refresh_visibility(std::uint64_t grant_sequence, const DualDeadline& visibility_deadline);
    FrameRequestResult request_frame();
    CaptureHandleResult handle_capture();
    InputResult inject_input(const InputRequest& request);
    managed::Release release_input();
    bool notify_buffer_released(std::uint64_t generation, std::uint64_t frame_id);

    Settlement pause();
    Settlement stop(StopReason reason = StopReason::local_stop);
    Settlement settle();

    AdapterState state() const noexcept { return state_; }
    bool sharing_enabled() const noexcept { return sharing_enabled_; }
    std::uint64_t generation() const noexcept { return generation_; }
    std::uint64_t grant_sequence() const noexcept { return active_grant_.sequence; }
    std::uint64_t last_issued_frame_id() const noexcept { return last_issued_pixel_frame_id_; }
    bool frame_pending() const noexcept { return pending_frame_.has_value(); }
    bool buffer_retained() const noexcept { return retained_buffer_.has_value(); }
    std::optional<Screen> screen() const noexcept { return screen_; }
    Settlement settlement() const noexcept;

private:
    struct PendingFrame {
        std::uint64_t generation = 0;
        std::uint64_t grant_sequence = 0;
        DualDeadline original_cutoff{};
    };

    struct RetainedBuffer {
        std::uint64_t generation = 0;
        std::uint64_t frame_id = 0;
    };

    struct PinnedContext {
        const CaptureBackend* worker = nullptr;
        std::uint64_t generation = 0;
        std::uint64_t grant_sequence = 0;
        std::uint64_t state_epoch = 0;
        DWORD console_session = 0;
        Screen screen{};
    };

    enum class CheckStatus : std::uint8_t {
        ok = 0,
        inactive,
        clock_invalid,
        worker_failed,
        owner_stopped,
        generation_mismatch,
        stop_not_visible,
        consent_lost,
        grant_expired,
        desktop_unavailable,
        display_changed,
        crossed_grant,
        cutoff_expired,
        not_painted,
    };

    struct AccessCheck {
        CheckStatus status = CheckStatus::inactive;
        DualTime now{};
        OwnerSnapshot owner{};
        CaptureEnd worker_end = CaptureEnd::none;
    };

    bool dependencies_valid() const noexcept;
    DualTime read_clock_raw() const;
    std::optional<DualTime> advance_clock(const DualTime& sample) noexcept;
    std::optional<DualTime> read_clock();
    PinnedContext capture_pin() const noexcept;
    bool state_matches_pin(const PinnedContext& pinned) const noexcept;
    AccessCheck check_state_clock_worker(const PinnedContext& pinned);
    AccessCheck check_nonpumping_state(const PinnedContext& pinned,
                                       const PendingFrame* pending,
                                       bool require_exact_grant,
                                       bool require_painted);
    AccessCheck check_access(const PinnedContext& pinned,
                             const PendingFrame* pending,
                             bool require_exact_grant,
                             bool require_painted);
    bool has_reentrant_operation() const noexcept;
    bool can_reap_finished_worker() const noexcept;
    void adopt_rejected_worker(std::unique_ptr<CaptureBackend>& candidate) noexcept;
    bool painted_matches(const OwnerSnapshot& owner) const noexcept;
    managed::Release release_held_now();
    managed::Release release_held_and_enforce();
    void perform_owed_release();
    void invoke_disable_com_if_safe();
    void retry_close_unclosed_buffers();
    void halt_internal(StopReason reason, bool pause_mode, bool attempt_release);
    void drain_and_destroy_finished_worker();
    void pump_until_worker_finished();
    void update_terminal_state() noexcept;
    Settlement finalize_stop_or_pause(bool pause_mode, StopReason reason);

    Dependencies deps_;
    managed::ReleaseGuard release_guard_;
    AdapterState state_ = AdapterState::idle;
    bool sharing_enabled_ = false;
    std::uint64_t generation_ = 0;
    std::uint64_t state_epoch_ = 0;
    std::uint64_t last_monotonic_ms_ = 0;
    std::uint64_t last_raw_wall_ms_ = 0;
    std::uint64_t effective_wall_ms_ = 0;
    DWORD console_session_ = 0;
    std::optional<Screen> screen_;
    Grant active_grant_{};
    DualDeadline active_visibility_deadline_{};
    std::unique_ptr<CaptureBackend> worker_;
    std::optional<PendingFrame> pending_frame_;
    std::uint64_t next_frame_id_ = 1;
    std::uint64_t last_issued_pixel_frame_id_ = 0;
    std::uint64_t last_issued_pixel_grant_sequence_ = 0;

    StopReason reason_ = StopReason::none;
    CaptureEnd worker_end_ = CaptureEnd::none;
    bool worker_stopped_ = false;
    bool worker_joined_ = false;
    bool com_disabled_for_generation_ = false;
    managed::Release last_release_ = managed::Release::settled;
    bool owed_release_pending_ = false;
    bool missing_frame_ = false;
    bool missing_buffer_ = false;
    bool acquiring_buffer_ = false;
    std::uint32_t in_flight_buffers_ = 0;
    std::vector<AcquiredBuffer> unclosed_buffers_;
    std::optional<RetainedBuffer> retained_buffer_;

    bool in_start_ = false;
    bool closing_unclosed_ = false;
    std::uint32_t worker_creating_ = 0;
    std::uint32_t in_input_dispatch_ = 0;
    std::uint32_t in_release_ = 0;
    std::uint32_t frame_flight_depth_ = 0;
    std::uint32_t result_processing_depth_ = 0;
    bool pumping_ = false;
};

} // namespace frontera::staff_desktop
