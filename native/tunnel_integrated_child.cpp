#include "tunnel_integrated_pipe.hpp"
#include "tunnel_web_surface.hpp"

#include <objbase.h>

namespace frontera::tunnel_integrated {
namespace {

using tunnel_smoke::TunnelWebSurface;
using PanelPage = TunnelWebSurface::Page;
constexpr auto panel_class = L"Frontera.IntegratedSyntheticPanel";
constexpr int stop_id = 301;
constexpr std::uint64_t generation = 1;
constexpr Time close_ms = 12'000;
constexpr unsigned drained_id = 1, closed_id = 2;

enum class Exit : int { success = 0, isolation = 81, startup = 82, browser = 83, pipe = 84, foreground = 85,
    bridge = 86, clock = 87, visibility = 88, cleanup = 89, internal = 90 };

bool desktop_name(HDESK desktop, std::wstring_view expected, bool equal) {
    wchar_t actual[80]{};
    return desktop && GetUserObjectInformationW(desktop, UOI_NAME, actual, sizeof(actual), nullptr) &&
        (std::wstring_view(actual) == expected) == equal;
}

bool private_desktop(std::wstring_view expected) {
    if (!desktop_name(GetThreadDesktop(GetCurrentThreadId()), expected, true)) return false;
    const auto active = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!active) return false;
    const bool nonactive = desktop_name(active, expected, false);
    return CloseDesktop(active) && nonactive;
}

struct PanelObservation {
    HWND window{}, button{}, viewport{};
    std::wstring desktop;

    bool visible() const {
        RECT panel_rect{}, button_rect{}, web_rect{};
        return private_desktop(desktop) && IsWindowVisible(window) && !IsIconic(window) &&
            IsWindowVisible(button) && IsWindowEnabled(button) && GetAncestor(button, GA_PARENT) == window &&
            GetWindowRect(window, &panel_rect) && GetWindowRect(button, &button_rect) && GetWindowRect(viewport, &web_rect) &&
            button_rect.left >= panel_rect.left && button_rect.right <= panel_rect.right && button_rect.top >= panel_rect.top &&
            button_rect.bottom <= web_rect.top && button_rect.bottom > button_rect.top && button_rect.right > button_rect.left;
    }
};

class Child {
public:
    Child(ChildPipe& pipe, Startup settings) : pipe_(pipe), launch_(std::move(settings)) {}

    ~Child() {
        pipe_.target(nullptr);
        if (surface_) surface_->set_media_cleanup_handler({});
        surface_.reset();
        if (panel_.window) DestroyWindow(panel_.window);
    }

    Exit run() {
        if (!present()) return Exit::startup;
        surface_ = std::make_unique<TunnelWebSurface>(panel_.viewport, generation, launch_.socket, launch_.spki);
        if (!surface_->set_media_cleanup_handler([this](auto wire) { web_cleanup(wire); }) || !surface_->start()) fail(Exit::browser);
        for (;;) {
            step();
            urgent();
            if (stopping_ && (gate_->phase() == h2::Phase::ended || !prepared_posted_ || time() >= stop_deadline_)) {
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
                if (!awaiting_late_fault()) break;
#else
                break;
#endif
            }
            wait();
        }
        return finish();
    }

private:
    struct Reply { unsigned id; n2::Kind kind; std::string nonce; Time deadline; };

#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    static constexpr Time fault_latency = 250, narrow_ms = 450, late_ms = h2::drain_ms + 100, late_limit = 6'500;
    struct UseCount {
        std::uint64_t input;
        unsigned moves, downs, ups;
        bool held;
        bool operator==(const UseCount&) const = default;
    };
    struct FaultTrial {
        FaultMode mode;
        std::string nonce;
        UseCount input;
        Time arm_frame, arm_grant;
        Time cause = 0, revoked = 0, frame = 0, drain = 0, release = 0;
        std::uint64_t posted = 0, closes_at_hold = 0;
        bool browser_armed = false, checked_latch = false, settled = false, drain_valid = false;
        bool drained_post = false, drained_timely = false;
        std::optional<Snapshot> narrow{};
    };
#endif

    static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) {
            const auto creation = reinterpret_cast<const CREATESTRUCTW*>(lparam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
        }
        const auto self = reinterpret_cast<Child*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (self && message == pipe_revoke_message) {
            self->urgent();
            return 0;
        }
        if (self && message == WM_COMMAND && LOWORD(wparam) == stop_id && HIWORD(wparam) == BN_CLICKED &&
            reinterpret_cast<HWND>(lparam) == self->panel_.button) {
            self->button_stop();
            return 0;
        }
        if (self && message == WM_CLOSE) {
            self->stop();
            return 0;
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    bool open_panel() {
        if (!private_desktop(launch_.desktop)) return false;
        panel_.desktop = launch_.desktop;
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSW type{};
        type.lpfnWndProc = window_proc;
        type.hInstance = instance;
        type.lpszClassName = panel_class;
        type.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
        if (!RegisterClassW(&type)) return false;
        panel_.window = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, panel_class, L"Frontera synthetic tunnel test",
            WS_CAPTION | WS_SYSMENU | WS_POPUP, 0, 0, 430, 240, nullptr, nullptr, instance, this);
        if (!panel_.window) return false;
        panel_.button = CreateWindowExW(0, L"BUTTON", L"Stop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            12, 12, 110, 30, panel_.window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(stop_id)), instance, nullptr);
        panel_.viewport = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"STATIC", nullptr, WS_CHILD | WS_VISIBLE,
            12, 52, 394, 146, panel_.window, nullptr, instance, nullptr);
        if (!panel_.button || !panel_.viewport) return false;
        ShowWindow(panel_.window, SW_SHOWNOACTIVATE);
        return panel_.visible();
    }

    bool present() {
        const auto entered = clock_sample();
        if (!entered || entered->mono < launch_.dispatched || entered->mono >= launch_.present_by || !open_panel()) return false;
        auto connected = clock_sample();
        while (connected && connected->mono == launch_.dispatched && !pipe_.revoke_requested()) {
            if (WaitForSingleObject(pipe_.wake(), 1) == WAIT_FAILED) return false;
            connected = clock_sample();
        }
        if (!connected || connected->mono <= launch_.dispatched) return false;
        const auto authenticated = clock_sample();
        if (!authenticated || authenticated->mono >= launch_.present_by || authenticated->mono < connected->mono ||
            authenticated->unix_ms < connected->unix_ms || pipe_.revoke_requested()) return false;
        n2::Launch dispatch(launch_.attempt, launch_.pid, launch_.session, launch_.dispatched, launch_.launch_until);
        peer_ = {launch_.connection, launch_.pid, launch_.session, launch_.session, connected->mono, authenticated->mono,
            true, true, true, true};
        link_ = n2::Host::bind(dispatch, peer_, authenticated->mono);
        if (!link_) return false;
        gate_ = std::make_unique<h2::Gate>(*link_, launch_.attempt, generation, launch_.socket);
        pipe_.target(panel_.window);
        const auto alive = "FTP3 ALIVE " + launch_.attempt + " " + std::to_string(launch_.pid) + " " +
            std::to_string(launch_.session) + " " + launch_.connection + " " + std::to_string(connected->mono) + " " +
            std::to_string(authenticated->mono) + "\n";
        const auto panel = panel_;
        return pipe_.send(alive, launch_.present_by, false, 0, [panel] { return panel.visible(); });
    }

    static Time time() { const auto sample = clock_sample(); return sample ? sample->mono : std::numeric_limits<Time>::max(); }

    void wait() {
        const auto event = pipe_.wake();
        if (MsgWaitForMultipleObjectsEx(1, &event, 10, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_FAILED) {
            fail(Exit::internal);
            return;
        }
        MSG message{};
        for (unsigned i = 0; i < 32 && PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE); ++i) {
            if (message.message == WM_QUIT) { stop(); break; }
            DispatchMessageW(&message);
        }
    }

    h2::Context context(bool sample_without_owner_signal = false) {
        const bool visible = panel_.visible();
        peer_.visible = peer_.stop_visible = visible;
        const auto now = clock_sample().value_or(h2::Clocks{-1, 0});
        const auto live = !stopping_ && visible && (sample_without_owner_signal || !pipe_.revoke_requested());
        const auto local_hard = live ? (hard_mono_ ? hard_mono_ : launch_.launch_until) : now.mono;
        return {now, peer_, {launch_.attempt, local_hard, local_hard, local_hard, live ? visible_until_ : now.mono},
            page_ ? page_->generation : 0, page_ ? h2::page_uri : std::string_view{}, page_ && page_->completed};
    }

    void mark_stopping() {
        if (stopping_) return;
        stopping_ = true;
        stop_deadline_ = h2::checked_add(time(), h2::drain_ms).value_or(0);
        pipe_.revoke_ordinary();
        reply_.reset();
        initial_check_.clear();
    }

    void native_stop() {
        if (stop_tried_ || !link_) return;
        const bool from_button = !button_nonce_.empty();
        if (!from_button && !pipe_.claim_generic_stop()) return;
        stop_tried_ = true;
        if (run_.empty()) { link_->close(); return; }
        const auto nonce = from_button ? button_nonce_ : random_nonce();
        const auto sample = context();
        auto wire = link_->local_stop(nonce, sample.peer, sample.now.mono);
        if (wire.empty()) return;
        const auto until = h2::checked_add(sample.now.mono, n2::visibility_ms);
        if (!until || !pipe_.send(std::move(wire), *until, true)) {
            if (reason_ == Exit::success) reason_ = Exit::pipe;
        } else {
            stop_ack_until_ = *until;
            button_echoed_ = from_button;
        }
    }

    static std::string random_nonce() {
        std::string nonce;
        for (auto character : tunnel_smoke::unique_name(L"")) {
            if (character == L'-') continue;
            if (character >= L'A' && character <= L'F') character += L'a' - L'A';
            nonce.push_back(static_cast<char>(character));
        }
        return nonce;
    }

    void button_stop() {
        auto proof = pipe_.take_button_proof();
        if (!proof) { stop(); return; }
        button_nonce_ = std::move(*proof);
        stop();
        // A dispatched IPC notification may reenter an already-running Stop. In
        // that case, the button still completes its one foreground STOP.
        if (!button_echoed_) {
            gate_->poll(context());
            native_stop();
        }
        button_nonce_.clear();
    }

    bool control(h2::Kind kind, const h2::AuthorizeMediaPost& authorize) {
        mark_stopping();
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        report_fault_latch();
#endif
        native_stop();
        const bool posted = surface_->post(kind, [&](auto trusted) {
            page_ = trusted;
            return authorize();
        });
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        if (fault_ && kind == h2::Kind::drained && posted) {
            const auto sent = time();
            fault_->drained_post = true;
            fault_->drained_timely = fault_->drain && sent >= fault_->drain && sent < stop_deadline_;
        }
#endif
        return posted;
    }

    void stop() {
        if (!gate_) return;
        mark_stopping();
        if (stop_dispatching_) return;
        stop_dispatching_ = true;
        if (media_) media_->stop();
        else if (!fallback_stop_) {
            fallback_stop_ = true;
            const auto wire = gate_->stop(context());
            native_stop();
            if (!wire.empty() && surface_) {
                const bool posted = control(h2::Kind::stop, [&] { return wire; });
                gate_->finish_stop_post(posted, context());
            }
        }
        native_stop();
        stop_dispatching_ = false;
    }

    void fail(Exit reason) {
        if (reason_ == Exit::success) reason_ = reason;
        stop();
    }

    void urgent() {
        if (!gate_) return;
        if (const auto command = pipe_.take_urgent()) {
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
            if (*command == Instruction::revoke) observe_expiry();
#endif
            owner_revoke_ = true;
            if (*command == Instruction::host_stop) {
                host_stop_ = true;
                if (!input_sent_ || !panel_.visible()) { fail(Exit::foreground); return; }
                // Invoke the isolated panel's button without injecting OS input.
                SendMessageW(panel_.window, WM_COMMAND, MAKEWPARAM(stop_id, BN_CLICKED), reinterpret_cast<LPARAM>(panel_.button));
                if (!button_echoed_) fail(Exit::foreground);
            } else stop();
        }
        if (pipe_.input_state() == InputState::eof && !stopping_) {
            interrupted_ = true;
            stop();
        }
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        if (fault_ && browser_fault(fault_->mode) && stopping_ && pipe_.input_state() == InputState::eof) fail(Exit::pipe);
#endif
        if (pipe_.input_state() == InputState::failed || pipe_.input_state() == InputState::malformed ||
            pipe_.write_failed() || pipe_.authorization_failed()) fail(Exit::pipe);
    }

    bool queue_reply(std::string wire, const n2::Frame& request, Time deadline) {
        if (reply_ || wire.empty()) return false;
        const auto id = ++sequence_;
        reply_ = Reply{id, request.kind, std::string(request.nonce), deadline};
        const auto panel = panel_;
        return pipe_.send(std::move(wire), deadline, false, id, [panel] { return panel.visible(); });
    }

    bool browser_ready_for_visibility() const {
        return surface_ && InitialCheckGate::page_ready(ready_observed_, generation,
            page_ ? std::optional<std::uint64_t>{page_->generation} : std::nullopt,
            page_ && page_->completed, surface_->failure() != nullptr);
    }

    void receive_foreground(const InputRecord& incoming, const n2::Frame& request) {
        const auto sample = context();
        if (sample.now.mono < 0 || incoming.arrived < 0 || incoming.arrived > sample.now.mono) {
            fail(Exit::clock);
            return;
        }
        const auto link_limit = link_->phase() == n2::Phase::active ? hard_mono_ : launch_.launch_until;
        const auto deadline = InitialCheckGate::reply_deadline(incoming.arrived, peer_.connected_at, link_limit, visible_until_);
        if (!deadline || !sample.peer.visible || sample.now.mono >= *deadline ||
            !queue_reply(link_->receive(incoming.wire, sample.peer, sample.now.mono, sample.now.unix_ms), request, *deadline)) {
            if (pipe_.revoke_requested()) stop();
            else fail(Exit::foreground);
        }
    }

    void defer_initial_check(const InputRecord& incoming) {
        if (pipe_.revoke_requested()) { stop(); return; }
        const auto sample = context();
        if (sample.now.mono < 0 || incoming.arrived < 0 || incoming.arrived > sample.now.mono) {
            fail(Exit::clock);
            return;
        }
        if (!sample.peer.visible || !link_->observe(sample.peer, sample.now.mono) ||
            !initial_check_.hold(incoming.wire, incoming.arrived, sample.now.mono, peer_.connected_at, launch_.launch_until, hello_nonce_)) {
            if (pipe_.revoke_requested()) stop();
            else fail(Exit::foreground);
        }
    }

    void process_pending_initial_check() {
        if (stopping_ || reply_ || !initial_check_.pending()) return;
        if (pipe_.revoke_requested()) { stop(); return; }
        const auto sample = context();
        if (sample.now.mono < 0 || sample.now.mono < initial_check_.current()->arrived) {
            fail(Exit::clock);
            return;
        }
        if (!sample.peer.visible) {
            fail(Exit::visibility);
            return;
        }
        if (!initial_check_.live(sample.now.mono) || !link_->observe(sample.peer, sample.now.mono)) {
            fail(sample.now.mono >= launch_.launch_until ? Exit::visibility : Exit::foreground);
            return;
        }
        auto pending = initial_check_.take_ready(sample.now.mono, browser_ready_for_visibility());
        if (!pending) return;
        const InputRecord incoming{std::move(pending->wire), pending->arrived};
        const auto request = n2::decode(incoming.wire);
        if (!request || request->kind != n2::Kind::check) {
            fail(Exit::foreground);
            return;
        }
        receive_foreground(incoming, *request);
    }

    void foreground(const InputRecord& incoming, const n2::Frame& request) {
        if (request.kind == n2::Kind::stop_ack) {
            const auto now = context();
            if (stop_ack_until_ && incoming.arrived < stop_ack_until_ && incoming.arrived <= now.now.mono) {
                stop_acknowledged_ = link_->accept_stop_ack(incoming.wire, now.peer, incoming.arrived);
                if (!stop_acknowledged_) fail(Exit::foreground);
                stop_ack_until_ = 0;
            }
            return;
        }
        if (stopping_) return;
        if (initial_check_.pending()) {
            if (pipe_.revoke_requested()) stop();
            else fail(Exit::foreground);
            return;
        }
        if (request.kind == n2::Kind::begin) { start_begin(incoming.wire, request); return; }
        if ((stage_ && !media_) || (request.kind != n2::Kind::hello && request.kind != n2::Kind::prepare && request.kind != n2::Kind::check)) {
            fail(Exit::foreground);
            return;
        }
        if (initial_check_.should_defer(link_->phase(), visible_until_, request, hello_nonce_, browser_ready_for_visibility())) {
            defer_initial_check(incoming);
            return;
        }
        receive_foreground(incoming, request);
    }

    void receipt(const WriteReceipt& result) {
        if (result.id == drained_id) { drain_written_ = true; return; }
        if (result.id == closed_id) { closed_written_ = true; return; }
        if (stopping_) return;
        if (!reply_ || reply_->id != result.id || !result.observed) { fail(Exit::pipe); return; }
        const auto reply = std::exchange(reply_, std::nullopt);
        const auto sample = context();
        if (!sample.peer.visible || sample.now.mono < result.completed.mono || sample.now.unix_ms < result.completed.unix_ms) {
            fail(Exit::visibility);
            return;
        }
        if (reply->kind == n2::Kind::begin) { post_begin(); return; }
        const auto checked = reply->kind == n2::Kind::check ? result.observed : std::nullopt;
        if (sample.now.mono >= reply->deadline || (checked && *checked >= reply->deadline) ||
            !link_->commit_reply(reply->nonce, sample.peer, sample.now.mono, checked)) { fail(Exit::foreground); return; }
        if (reply->kind == n2::Kind::hello) hello_nonce_ = reply->nonce;
        if (checked) visible_until_ = h2::checked_add(*checked, n2::visibility_ms).value_or(0);
        if (reply->kind == n2::Kind::prepare) {
            run_ = reply->nonce;
            pipe_.bind(launch_.attempt, run_);
        }
    }

    void maybe_prepare() {
        if (stopping_ || !ready_observed_ || !page_ || !visible_until_ || prepared_posted_) return;
        if (!ready_) {
            ready_ = gate_->receive("H2 READY", h2::page_uri, context());
            if (!ready_) { fail(Exit::bridge); return; }
        }
        if (!page_->completed || run_.empty()) return;
        const bool posted = surface_->post(h2::Kind::prepare, [this](auto trusted) {
            page_ = trusted;
            const auto sample = context();
            prepare_anchor_ = sample.now.mono;
            return gate_->begin_prepare_post(sample);
        });
        prepared_posted_ = gate_->finish_control_post(h2::Kind::prepare, posted, context());
        if (!prepared_posted_ && !stopping_) fail(Exit::bridge);
    }

    void start_begin(const std::string& wire, const n2::Frame& request) {
        const auto expiry = h2::wire_number(request.fields[5]);
        const auto sample = context();
        if (!stage_ || media_ || !expiry || *expiry <= sample.now.unix_ms || sample.now.unix_ms <= 0 ||
            *expiry - sample.now.unix_ms > n2::maximum_run_ms || request.nonce != stage_->begin ||
            request.fields[1] != launch_.attempt || request.fields[6] != launch_.viewer || request.fields[7] != launch_.socket ||
            gate_->phase() != h2::Phase::prepared) { fail(Exit::foreground); return; }
        hard_mono_ = h2::checked_add(sample.now.mono, *expiry - sample.now.unix_ms).value_or(0);
        media_ = std::make_unique<h2::MediaAdapter>(*gate_, launch_.attempt, run_, prepare_anchor_, *expiry, h2::MediaCallbacks{
            [this] { return context(); },
            [this](auto grant) { return forward_grant(grant); },
            [this] { return surface_->allocate_synthetic_buffer(); },
            [this](auto& buffer, const auto& authorize) { return surface_->post_synthetic_pixels(buffer, authorize); },
            [this](auto kind, const auto& authorize) { return control(kind, authorize); },
        });
        if (!hard_mono_ || !media_->update(stage_->update())) { fail(Exit::foreground); return; }
        const auto fresh = media_->authorize(context());
        const auto answer = gate_->stage_begin(wire, fresh);
        if (answer != n2::encode(n2::Kind::begun, request.nonce) ||
            !queue_reply(answer, request, fresh.authorization.grant_until)) fail(Exit::foreground);
    }

    void post_begin() {
        if (!media_ || stopping_ || pipe_.revoke_requested()) { stop(); return; }
        const bool posted = surface_->post(h2::Kind::begin, [this](auto trusted) {
            page_ = trusted;
            return gate_->start_begin_post(media_->authorize(context()));
        });
        const bool accepted = gate_->finish_control_post(h2::Kind::begin, posted, media_->authorize(context()));
        if (!accepted && !stopping_) fail(Exit::bridge);
    }

    std::string record(std::string_view kind) const { return "FTP3 " + std::string(kind) + " " + launch_.attempt + " " + run_; }

#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    UseCount input_use() const { return {gate_->input_count(), media_->moves(), media_->button_downs(), media_->button_ups(), gate_->held_input()}; }

    std::string fault_record(std::string_view kind) const {
        return record(kind) + " " + fault_->nonce + " " + std::string(fault_name(fault_->mode));
    }

    void start_fault(const FaultInstruction& command) {
        if (fault_ || !input_sent_ || !painted_ || reply_ || !media_ || media_->revoked() || probe_input_.empty() ||
            gate_->phase() != h2::Phase::running || !live_snapshot_ || !live_snapshot_->transport ||
            command.nonce == launch_.connection || (stage_ && command.nonce == stage_->begin)) { fail(Exit::foreground); return; }
        const auto sample = media_->authorize(context());
        const auto trace = surface_->fixture_trace();
        if (!sample.peer.visible || sample.now.mono >= sample.authorization.grant_until || !trace.posts || gate_->held_input()) {
            fail(Exit::foreground);
            return;
        }
        fault_.emplace(FaultTrial{command.mode, std::string(command.nonce), input_use(), trace.posted_frame,
            live_snapshot_->transport->grant_sequence});
        if (command.mode == FaultMode::panel) {
            const auto before = clock_sample();
            if (!before || !ShowWindow(panel_.window, SW_HIDE) || IsWindowVisible(panel_.window) || !private_desktop(panel_.desktop)) {
                fail(Exit::visibility);
                return;
            }
            fault_->cause = before->mono;
            fault_->posted = trace.posts;
            media_->poll();
        } else maybe_arm_browser_fault();
    }

    void maybe_arm_browser_fault() {
        if (!fault_ || !browser_fault(fault_->mode) || fault_->browser_armed || stopping_) return;
        const auto trace = surface_->fixture_trace();
        if (trace.posted_frame != media_->last_released_frame()) return;
        const auto sample = media_->authorize(context());
        if (sample.now.mono >= sample.authorization.grant_until) { fail(Exit::bridge); return; }
        fault_->arm_frame = trace.posted_frame;
        fault_->browser_armed = surface_->arm_fixture_fault(run_, fault_->nonce, fault_name(fault_->mode));
        if (!fault_->browser_armed) fail(Exit::bridge);
    }

    void observe_narrow_grant(const Snapshot& snapshot) {
        if (!fault_ || fault_->mode != FaultMode::expiry || fault_->narrow || !snapshot.transport ||
            snapshot.transport->grant_sequence <= fault_->arm_grant) return;
        const auto cutoff = snapshot.transport->until;
        const auto sample = media_->authorize(context());
        if (cutoff.unix_ms <= snapshot.observed.unix_ms || cutoff.unix_ms - snapshot.observed.unix_ms > narrow_ms) return;
        if (!sample.peer.visible || sample.now.mono >= sample.authorization.grant_until || sample.now.mono >= cutoff.mono ||
            sample.now.unix_ms >= cutoff.unix_ms || sample.authorization.grant_until > cutoff.mono ||
            cutoff.mono >= std::min({snapshot.native, snapshot.poll, snapshot.offer, snapshot.hard, snapshot.visible, visible_until_})) {
            fail(Exit::foreground);
            return;
        }
        fault_->narrow = snapshot;
    }

    void observe_expiry() {
        if (!fault_ || fault_->mode != FaultMode::expiry || !fault_->narrow || fault_->cause || stopping_) return;
        const auto& snapshot = *fault_->narrow;
        auto sample = context(true);
        const auto cutoff = snapshot.transport->until;
        if (!sample.peer.visible || sample.now.mono < snapshot.observed.mono || sample.now.unix_ms < snapshot.observed.unix_ms) return;
        const auto projected_wall = h2::checked_add(snapshot.observed.unix_ms, sample.now.mono - snapshot.observed.mono);
        const auto projected_end = h2::checked_add(snapshot.observed.mono, cutoff.unix_ms - snapshot.observed.unix_ms);
        if (!projected_wall || !projected_end || (sample.now.mono < cutoff.mono &&
            std::max(*projected_wall, sample.now.unix_ms) < cutoff.unix_ms)) return;
        // Verify the committed transport cutoff independently of the owner's urgent signal.
        if (media_->authorize(sample).authorization.grant_until > sample.now.mono) { fail(Exit::clock); return; }
        fault_->cause = std::min(cutoff.mono, *projected_end);
        if (sample.now.unix_ms >= cutoff.unix_ms && sample.now.unix_ms - cutoff.unix_ms <= sample.now.mono) {
            fault_->cause = std::min(fault_->cause, sample.now.mono - (sample.now.unix_ms - cutoff.unix_ms));
        }
        fault_->posted = surface_->fixture_trace().posts;
        media_->poll();
    }

    bool fault_stable() const {
        return fault_ && media_->revoked() && surface_->fixture_trace().posts == fault_->posted && input_use() == fault_->input;
    }

    bool challenge_revocation() {
        if (!fault_stable() || !live_snapshot_ || !live_snapshot_->transport) return false;
        const auto sample = media_->authorize(context());
        const auto frame = h2::checked_add(surface_->fixture_trace().posted_frame, 1);
        if (!frame || sample.authorization.grant_until > sample.now.mono) return false;
        const auto grant = std::to_string(live_snapshot_->transport->grant_sequence) + " ";
        const auto wire = h2::encode(h2::Kind::frame, h2::Sender::web, run_, grant + std::to_string(*frame));
        const auto replay = h2::decode(probe_input_, h2::Sender::web);
        if (wire.empty() || !replay || replay->kind != h2::Kind::input || replay->run != run_) return false;
        const auto offset = static_cast<std::size_t>(replay->fields[1].data() - probe_input_.data());
        const auto current_input = h2::encode(h2::Kind::input, h2::Sender::web, run_, grant + probe_input_.substr(offset));
        if (current_input.empty()) return false;
        const bool frame_used = media_->receive(wire, h2::page_uri);
        const bool input_used = media_->receive(probe_input_, h2::page_uri);
        const bool current_input_used = media_->receive(current_input, h2::page_uri);
        return !frame_used && !input_used && !current_input_used && fault_stable();
    }

    void report_fault_latch() {
        if (!fault_ || !fault_->cause || fault_->revoked || !media_ || !media_->revoked() ||
            (gate_->phase() != h2::Phase::stopping && gate_->phase() != h2::Phase::ended)) return;
        fault_->revoked = time();
        if (fault_->revoked < fault_->cause || fault_->revoked - fault_->cause > fault_latency || !challenge_revocation()) {
            if (reason_ == Exit::success) reason_ = Exit::bridge;
            return;
        }
        const auto until = h2::checked_add(fault_->revoked, h2::drain_ms);
        fault_->checked_latch = until && pipe_.send(fault_record("REVOKED") + " " + std::to_string(fault_->cause) + " " +
            std::to_string(fault_->revoked) + "\n", *until, true);
        if (!fault_->checked_latch && reason_ == Exit::success) reason_ = Exit::pipe;
    }

    void browser_fault_message(std::string_view wire) {
        const auto message = fault_message(wire);
        if (!message || !fault_ || !fault_->browser_armed || message->mode != fault_->mode || message->run != run_ || message->nonce != fault_->nonce ||
            fault_->settled) { fail(Exit::bridge); return; }
        const auto trace = surface_->fixture_trace();
        const bool release = fault_->mode == FaultMode::release;
        const auto now = time();
        if (!message->settled) {
            const auto sample = media_->authorize(context());
            if (stopping_ || fault_->frame || message->frame <= fault_->arm_frame || message->frame != trace.posted_frame ||
                (release && trace.closed_frame == message->frame) ||
                (!release && media_->last_released_frame() != message->frame) || input_use() != fault_->input ||
                !sample.peer.visible || media_->revoked() || sample.now.mono >= sample.authorization.grant_until) { fail(Exit::bridge); return; }
            fault_->frame = message->frame;
            fault_->closes_at_hold = trace.closes;
            fault_->cause = sample.now.mono;
            fault_->posted = trace.posts;
            stop();
        } else {
            if (!fault_->checked_latch || !fault_->drain_valid || now < fault_->drain || now - fault_->drain < h2::drain_ms ||
                message->frame != fault_->frame || media_->drain_confirmed() || gate_->end() != h2::End::unconfirmed ||
                (release && (!fault_->release || trace.closes != fault_->closes_at_hold + 1 ||
                    trace.closed_frame != message->frame || fault_->drained_post)) ||
                (!release && (!fault_->drained_timely || trace.closes != fault_->closes_at_hold)) ||
                !challenge_revocation()) { fail(Exit::bridge); return; }
            fault_->settled = true;
        }
    }

    void fault_cleanup(const h2::Message& message, bool accepted, const TunnelWebSurface::FixtureTrace& before) {
        if (!fault_ || !fault_->checked_latch) return;
        if (message.kind == h2::Kind::drain) {
            if (!accepted || !fault_->drain || fault_->drain_valid) fail(Exit::bridge);
            else fault_->drain_valid = true;
        }
        if (browser_fault(fault_->mode) && message.kind == h2::Kind::ended && time() < stop_deadline_) fail(Exit::bridge);
        if (fault_->mode == FaultMode::release && fault_->frame && message.kind == h2::Kind::released &&
            message.numbers[0] == fault_->frame) {
            const auto now = time();
            if (!accepted || fault_->release || !fault_->drain_valid || now < fault_->drain || now - fault_->drain < h2::drain_ms ||
                fault_->drained_post || before.closes != fault_->closes_at_hold || before.closed_frame == fault_->frame) {
                fail(Exit::bridge);
            } else fault_->release = now;
        }
    }

    bool awaiting_late_fault() const {
        if (!fault_ || !browser_fault(fault_->mode) || reason_ != Exit::success || !fault_->checked_latch || fault_->settled) return false;
        const auto until = h2::checked_add(fault_->revoked, late_limit);
        return until && time() < *until;
    }

    bool fault_complete(bool positive) const {
        if (!fault_->checked_latch || !fault_stable() || !fault_->drain_valid || surface_->failure() ||
            pipe_.input_state() != InputState::open || pipe_.write_failed()) return false;
        if (browser_fault(fault_->mode)) return fault_->settled && !positive && gate_->end() == h2::End::unconfirmed;
        return positive && gate_->end() == h2::End::confirmed;
    }
#endif

    bool forward_grant(const h2::GrantNotice& grant) {
        const auto sample = context();
        if (!media_ || stopping_ || grant.run != run_) return false;
        const auto authorized = media_->authorize(sample);
        const auto line = record("GRANT") + " " + std::to_string(grant.sequence) + " " + std::to_string(grant.elapsed) +
            " " + std::to_string(grant.until_unix) + " " + std::to_string(grant.ttl) + "\n";
        return pipe_.send(line, authorized.authorization.grant_until, false);
    }

    bool matching(const Snapshot& snapshot) const { return snapshot.attempt == launch_.attempt && snapshot.run == run_ && !run_.empty(); }

    void from_pipe(const InputRecord& input) {
        const auto& wire = input.wire;
        if (const auto request = n2::decode(wire)) { foreground(input, *request); return; }
        if (stopping_) return;
        if (const auto command = instruction(wire, launch_.attempt, run_)) {
            switch (command->kind) {
                case Instruction::paint:
                    if (!media_ || paint_requested_) fail(Exit::bridge);
                    else paint_requested_ = true;
                    break;
                case Instruction::host_stop:
                    fail(Exit::foreground);
                    break;
                case Instruction::revoke: owner_revoke_ = true; stop(); break;
                case Instruction::fault:
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
                    start_fault(*command->fault);
#else
                    fail(Exit::pipe);
#endif
                    break;
            }
        } else if (const auto stage = parse_snapshot<false>(wire)) {
            if (stage_ || !matching(*stage) || gate_->phase() != h2::Phase::prepared || time() >= stage->stage_limit()) fail(Exit::foreground);
            else stage_ = stage;
        } else if (const auto active = parse_snapshot<true>(wire)) {
            if (!stage_ || !media_ || !matching(*active) || active->begin != stage_->begin || active->join != stage_->join ||
                (!activated_ && active->transport)) fail(Exit::foreground);
            else if (media_->update(active->update())) {
                activated_ = true;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
                live_snapshot_ = *active;
                observe_narrow_grant(*active);
#endif
            }
            else stop();
        } else fail(Exit::pipe);
    }

    void web_cleanup(std::string_view wire) {
        const auto message = h2::decode(wire, h2::Sender::web);
        if (!message || run_.empty() || message->run != run_) return;
        const bool terminal = message->kind == h2::Kind::ended || (message->kind == h2::Kind::drain &&
            message->fields[0] != run_ && message->fields[0] != launch_.attempt);
        if (terminal) mark_stopping();
        if (media_) {
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
            if (fault_ && fault_->checked_latch && message->kind == h2::Kind::drain && !fault_->drain) fault_->drain = time();
            const auto before = surface_->fixture_trace();
#endif
            const bool accepted = media_->receive(wire, h2::page_uri);
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
            fault_cleanup(*message, accepted, before);
#else
            (void)accepted;
#endif
            if (media_->revoked()) { mark_stopping(); native_stop(); }
        } else {
            if (gate_->receive(wire, h2::page_uri, context()) && message->kind == h2::Kind::drain) fallback_drain_ = true;
            if (terminal) native_stop();
        }
    }

    bool web_messages() {
        // Drain authenticated messages already delivered to this STA before taking
        // the next pipe record, particularly the external viewer PAINT observation.
        for (unsigned count = 0; count < 32; ++count) {
            const auto wire = surface_->take_message();
            if (!wire) return true;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
            if (wire->starts_with("F3 ")) { browser_fault_message(*wire); continue; }
#endif
            if (stopping_) continue;
            const auto message = h2::decode(*wire, h2::Sender::web);
            if (!message) { fail(Exit::bridge); return false; }
            if (message->kind == h2::Kind::ready) {
                if (ready_observed_) { fail(Exit::bridge); return false; }
                ready_observed_ = true;
            } else if (message->kind == h2::Kind::prepared) {
                if (!gate_->receive(*wire, h2::page_uri, context())) { fail(Exit::bridge); return false; }
            } else if (media_) {
                if (message->kind == h2::Kind::input && !painted_) continue;
                if (message->input && message->input->type != PacketType::move &&
                    (message->input->type != PacketType::button || message->input->first != 0)) { fail(Exit::bridge); return false; }
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
                const auto input_before = gate_->input_count();
#endif
                if (!media_->receive(*wire, h2::page_uri) && media_->revoked()) stop();
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
                if (message->kind == h2::Kind::input && gate_->input_count() > input_before) probe_input_ = *wire;
#endif
            } else { fail(Exit::bridge); return false; }
        }
        return false;
    }

    void observations() {
        if (stopping_ || !media_) return;
        const auto live = media_->authorize(context());
        if (paint_requested_ && !painted_ && media_->acknowledge_paint(run_)) {
            painted_ = true;
            if (!pipe_.send(record("PAINTED") + "\n", live.authorization.grant_until, false)) fail(Exit::pipe);
        }
        if (!painted_ || stopping_) return;
        const auto click = click_observation();
        if (click == ClickState::invalid) { fail(Exit::bridge); return; }
        if (!input_sent_ && click == ClickState::complete) {
            input_sent_ = true;
            if (!pipe_.send(record("INPUT") + "\n", live.authorization.grant_until, false)) fail(Exit::pipe);
        }
    }

    ClickState click_observation() const {
        return media_ ? click_state(media_->moves(), media_->button_downs(), media_->button_ups(), gate_->held_input(), input_sent_)
            : ClickState::pending;
    }

    void fallback_cleanup() {
        if (media_ || !fallback_drain_ || fallback_drained_ || !surface_) return;
        bool staged = false;
        const bool posted = control(h2::Kind::drained, [&] {
            auto wire = gate_->begin_drained_post(context());
            staged = !wire.empty();
            return wire;
        });
        if (staged) fallback_drained_ = gate_->finish_drained_post(posted, context());
    }

    void step() {
        urgent();
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        observe_expiry();
#endif
        while (const auto written = pipe_.receipt()) receipt(*written);
        const auto fresh = surface_->current();
        if (!stopping_ && (surface_->failure() || (page_ && !fresh) ||
            (fresh && fresh->generation != generation) ||
            (page_ && page_->completed && fresh && !fresh->completed))) fail(Exit::browser);
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        if (fault_ && browser_fault(fault_->mode) && stopping_ && (surface_->failure() || !fresh)) fail(Exit::browser);
#endif
        page_ = fresh;
        for (unsigned count = 0; count < 16 && web_messages() && (!reply_ || stopping_); ++count) {
            process_pending_initial_check();
            if (reply_ || stopping_) break;
            const auto wire = pipe_.read();
            if (!wire) break;
            from_pipe(*wire);
        }
        process_pending_initial_check();
        maybe_prepare();
        if (media_) {
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
            observe_expiry();
            maybe_arm_browser_fault();
#endif
            media_->poll();
            if (media_->revoked() && !stopping_) stop();
        } else if ((page_ && visible_until_) || stopping_) {
            gate_->poll(context());
            if (gate_->phase() == h2::Phase::stopping && !stopping_) stop();
        }
        const auto now = time();
        if (now == std::numeric_limits<Time>::max()) fail(Exit::clock);
        if (!stopping_ && (!panel_.visible() || (!media_ && now >= launch_.launch_until) ||
            (stage_ && !activated_ && now >= stage_->stage_limit()))) fail(Exit::visibility);
        if (stopping_) fallback_cleanup();
        else observations();
    }

    void read_cleanup() {
        while (const auto written = pipe_.receipt()) receipt(*written);
        for (unsigned count = 0; count < 32; ++count) {
            const auto input = pipe_.read();
            if (!input) break;
            if (const auto raw = n2::decode(input->wire)) foreground(*input, *raw);
        }
    }

    Exit finish() {
        const bool report = !run_.empty() && (stage_ || owner_revoke_);
        const auto click = click_observation();
        if (click == ClickState::invalid && reason_ == Exit::success) reason_ = Exit::bridge;
        const bool positive = !interrupted_ && pipe_.input_state() == InputState::open && reason_ == Exit::success &&
            click == ClickState::complete && input_sent_ && media_ && media_->drain_confirmed();
        const auto limit = h2::checked_add(time(), close_ms).value_or(0);
        if (report && positive && !pipe_.send(record("DRAINED") + " 1\n", limit, true, drained_id)) reason_ = Exit::pipe;
        const bool closed = surface_->shutdown();
        if (closed && media_) media_->after_browser_exit();
        if (!closed) return Exit::cleanup;
        if (!report) return reason_ == Exit::success ? Exit::startup : reason_;
        if (!positive && !pipe_.send(record("DRAINED") + " 0\n", limit, true, drained_id)) return Exit::pipe;
        const auto wake = pipe_.wake();
        read_cleanup();
        // The host-stop fixture requires the peer's independently produced ACK.
        // Browser revocation and DRAINED have already completed before this wait.
        while (host_stop_ && stop_ack_until_ && time() < stop_ack_until_ && pipe_.input_state() == InputState::open &&
            !pipe_.write_failed()) {
            read_cleanup();
            if (!stop_ack_until_ || WaitForSingleObject(wake, 10) == WAIT_FAILED) break;
        }
        if (host_stop_ && (!button_echoed_ || !stop_acknowledged_) && reason_ == Exit::success) reason_ = Exit::foreground;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
        if (fault_ && reason_ == Exit::success) {
            if (!fault_complete(positive)) reason_ = Exit::bridge;
            else if (!pipe_.send(fault_record("CHECKED") + "\n", limit, true)) return Exit::pipe;
        }
#endif
        if (!pipe_.send(record("CLOSED") + "\n", limit, true, closed_id)) return Exit::pipe;
        while (time() < limit && !pipe_.write_failed()) {
            read_cleanup();
            if (drain_written_ && closed_written_ && (!stop_ack_until_ || time() >= stop_ack_until_ || pipe_.input_state() != InputState::open))
                return reason_;
            if (WaitForSingleObject(wake, 10) == WAIT_FAILED) break;
        }
        return Exit::pipe;
    }

    ChildPipe& pipe_;
    const Startup launch_;
    PanelObservation panel_;
    std::optional<PanelPage> page_;
    std::unique_ptr<TunnelWebSurface> surface_;
    n2::Peer peer_{};
    std::unique_ptr<n2::Host> link_;
    std::unique_ptr<h2::Gate> gate_;
    std::unique_ptr<h2::MediaAdapter> media_;
    std::optional<Reply> reply_;
    InitialCheckGate initial_check_;
    std::optional<Snapshot> stage_;
    std::string run_, hello_nonce_, button_nonce_;
    Time visible_until_ = 0, prepare_anchor_ = 0, hard_mono_ = 0, stop_deadline_ = 0, stop_ack_until_ = 0;
    unsigned sequence_ = closed_id;
    Exit reason_ = Exit::success;
    bool ready_observed_ = false, ready_ = false, prepared_posted_ = false, activated_ = false;
    bool stopping_ = false, stop_tried_ = false, stop_dispatching_ = false, interrupted_ = false, owner_revoke_ = false;
    bool host_stop_ = false, button_echoed_ = false, stop_acknowledged_ = false;
    bool paint_requested_ = false, painted_ = false, input_sent_ = false;
    bool fallback_stop_ = false, fallback_drain_ = false, fallback_drained_ = false;
    bool drain_written_ = false, closed_written_ = false;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    std::optional<Snapshot> live_snapshot_;
    std::optional<FaultTrial> fault_;
    std::string probe_input_;
#endif
};

Exit run() {
    BOOL in_job = FALSE;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    DWORD session = 0;
    const auto pid = GetCurrentProcessId();
    if (!IsProcessInJob(GetCurrentProcess(), nullptr, &in_job) || !in_job ||
        !QueryInformationJobObject(nullptr, JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) ||
        (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0 ||
        !ProcessIdToSessionId(pid, &session) || !session) return Exit::isolation;
    ChildPipe pipe;
    if (!pipe.start()) return Exit::pipe;
    const auto first = clock_sample();
    if (!first) return Exit::clock;
    const auto limit = h2::checked_add(first->mono, n2::startup_ms).value_or(0);
    std::optional<Startup> setup;
    for (auto now = clock_sample(); now && now->mono < limit; now = clock_sample()) {
        if (const auto wire = pipe.read()) { setup = parse_startup(wire->wire); break; }
        if (pipe.input_state() != InputState::open || pipe.write_failed() || WaitForSingleObject(pipe.wake(), 25) == WAIT_FAILED) break;
    }
    if (!setup || setup->pid != pid || setup->session != session || !private_desktop(setup->desktop)) return Exit::startup;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return Exit::browser;
    const auto result = [&] { Child child(pipe, std::move(*setup)); return child.run(); }();
    CoUninitialize();
    return result;
}

} // namespace
} // namespace frontera::tunnel_integrated

int wmain(int argc, wchar_t**) try {
    using namespace frontera::tunnel_integrated;
    return static_cast<int>(argc == 1 ? run() : Exit::isolation);
} catch (...) {
    return static_cast<int>(frontera::tunnel_integrated::Exit::internal);
}
