#include "tunnel_panel_smoke.hpp"
#include "tunnel_web_surface.hpp"

#include <cstdio>
#include <utility>

namespace frontera::tunnel_smoke {
namespace {

using namespace tunnel_web;
using Phase = tunnel_web::Phase;
constexpr auto panel_class = L"Frontera.TunnelSyntheticSmoke";
constexpr auto stop_id = 301;
constexpr auto generation = 1u;
constexpr auto boot_ms = 12'000;
constexpr auto preparation_expiry_ms = 1'500;
constexpr auto handshake_ms = 5'000;
constexpr std::string_view idle_socket = "wss://127.0.0.1:18443";

Clocks clocks() {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    const ULARGE_INTEGER filetime{time.dwLowDateTime, time.dwHighDateTime};
    return {static_cast<Time>(GetTickCount64()), static_cast<Time>(filetime.QuadPart / 10'000) - 11'644'473'600'000};
}

std::string nonce() {
    const auto text = unique_name(L"");
    std::string result;
    for (auto character : text) {
        if (character == L'-') continue;
        if (character >= L'A' && character <= L'F') character += L'a' - L'A';
        result.push_back(static_cast<char>(character));
    }
    return result;
}

bool named_desktop(HDESK desktop, std::wstring_view expected, bool matches) {
    wchar_t actual[80]{};
    return desktop && GetUserObjectInformationW(desktop, UOI_NAME, actual, sizeof(actual), nullptr) &&
        ((std::wstring_view(actual) == expected) == matches);
}

class Fixture {
public:
    Fixture(Scenario scenario, std::wstring_view desktop, std::optional<WebSocketFixture> handshake)
        : scenario_(scenario), desktop_(desktop), attempt_(nonce()), handshake_(std::move(handshake)),
          socket_(handshake_ ? std::string_view(handshake_->socket) : idle_socket) {}

    ~Fixture() {
        surface_.reset();
        if (window_) DestroyWindow(window_);
    }

    bool run() {
        if (!open_window() || !bind_foreground()) {
            std::fputs("Could not establish the isolated native panel and foreground fixture.\n", stderr);
            return false;
        }
        surface_ = std::make_unique<TunnelWebSurface>(viewport_, generation, std::string(socket_),
            handshake_ ? std::optional(handshake_->spki) : std::nullopt);
        if (!surface_->start()) {
            fail(surface_->failure());
        } else if (scenario_ == Scenario::startup_stop) {
            press_stop();
        }
        while (!failure_ && !finished_ && clocks().mono < until_) {
            if (MsgWaitForMultipleObjectsEx(0, nullptr, 20, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_FAILED) {
                fail("native message wait");
                break;
            }
            MSG message{};
            for (unsigned count = 0; count < 32 && PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE); ++count) {
                DispatchMessageW(&message);
            }
            step();
        }
        if (!finished_) fail("qualification deadline");
        if (gate_->phase() != Phase::ended) stop();
        const bool removed = surface_->shutdown();
        if (failure_) std::fprintf(stderr, "Tunnel smoke failed at %s.\n", failure_);
        if (removed) std::puts("Private profile cleanup verified.");
        return !failure_ && removed && finished_;
    }

private:
    static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
        if (message == WM_NCCREATE) {
            const auto creation = reinterpret_cast<const CREATESTRUCTW*>(lparam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
        }
        const auto self = reinterpret_cast<Fixture*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (self && ((message == WM_COMMAND && LOWORD(wparam) == stop_id && HIWORD(wparam) == BN_CLICKED &&
                reinterpret_cast<HWND>(lparam) == self->stop_button_) || message == WM_CLOSE)) {
            self->stop();
            return 0;
        }
        return DefWindowProcW(window, message, wparam, lparam);
    }

    bool open_window() {
        if (!on_private_desktop(desktop_)) return false;
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSW type{};
        type.lpfnWndProc = window_proc;
        type.hInstance = instance;
        type.lpszClassName = panel_class;
        type.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
        if (!RegisterClassW(&type)) return false;
        window_ = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, panel_class, L"Frontera synthetic tunnel smoke",
            WS_CAPTION | WS_SYSMENU | WS_POPUP, 0, 0, 430, 240, nullptr, nullptr, instance, this);
        if (!window_) return false;
        stop_button_ = CreateWindowExW(0, L"BUTTON", L"Stop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            12, 12, 110, 30, window_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(stop_id)), instance, nullptr);
        viewport_ = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"STATIC", nullptr, WS_CHILD | WS_VISIBLE,
            12, 52, 394, 146, window_, nullptr, instance, nullptr);
        if (!stop_button_ || !viewport_) return false;
        ShowWindow(window_, SW_SHOWNOACTIVATE);
        return visible();
    }

    bool visible() const {
        RECT window{}, button{}, viewport{};
        return on_private_desktop(desktop_) && IsWindowVisible(window_) && !IsIconic(window_) &&
            IsWindowVisible(stop_button_) && IsWindowEnabled(stop_button_) && GetAncestor(stop_button_, GA_PARENT) == window_ &&
            GetWindowRect(window_, &window) && GetWindowRect(stop_button_, &button) && GetWindowRect(viewport_, &viewport) &&
            button.left >= window.left && button.right <= window.right && button.top >= window.top &&
            button.bottom <= viewport.top && button.bottom > button.top && button.right > button.left;
    }

    bool bind_foreground() {
        const auto now = clocks();
        DWORD session = 0;
        const auto process = GetCurrentProcessId();
        if (now.mono < 3 || !ProcessIdToSessionId(process, &session) || !session || !visible()) return false;
        boot_until_ = until_ = now.mono + boot_ms;
        poll_until_ = until_;
        offer_until_ = until_ + drain_ms;
        grant_until_ = now.mono + 30'000;
        // Explicit in-process N2a peer for this synthetic desktop. The timestamps
        // represent this launch and binding, with no service or endpoint attached.
        peer_ = {nonce(), process, session, session, now.mono - 2, now.mono - 1, true, true, true, true};
        foreground::Launch launch(attempt_, process, session, now.mono - 3, offer_until_);
        link_ = foreground::Host::bind(launch, peer_, now.mono);
        if (!link_) return false;
        gate_ = std::make_unique<Gate>(*link_, attempt_, generation, socket_);
        return exchange(foreground::Kind::hello, foreground::Kind::hello_ack, nonce()) && refresh_visibility();
    }

    Context context() {
        const bool visible_now = visible();
        peer_.visible = peer_.stop_visible = visible_now;
        const auto now = clocks();
        return {now, peer_, {attempt_, grant_until_, poll_until_, offer_until_, visible_now ? visible_until_ : now.mono},
            page_ ? page_->generation : 0, page_ ? page_uri : std::string_view{}, page_ && page_->completed};
    }

    bool exchange(foreground::Kind kind, foreground::Kind answer, const std::string& request_nonce) {
        const auto incoming = context();
        const auto request = foreground::encode(kind, request_nonce);
        const auto wire = link_->receive(request, incoming.peer, incoming.now.mono, incoming.now.unix_ms);
        const auto reply = foreground::decode(wire);
        if (!reply || reply->kind != answer || reply->nonce != request_nonce) return false;
        // Check the real isolated panel after receipt and emulate writing the N2a reply
        // synchronously in this synthetic process. A cached visibility pulse is never reused.
        const auto written = context();
        const auto observed = kind == foreground::Kind::check ? std::optional(written.now.mono) : std::nullopt;
        if (!link_->commit_reply(request_nonce, written.peer, written.now.mono, observed)) return false;
        if (observed) visible_until_ = *observed + foreground::visibility_ms;
        return true;
    }

    bool refresh_visibility() {
        auto reply = foreground::Kind::visible;
        if (link_->phase() == foreground::Phase::preparing) reply = foreground::Kind::pending;
        if (link_->phase() == foreground::Phase::prepared) reply = foreground::Kind::prepared;
        return exchange(foreground::Kind::check, reply, nonce());
    }

    void fail(const char* stage) { if (!failure_) failure_ = stage ? stage : "unexpected fixture state"; }

    void press_stop() {
        // Invoke this window's button handler directly. No input is injected or sent to another desktop.
        SendMessageW(window_, WM_COMMAND, MAKEWPARAM(stop_id, BN_CLICKED), reinterpret_cast<LPARAM>(stop_button_));
    }

    void stop() {
        if (!gate_ || stopping_) return;
        stopping_ = true;
        stop_phase_ = gate_->phase();
        const auto now = context();
        stop_wire_ = gate_->stop(now);
        link_->close();
        until_ = now.now.mono + drain_ms + 1'000;
    }

    void prepare() {
        if (!exchange(foreground::Kind::prepare, foreground::Kind::prepare_ack, nonce())) {
            fail("N2a PREPARE_ACK");
            return;
        }
        const bool delivered = surface_->post(Kind::prepare, [this](auto trusted) {
            page_ = trusted;
            return gate_->begin_prepare_post(context());
        });
        const bool accepted = gate_->finish_control_post(Kind::prepare, delivered, context());
        if (!delivered || (!accepted && !stopping_)) {
            fail("native PREPARE post");
            return;
        }
        prepared_posted_ = true;
        if (scenario_ == Scenario::preparing_stop) press_stop();
        if (scenario_ == Scenario::preparation_expiry) poll_until_ = clocks().mono + preparation_expiry_ms;
    }

    void begin_handshake() {
        const auto request = nonce();
        const auto now = context();
        const auto tail = "HOST " + attempt_ + " " + handshake_->sid + " " + handshake_->binding + " " +
            handshake_->authority + " " + std::to_string(now.now.unix_ms + 30'000) + " " + handshake_->viewer +
            " " + handshake_->socket + " " + handshake_->control + " " + handshake_->media;
        const auto reply = gate_->stage_begin(foreground::encode(foreground::Kind::begin, request, tail), now);
        if (reply != foreground::encode(foreground::Kind::begun, request) || reply.empty()) {
            fail("N2a synthetic BEGUN");
            return;
        }
        // The peer is in this process. The matching reply above is its completed write.
        const bool delivered = surface_->post(Kind::begin, [this](auto trusted) {
            page_ = trusted;
            return gate_->start_begin_post(context());
        });
        if (!gate_->finish_control_post(Kind::begin, delivered, context()) || link_->phase() != foreground::Phase::active) {
            fail("native synthetic BEGIN post");
            return;
        }
        began_ = true;
        handshake_until_ = std::min(boot_until_, now.now.mono + handshake_ms);
        std::puts("Synthetic BEGIN delivered.");
    }

    void receive(const std::string& wire) {
        const auto message = decode(wire, Sender::web);
        if (!message) return;
        const auto kind = message->kind;
        if (kind == Kind::prepared && scenario_ == Scenario::preparation_expiry && !stopping_) {
            // Model an unresponsive preparation consumer while the real renderer and native
            // Stop channel remain live. The reply is never released into the foreground gate.
            preparation_held_ = true;
            return;
        }
        if (kind == Kind::prepared && stopping_) return;
        const bool allowed_end = handshake_ && began_ && kind == Kind::ended && drain_completed_ && message->numbers[0] == 0;
        if ((kind != Kind::ready && kind != Kind::prepared && kind != Kind::drain && !allowed_end) ||
            !gate_->receive(wire, page_uri, context())) {
            fail("unexpected or invalid H2 bridge message");
            return;
        }
        if (kind == Kind::ready) web_ready_ = true;
        if (kind == Kind::prepared) {
            if (!refresh_visibility()) {
                fail("N2a PREPARED with canonical public keys");
                return;
            }
            verified_prepared_ = true;
            if (handshake_) begin_handshake();
            else press_stop();
        }
        if (kind == Kind::drain) {
            drain_requested_ = true;
            if (handshake_ && !stopping_) press_stop();
        }
        if (allowed_end) unconfirmed_ended_ = true;
    }

    void step() {
        if (surface_->failure()) {
            fail(surface_->failure());
            return;
        }
        // Enforce deadlines before contacting the renderer. Only the fresh source check
        // below can admit new bridge messages, PREPARE, or actual cleanup posts.
        if (page_ || stopping_) gate_->poll(context());
        if (gate_->phase() == Phase::stopping && !stopping_) {
            expired_ = scenario_ == Scenario::preparation_expiry && prepared_posted_ &&
                clocks().mono >= poll_until_ && clocks().mono < boot_until_;
            stop();
        }
        if (gate_->phase() == Phase::ended) {
            verify_result();
            return;
        }
        const auto actual = surface_->current();
        if (page_ && !actual) {
            fail("lost trusted WebView2 page");
            return;
        }
        page_ = actual;
        if (!stopping_ && clocks().mono + 1'500 >= visible_until_ && !refresh_visibility()) {
            fail("N2a live visibility check");
            return;
        }
        if (!page_) return;
        for (unsigned count = 0; count < 16 && !failure_; ++count) {
            const auto wire = surface_->take_message();
            if (!wire) break;
            receive(*wire);
            // DRAIN and ENDED can be queued together when a test socket closes.
            if (handshake_ && drain_requested_ && !drain_completed_) break;
        }
        if (!stopping_ && web_ready_ && page_->completed && !prepared_posted_) {
            if (scenario_ == Scenario::idle_stop) press_stop();
            else prepare();
        }
        if (began_ && !stopping_ && clocks().mono >= handshake_until_) press_stop();
        if (!stop_wire_.empty()) {
            const auto wire = std::exchange(stop_wire_, {});
            const bool delivered = surface_->post(Kind::stop, [&](auto trusted) {
                page_ = trusted;
                return wire;
            });
            if (!gate_->finish_stop_post(delivered, context())) fail("unable to deliver H2 STOP");
        }
        if (drain_requested_ && !drain_completed_) {
            bool staged = false;
            const bool delivered = surface_->post(Kind::drained, [&](auto trusted) {
                page_ = trusted;
                auto wire = gate_->begin_drained_post(context());
                staged = !wire.empty();
                return wire;
            });
            if (staged) drain_completed_ = gate_->finish_drained_post(delivered, context());
        }
    }

    void verify_result() {
        const bool stopped = stopping_ && gate_->end() == End::unconfirmed && !gate_->held_input() &&
            gate_->input_count() == 0 && link_->phase() == foreground::Phase::stopped;
        bool correct = false;
        switch (scenario_) {
            case Scenario::startup_stop:
                correct = !page_ && !web_ready_ && !prepared_posted_ && stop_phase_ == Phase::waiting;
                break;
            case Scenario::idle_stop:
                correct = page_ && page_->completed && web_ready_ && !prepared_posted_ && stop_phase_ == Phase::waiting;
                break;
            case Scenario::preparing_stop:
                correct = prepared_posted_ && !verified_prepared_ && drain_completed_ && stop_phase_ == Phase::preparing;
                break;
            case Scenario::prepared_stop:
                correct = prepared_posted_ && verified_prepared_ && drain_completed_ && stop_phase_ == Phase::prepared;
                break;
            case Scenario::preparation_expiry:
                correct = prepared_posted_ && preparation_held_ && expired_ && !verified_prepared_ && drain_completed_;
                break;
            case Scenario::websocket_handshake:
                correct = prepared_posted_ && verified_prepared_ && began_ && drain_completed_ && unconfirmed_ended_;
                break;
            case Scenario::watchdog: break;
        }
        if (stopped && correct) {
            std::printf("Native Stop and cleanup state verified (READY=%u PREPARE=%u PREPARED=%u DRAINED=%u expired=%u).\n",
                unsigned(web_ready_), unsigned(prepared_posted_), unsigned(verified_prepared_), unsigned(drain_completed_), unsigned(expired_));
            if (handshake_) std::puts("Unconfirmed Stop with zero grant, frame and input accepted.");
            finished_ = true;
        } else {
            fail("expected Stop and drain state");
        }
    }

    const Scenario scenario_;
    const std::wstring_view desktop_;
    const std::string attempt_;
    const std::optional<WebSocketFixture> handshake_;
    const std::string_view socket_;
    HWND window_ = nullptr, stop_button_ = nullptr, viewport_ = nullptr;
    const char* failure_ = nullptr;
    Time boot_until_ = 0, until_ = 0, visible_until_ = 0, poll_until_ = 0, offer_until_ = 0, grant_until_ = 0;
    foreground::Peer peer_{};
    std::unique_ptr<foreground::Host> link_;
    std::unique_ptr<Gate> gate_;
    std::unique_ptr<TunnelWebSurface> surface_;
    std::optional<TunnelWebSurface::Page> page_;
    std::optional<Phase> stop_phase_;
    std::string stop_wire_;
    bool web_ready_ = false, prepared_posted_ = false, verified_prepared_ = false, preparation_held_ = false;
    bool stopping_ = false, drain_requested_ = false, drain_completed_ = false, expired_ = false, finished_ = false;
    bool began_ = false, unconfirmed_ended_ = false;
    Time handshake_until_ = 0;
};

} // namespace

bool on_private_desktop(std::wstring_view expected) {
    if (!expected.starts_with(L"FronteraTunnelSmoke-") ||
        !named_desktop(GetThreadDesktop(GetCurrentThreadId()), expected, true)) return false;
    const auto input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!input) return false;
    const bool isolated = named_desktop(input, expected, false);
    return CloseDesktop(input) && isolated;
}

bool run_panel(Scenario scenario, std::wstring_view desktop_name, std::optional<WebSocketFixture> handshake) {
    if (!on_private_desktop(desktop_name) || (scenario == Scenario::websocket_handshake) != handshake.has_value()) return false;
    Fixture test(scenario, desktop_name, std::move(handshake));
    return test.run();
}

} // namespace frontera::tunnel_smoke
