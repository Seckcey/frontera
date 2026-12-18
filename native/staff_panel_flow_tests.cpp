#include "staff_panel_session_impl.hpp"
#include "staff_panel_fake.hpp"
#include "staff_desktop_fake.hpp"

namespace {
namespace sw = frontera::staff_web;
namespace sd = frontera::staff_desktop;
namespace sp = frontera::staff_panel;

void check_support_authority() {
    const auto attempt = std::string(kAttempt);
    const auto expired = std::to_string(kEpochUnix);
    const auto future = std::to_string(kEpochUnix + 60000);
    for (const auto& payload : {
            "SUPPORT_V1 " + attempt + " 0 admin screen_and_control " + future,
            "SUPPORT_V1 " + attempt + " 105 owner screen_and_control " + future,
            "SUPPORT_V1 " + attempt + " 105 admin other " + future,
            "SUPPORT_V1 " + attempt + " 105 admin screen_and_control " + future + " extra",
            "SUPPORT_V1 " + attempt + " 105 admin screen_and_control 0",
            "SUPPORT_V1 " + attempt + " 105 admin screen_and_control 253402300799001"}) {
        check(fg::encode(fg::Kind::prepare, kRun, payload).empty(), "no alternate support shape");
    }
    for (int test = 0; test < 5; ++test) {
        fg::Launch launch(attempt, kHelperProcess, kConsoleSession, 900, 90000);
        fg::Peer peer{std::string(kRendezvous), kHelperProcess, kConsoleSession, kConsoleSession, 950, 960,
                      test != 0, true, true, test != 1};
        auto host = fg::Host::bind(launch, peer, 1000);
        if (test < 2) {
            check(!host, "service trust and a visible Stop are mandatory");
            continue;
        }
        check(host && !host->receive(fg::encode(fg::Kind::hello, make_nonce(1)), peer, 1010, kEpochUnix).empty()
            && host->commit_reply(make_nonce(1), peer, 1011)
            && !host->receive(fg::encode(fg::Kind::check, make_nonce(2)), peer, 1020, kEpochUnix).empty()
            && host->commit_reply(make_nonce(2), peer, 1021, 1020), "trusted visible peer");
        const auto payload = "SUPPORT_V1 " + (test == 2 ? std::string(kOtherAttempt) : attempt) +
            " 105 tech screen_and_control " + (test == 3 ? expired : future);
        const auto wire = fg::encode(fg::Kind::prepare, kRun, payload);
        check(!wire.empty() && host->receive(wire, peer, 1030, kEpochUnix).empty() == (test != 4),
              "approval must be fresh and specific to this attempt");
        check(host->receive(wire, peer, 1031, kEpochUnix).empty(), "no replay");
    }
}

struct Scenario {
    unsigned reports = 0;
    void report_stop(unsigned site, unsigned, unsigned link_reason, unsigned desktop, unsigned worker, unsigned progress, unsigned cleanup,
                     bool web_failed, bool fault, unsigned, unsigned limit_kind, unsigned, unsigned,
                     unsigned frame_age, unsigned pixel_age, unsigned close_reason, unsigned panel_loss,
                     unsigned paint_age, unsigned grant_age, unsigned grant_ttl, const sw::PulseSample& pulse) {
        check(pulse.age == 17, "the timing snapshot was taken before browser revocation");
        check(grant_ttl == 2500 && grant_age < 9999, "record the accepted transport grant age and original TTL");
        check((progress & 32u) ? paint_age < 9999 : paint_age == 9999, "only acknowledged paints have an age");
        check(panel_loss == (cover_panel ? 4u : 0u), "only an actual panel failure is attributed to the panel");
        check(frame_age < 9999, "record the last frame request");
        check(pixel_age < 9999 && pixel_age >= frame_age, "record the committed pixel post before Stop");
        check(close_reason == static_cast<unsigned>((interrupt || lost_drain || worker_fault) ? sp::StopReason::peer_eof : sp::StopReason::none),
              "distinguish EOF during teardown from normal completion");
        if (worker_expired) {
            check(desktop == static_cast<unsigned>(sd::StopReason::grant_expired) &&
                  worker == static_cast<unsigned>(frontera::CaptureEnd::deadline), "capture deadline remains observable");
            if (lost_drain || interrupt) check(fault && !(cleanup & 64u), "never acknowledge lost work or a lost drain");
            else check(!fault && (cleanup & 480u) == 480u, "a deadline still needs a real browser drain and termination");
        }
        if (worker_fault) check(fault && !(cleanup & 64u), "a worker failure cannot produce DRAINED");
        if (expire_link) check(link_reason == static_cast<unsigned>(sp::StopReason::deadline_expired),
                              "the transport deadline caused the stop");
        check(limit_kind >= 1 && limit_kind <= 6, "service deadline category recorded");
        if (slow_layout) check(link_reason == 0, "link expired despite a committed renewal");
        check(site != 0 && !web_failed && ++reports == 1, "one fixed-code termination observation");
        check((cleanup & 129u) == 129u && bool(cleanup & 2u) == interrupt, "resource and write observations");
        check((progress & 7u) == 7u, "first capture reached the browser bridge");
        if (interrupt) check(progress == 63u, "4K capture, return and paint before interrupted demand");
        else if (!nested) check(progress == 127u, "handoff, buffer return, paint and idle all observed");
    }
    struct Surface {
        Scenario& test;
        bool start() {
            check(test.allowed, "no browser before consent");
            if (test.slow_start && test.policy) test.pipe->advance_clock(650);
            check(test.cb.authorize(sw::Action::startup, {1,false}, kAttempt), "startup");
            test.deliver("H2 READY PROOF1");
            return true;
        }
        const char* failure() const { return nullptr; }
        void pulse() { check(test.allowed && !test.revoked && !test.closed, "no wake outside live sharing"); }
        sw::PulseSample sample() const {
            sw::PulseSample value;
            if (!test.revoked) value.age = 17;
            return value;
        }
        std::string socket_origin() const { return "wss://media.example.com"; }
        bool post(std::string_view cmd, bool* sent = nullptr) {
            const auto kind = cmd.starts_with("H2 PREPARE ") ? sw::Action::prepare :
                cmd.starts_with("H2 BEGIN ") ? sw::Action::begin :
                cmd.starts_with("H2 STOP ") ? sw::Action::stop :
                cmd.starts_with("H2 DRAINED ") ? sw::Action::drained : sw::Action::idle;
            check(test.cb.authorize(kind, {1,true}, cmd), cmd);
            if (sent) *sent = true;
            test.posts.emplace_back(cmd);
            if (kind == sw::Action::begin) {
                check(test.step == 8 && test.has(" BEGUN "), "BEGIN only after BEGUN and ACTIVE");
                check(test.cb.authorize(sw::Action::control_socket, {1,true}, {}), "control");
                check(test.cb.authorize(sw::Action::media_socket, {1,true}, {}), "media");
            }
            return true;
        }
        tunnel_web::PixelPost post_pixels(std::string_view wire, std::shared_ptr<const std::vector<std::uint8_t>> bytes) {
            check(test.cb.authorize(sw::Action::pixels, {1,true}, wire), "pixel authorization");
            check(bytes && bytes->size() == (test.interrupt ? 1920 * 1080 : 16 * 12) * 4u, "pixel count");
            test.posts.emplace_back(wire);
            if (test.nested) {
                test.stop = true;
                test.release();
            }
            return tunnel_web::PixelPost::posted;
        }
        void revoke() { test.revoked = true; }
        void close() { test.closed = true; }
        sw::Cleanup poll_cleanup() { return sw::Cleanup::removed; }
    };
    std::shared_ptr<FakeTransportState> pipe = std::make_shared<FakeTransportState>();
    std::shared_ptr<FakeCaptureFactoryState> factory = std::make_shared<FakeCaptureFactoryState>();
    std::shared_ptr<FakeInputState> input = std::make_shared<FakeInputState>();
    sw::Callbacks cb;
    std::vector<std::string> posts;
    bool allowed = false, visible = false, stop = false, revoked = false, closed = false;
    bool policy = false, identified = false, prompted = false;
    bool nested = false;
    bool interrupt = false;
    bool lost_drain = false;
    bool expire_link = false;
    bool worker_expired = false, worker_fault = false;
    StaffPanelLink* test_link = nullptr;
    bool slow_start = false;
    unsigned pulses = 0;
    Time service_prepare = 0, browser_prepare = 0, grant_one_expiry = 0;
    void verify_grant_clock(Time sequence, Time browser_elapsed, Time until) {
        const auto delay = browser_prepare - service_prepare;
        check(delay >= (policy ? 650 : 5000), "preparation before WebView starts");
        const auto elapsed = delay - 1 + browser_elapsed;
        check(has(" GRANT " + std::string(kAttempt) + " " + run + " " + std::string(kBeginNonce)
            + " " + std::to_string(sequence) + " " + std::to_string(elapsed) + " " + std::to_string(until) + " 2500\n"),
            "service elapsed includes preparation delay and preserves grant expiry and TTL");
        check(service_prepare + elapsed <= clock()->mono && service_prepare + elapsed + 2500 > clock()->mono,
            "service projects live, non-future emission");
    }
    bool slow_layout = false, layout_delayed = false;
    bool cover_panel = false;
    bool panel_visible() {
        // The new transport grant and the second CHECK have both committed.
        // Model a slow window inspection crossing the previous grant's cutoff.
        if (slow_layout && !layout_delayed && step == 20 && factory->latest()->renew_count == 2) {
            layout_delayed = true;
            pipe->advance_clock(500);
            Sleep(10);
        }
        return visible;
    }
    bool peer = false;
    bool delayed = false, early = false;
    std::uint64_t ticks() { return static_cast<std::uint64_t>(clock()->mono); }
    unsigned step = 0;
    ULONGLONG limit = GetTickCount64() + 4500;
    const std::string run{kRun}, drain{make_nonce(77)};
    const std::string second_grant = " GRANT " + std::string(kAttempt) + " " + run + " " + std::string(kBeginNonce) + " 2 ";
    Time expiry = 0;
    std::optional<Clocks> clock() { return pipe->current_clock(); }
    auto link(LinkConfig config, WakeCallback) {
        auto result = StaffPanelLink::create_with_transport(config, [](auto, auto){}, std::make_unique<FakeTransport>(pipe));
        test_link = result.get();
        return result;
    }
    auto surface(HWND, HWND, std::uint64_t generation, std::string attempt, sw::Callbacks callbacks) {
        check(generation == 1 && attempt == kAttempt, "surface binding");
        cb = std::move(callbacks);
        return std::make_unique<Surface>(*this);
    }
    sd::Dependencies desktop(std::function<sd::OwnerSnapshot()> snapshot, std::unique_ptr<sd::FrameSink> sink) {
        check(step == 10, "desktop starts only on matching grant");
        sd::Dependencies deps;
        auto time = std::make_shared<FakeClockState>();
        time->on_read = [this, raw = time.get()] {
            raw->current = {ticks(), static_cast<std::uint64_t>(clock()->unix_ms)};
        };
        deps.clock = std::make_unique<FakeClock>(time);
        auto env = std::make_shared<FakeDesktopState>();
        env->active_session = kConsoleSession;
        if (interrupt) env->primary = make_screen(0x1001, 3840, 2160);
        deps.desktop = std::make_unique<FakeDesktopEnvironment>(env);
        deps.input = std::make_unique<FakeInputBackend>(input);
        factory->finish_on_stop_default = true;
        deps.capture_factory = std::make_unique<FakeCaptureFactory>(factory);
        deps.frame_sink = std::move(sink);
        deps.owner_snapshot = std::move(snapshot);
        return deps;
    }
    bool has(std::string_view sub) {
        std::lock_guard lock(pipe->mutex);
        for (const auto& line : pipe->completed_writes) if (line.find(sub) != std::string::npos) return true;
        return false;
    }
    bool posted(std::string_view sub) {
        for (const auto& line : posts) if (line.starts_with(sub)) return true;
        return false;
    }
    void deliver(std::string wire, sw::Action kind = sw::Action::message) {
        check(cb.authorize(kind, {1,true}, wire), wire);
        cb.message({1,true}, wire);
    }
    void cleanup_message(std::string wire) { deliver(std::move(wire), sw::Action::cleanup); }
    void release() {
        cleanup_message("H2 RELEASED " + run + " 1");
        cb.buffer_closed({{1,true},run,1,1,sw::BufferCloseDisposition::released_and_closed});
    }
    void grant(int seq) {
        pipe->advance_clock(80);
        expiry = clock()->unix_ms + 2500;
        deliver("H2 GRANT " + run + " " + std::to_string(seq) + " " + std::to_string(seq == 1 ? 50 : 2100)
            + " " + std::to_string(expiry) + " 2500");
    }
    void send(std::string wire) {
        pipe->advance_clock(2);
        pipe->push_bytes(std::move(wire));
        ++step;
    }
    void pump(auto, bool& capture) {
        if (GetTickCount64() >= limit) throw std::runtime_error("timed out at step " + std::to_string(step));
        Sleep(1);
        auto worker = factory->latest();
        switch (step) {
        case 0: if (visible && has("VISIBLE")) send(fg::encode(fg::Kind::hello, make_nonce(1))); break;
        case 1: if (has(" HELLO_ACK ")) send(fg::encode(fg::Kind::check, make_nonce(2))); break;
        case 2: if (has(make_nonce(2))) {
            const auto payload = policy ? "SUPPORT_V1 " + std::string(kAttempt) + " 105 admin screen_and_control "
                + std::to_string(clock()->unix_ms + 120000) : std::string{};
            const auto request = fg::encode(fg::Kind::prepare, kRun, payload);
            check(!request.empty(), "support request encoding");
            send(request);
            service_prepare = clock()->mono;
        } break;
        case 3: if (has(" PREPARE_ACK ")) send(fg::encode(fg::Kind::check, make_nonce(3))); break;
        case 4: if (has(" PENDING ")) {
            if (slow_start && !policy) {
                if (pulses && !has(make_nonce(30 + pulses))) break;
                if (pulses < 6) {
                    check(!cb.message && !worker && !allowed, "no sharing while preparing");
                    pipe->advance_clock(900);
                    pipe->push_bytes(fg::encode(fg::Kind::check, make_nonce(30 + ++pulses)));
                    break;
                }
            }
            if (policy) check(identified && !prompted && allowed && !worker, "policy identified before media");
            else {
                check(!identified && prompted && !cb.message && !worker, "pending without consent");
                allowed = true;
            }
            ++step;
        } break;
        case 5: if (posted("H2 PREPARE ")) {
            browser_prepare = clock()->mono;
            deliver("H2 PREPARED " + run + " " + std::string(kKxKey) + " " + std::string(kSignKey));
            send(fg::encode(fg::Kind::check, make_nonce(4)));
        } break;
        case 6: if (has(" PREPARED ")) {
            auto begin = make_begin_wire(kBeginNonce, kAttempt, clock()->unix_ms + 60000);
            begin.replace(begin.find("https://"), std::string("https://127.0.0.1:19443 wss://127.0.0.1:18443").size(),
                          "https://viewer.example.com wss://media.example.com");
            send(make_stage_wire(kAttempt, kRun, kBeginNonce, 1, *clock()) + begin);
        } break;
        case 7: if (has(" BEGUN ")) {
            check(!posted("H2 BEGIN "), "no browser BEGIN on STAGE");
            send(make_active_wire(kAttempt, kRun, kBeginNonce, 2, *clock()));
        } break;
        case 8: if (posted("H2 BEGIN ")) {
            deliver("H2 EVIDENCE " + run + " MANIFEST YQ");
            grant(1);
            grant_one_expiry = expiry;
            ++step;
        } break;
        case 9: if (has(" GRANT ") && has(" MANIFEST ")) {
            if (slow_start) verify_grant_clock(1, 50, grant_one_expiry);
            check(!worker, "no desktop before approval");
            if (early) deliver("H2 FRAME " + run + " 1 1");
            send(make_active_wire(kAttempt, kRun, kBeginNonce, 3, *clock(), 1, 2450, expiry));
        } break;
        case 10: if (worker) {
            if (!early) deliver("H2 FRAME " + run + " 1 1");
            ++step;
        } break;
        case 11: if (worker && worker->request_count == 1) {
            worker->stage_pixels(std::vector<std::uint8_t>((interrupt ? 3840 * 2160 : 16 * 12) * 4, 100));
            capture = true;
            step = nested ? 21 : 12;
        } break;
        case 12: if (posted("H2 PIXELS ")) {
            release();
            deliver("H2 PAINTED " + run + " 1 1 1");
            deliver("H2 INPUT " + run + " 1 key 65 1");
            check(input->keys[65], "paint and input in same pump as RELEASED");
            deliver("H2 FRAME " + run + " 1 2");
            ++step;
        } break;
        case 13: if (worker && worker->request_count == 2) {
            if (interrupt) {
                if (worker_expired) {
                    worker->fail_with(frontera::CaptureEnd::deadline);
                    capture = true;
                } else stop = true;
                step = 24;
                limit = GetTickCount64() + 1500;
                break;
            }
            worker->stage_idle();
            capture = true;
            ++step;
        } break;
        case 14: if (posted("H2 IDLE " + run + " 1 2")) {
            pipe->advance_clock(1050);
            send(fg::encode(fg::Kind::check, make_nonce(7)));
        } break;
        case 15: if (has(make_nonce(7))) {
            send(make_active_wire(kAttempt, kRun, kBeginNonce, 4, *clock(), 1, 1350, expiry));
        } break;
        case 16: if (worker && worker->renew_count) {
            pipe->advance_clock(970);
            deliver("H2 FRAME " + run + " 1 3");
            ++step;
        } break;
        case 17: if (worker && worker->request_count == 3) {
            grant(2);
            send(fg::encode(fg::Kind::check, make_nonce(8)));
        } break;
        case 18: if (has(make_nonce(8))) {
            check(!has(second_grant), "service cannot replace a grant mid-capture");
            worker->stage_idle();
            capture = true;
            ++step;
        } break;
        case 19: if (has(second_grant)) {
            if (slow_start) verify_grant_clock(2, 2100, expiry);
            check(posted("H2 IDLE " + run + " 1 3"), "settle existing frame before renewal");
            send(make_active_wire(kAttempt, kRun, kBeginNonce, 5, *clock(), 2, 2450, expiry));
        } break;
        case 20: if (worker && worker->renew_count == 2) {
            if (worker_expired || worker_fault) {
                // The capture thread can reach its cutoff before the pipe
                // watchdog. No frame is outstanding but a key is still held.
                check(input->keys[65], "key down before worker stop");
                worker->fail_with(worker_expired ? frontera::CaptureEnd::deadline : frontera::CaptureEnd::internal);
                capture = true;
                step = lost_drain || worker_fault ? 24 : 21;
                limit = GetTickCount64() + 2200;
                break;
            }
            if (expire_link) {
                // The independent link expires while the UI is between pumps.
                // Test both a prompt DRAIN and a missing one. Local input and
                // buffer facts must reach the Agent before its read window ends.
                pipe->advance_clock(2501);
                while (!test_link->stopped() && GetTickCount64() < limit) Sleep(1);
                check(test_link->stopped(), "link must stop before the panel pumps");
                step = lost_drain ? 24 : 21;
                limit = GetTickCount64() + 2200;
                break;
            }
            if (peer) {
                cleanup_message("H2 DRAIN " + run + " " + drain);
                step = 22;
                break;
            }
            if (cover_panel) visible = false;
            else stop = true;
            ++step;
        } break;
        case 21: if (posted("H2 STOP ")) {
            check(revoked && input->empty() && worker && worker->stopped, "shutdown before drain");
            cleanup_message("H2 EVIDENCE " + run + " STOP Yg");
            cleanup_message("H2 DRAIN " + run + " " + drain);
            ++step;
        } break;
        case 22: if (posted("H2 DRAINED ") && has(" SETTLED ")) {
            if (peer) {
                check(!posted("H2 STOP ") && input->empty(), "peer drain releases input without duplicate Stop");
                cleanup_message("H2 EVIDENCE " + run + " STOP Yg");
            }
            pipe->queue_write_policy({FakeWritePolicy::Mode::stall_until_cancel_or_release});
            cleanup_message("H2 EVIDENCE " + run + " ENDED Yw");
            cleanup_message("H2 ENDED " + run + " 1");
            ++step;
        } break;
        case 23:
            if (delayed) pipe->release_stalled_write();
            delayed = true;
            break;
        case 24: if (has(" SETTLED ")) {
            check(worker->joined_cleanly && input->empty() && posted("H2 STOP "), "resources released before report");
            check(has(" SETTLED " + std::string(kAttempt) + " " + run + " " + std::string(kBeginNonce) + " 0 1 1\n")
                && !posted("H2 DRAINED "), "missing frame or drain stays unconfirmed");
            pipe->push_eof();
            ++step;
        } break;
        }
    }
    void exercise(bool during_post, bool remote = false, bool approved = false) {
        policy = approved;
        peer = remote;
        nested = during_post;
        LinkConfig cfg{1, std::string(kAttempt), std::string(kRendezvous), kHelperProcess, kConsoleSession, 900};
        sp::Controls controls{reinterpret_cast<HWND>(1), reinterpret_cast<HWND>(2),
            [this]{ return visible = true; }, [this]{ return panel_visible(); }, [this]{ return allowed; },
            [this]{ return stop; }, [this]{ visible = false; }, [this](Time staff, std::string_view role) {
                check(policy && visible && !stop && !allowed && staff == 105 && role == "admin" && !cb.message,
                      "one approved staff identity before the surface starts");
                identified = allowed = true;
                return true;
            }, [this] {
                check(!policy && visible && !stop && !allowed && !prompted, "only an attended attempt asks for Allow");
                return prompted = true;
            }, [this] {
                return cover_panel && !visible ? sp::PanelLoss::covered : sp::PanelLoss::none;
            }};
        const int result = std::make_shared<sp::Session<Scenario>>(*this, cfg, controls)->run();
        check(reports == 1, "one termination summary after shutdown");
        if (slow_layout) check(layout_delayed && step == 23, "a committed renewal survives a slow layout check");
        if (interrupt || lost_drain || worker_fault) {
            check(result != 0 && step == 25 && closed && !visible, "incomplete cleanup stays a fault");
            return;
        }
        check(result == 0 && step == 23 && closed && !visible, "session finish at step " + std::to_string(step));
        check(delayed && has(" STOP Yg") && has(" ENDED Yw") && has(" SETTLED ") && has(" 1 1 1\n"), "cleanup records");
        check(factory->latest()->joined_cleanly && input->empty(), "worker joined and input released");
    }
};
} // namespace

int main() try {
    check_support_authority();
    check(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)), "STA");
    Scenario{}.exercise(false);
    Scenario{}.exercise(true);
    Scenario{}.exercise(false, true);
    Scenario{}.exercise(false, false, true);
    Scenario{}.exercise(true, false, true);
    Scenario covered;
    covered.cover_panel = true;
    covered.exercise(false, false, true);
    Scenario early;
    early.early = true;
    early.exercise(false, false, true);
    Scenario interrupted;
    interrupted.interrupt = interrupted.early = true;
    interrupted.exercise(false, false, true);
    Scenario expiry;
    expiry.expire_link = true;
    expiry.exercise(false, false, true);
    Scenario timeout;
    timeout.expire_link = timeout.lost_drain = true;
    timeout.exercise(false, false, true);
    Scenario capture_deadline;
    capture_deadline.worker_expired = true;
    capture_deadline.exercise(false, false, true);
    Scenario capture_no_drain;
    capture_no_drain.worker_expired = capture_no_drain.lost_drain = true;
    capture_no_drain.exercise(false, false, true);
    Scenario capture_in_progress;
    capture_in_progress.worker_expired = capture_in_progress.interrupt = true;
    capture_in_progress.exercise(false, false, true);
    Scenario capture_failure;
    capture_failure.worker_fault = true;
    capture_failure.exercise(false, false, true);
    Scenario layout;
    layout.slow_layout = true;
    layout.exercise(false, false, true);
    Scenario slow;
    slow.slow_start = true;
    slow.exercise(false);
    Scenario loading;
    loading.slow_start = true;
    loading.exercise(false, false, true);
    CoUninitialize();
    std::cout << "Staff session composition passed " << g_checks << " checks.\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
