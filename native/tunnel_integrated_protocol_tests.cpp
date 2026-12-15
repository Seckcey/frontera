#include "tunnel_integrated_protocol.hpp"

#include <iostream>
#include <stdexcept>
#include <vector>

namespace {

using namespace frontera::tunnel_integrated;
constexpr std::string_view attempt = "abcdef00000000000000000000000001";
constexpr std::string_view run = "abcdef00000000000000000000000002";
constexpr std::string_view begin = "abcdef00000000000000000000000003";
constexpr std::string_view connection = "abcdef00000000000000000000000004";
int assertions = 0;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
    ++assertions;
}

std::string replace(std::string value, std::string_view from, std::string_view to) {
    const auto offset = value.find(from);
    if (offset == value.npos) throw std::runtime_error("test string missing");
    return value.replace(offset, from.size(), to);
}

void check_launch() {
    const auto launch = "FTP3 LAUNCH " + std::string(attempt) + " 42 7 " + std::string(connection) + " FronteraPipe-" +
        std::string(begin) + " 100 230 5500 19443 18443 " + std::string(63, '0') + "a\n";
    const auto setup = parse_startup(launch);
    check(setup && setup->attempt == attempt && setup->pid == 42 && setup->session == 7 && setup->connection == connection &&
        setup->viewer == "https://127.0.0.1:19443" && setup->socket == "wss://127.0.0.1:18443" && setup->spki.back() == 10 &&
        setup->dispatched == 100 && setup->present_by == 230 && setup->launch_until == 5500, "exact private launch fields");
    check(!parse_startup(replace(launch, "19443 18443", "19443 19443")), "distinct viewer and host ports required");
    check(!parse_startup(replace(launch, "19443", "019443")), "reject noncanonical port");
    check(!parse_startup(replace(launch, "18443", "443")), "reject non-fixture port");
    check(!parse_startup(replace(launch, "FronteraPipe-", "Default-")), "reject unrelated desktop");
    check(!parse_startup(replace(launch, "230 5500", "5300 5500")), "present window cannot exceed startup budget");
    check(!parse_startup(replace(launch, "a\n", "A\n")), "reject uppercase fixture pin");
    check(!parse_startup(replace(launch, "a\n", "0\n")), "reject all-zero fixture pin");
    check(!parse_startup(replace(launch, "a\n", "a\r\n")), "reject a CRLF line");
}

void check_snapshots() {
    const auto scope = " " + std::string(attempt) + " " + std::string(run) + " " + std::string(begin);
    const auto staged = "FTP3 STAGE" + scope + " 7 200 1700000000200 5200 5100 6100 7200 2200 5400 430\n";
    const auto stage = parse_snapshot<false>(staged);
    check(stage && !stage->transport && stage->stage_limit() == 430 && stage->observed.mono == 200 && stage->begin == begin,
        "preserve staging observation and distinct absolute minimum");
    check(!parse_snapshot<true>(staged), "cannot reflect STAGE as an ACTIVE grant");
    const auto active = "FTP3 ACTIVE" + scope + " 14 700 1700000000700 5900 5800 6100 7180 2700 5400 0 0 0\n";
    const auto first = parse_snapshot<true>(active);
    check(first && first->sequence == 14 && !first->transport && first->hard == 7180 && first->join == 5400, "zero authority ACTIVE");
    const auto next = parse_snapshot<true>(replace(active, "0 0 0\n", "2 1100 1700000001200\n"));
    check(next && next->transport && next->transport->grant_sequence == 2 && next->transport->until.mono == 1100 &&
        next->transport->until.unix_ms == 1'700'000'001'200 && next->update().run == run, "independent transport clocks and sequence");
    check(!parse_snapshot<true>(replace(active, "0 0 0\n", "0 1100 1700000001200\n")), "reject partial transport authority");
    check(!parse_snapshot<true>(replace(active, "0 0 0\n", "1 0 1700000001200\n")), "reject missing counter bound");
    check(!parse_snapshot<true>(replace(active, "14 700", "014 700")), "reject noncanonical sequence");
    check(!parse_snapshot<true>(replace(active, begin, "00000000000000000000000000000000")), "reject zero BEGIN nonce");

    const auto owner_prefix = "FTP3 ";
    const auto owner_scope = " " + std::string(attempt) + " " + std::string(run);
    const auto paint = instruction(owner_prefix + std::string("PAINT") + owner_scope + "\n", attempt, run);
    const auto revoke = instruction(owner_prefix + std::string("REVOKE") + owner_scope + "\n", attempt, run);
    check(paint && paint->kind == Instruction::paint && paint->button_nonce.empty(), "bound PAINT");
    check(revoke && revoke->kind == Instruction::revoke && revoke->button_nonce.empty(), "bound REVOKE");
    check(!instruction(owner_prefix + std::string("REVOKE") + owner_scope + "\n", attempt, begin), "reject crossed REVOKE");
    check(!instruction(owner_prefix + std::string("CLOSED") + owner_scope + "\n", attempt, run), "reject reverse direction control");
}

void check_button_race() {
    const std::string prefix = "FTP3 HOST_STOP " + std::string(attempt) + " " + std::string(run);
    const std::string button_nonce(connection);
    const auto wire = prefix + " " + button_nonce + "\n";
    const auto command = instruction(wire, attempt, run);
    check(command && command->kind == Instruction::host_stop && command->button_nonce == button_nonce, "bind exact fresh button nonce");
    check(!instruction(prefix + "\n", attempt, run), "reject host Stop with missing nonce");
    check(!instruction(prefix + " " + std::string(32, '0') + "\n", attempt, run), "reject all-zero button proof");
    check(!instruction(prefix + " " + std::string(run) + "\n", attempt, run), "reject reflected run nonce");
    check(!instruction(wire, attempt, begin) && !instruction(wire, begin, run), "reject crossed host stop");

    HostStopOrder order;
    check(order.request(command->button_nonce), "reader receives host command and latches revocation");
    check(!order.claim_generic() && !order.button_handler(), "context can revoke before urgent STA dispatch without consuming STOP");
    check(order.dispatch(), "urgent route dispatches the actual button after preemptive revocation");
    check(!order.claim_generic() && !order.dispatch() && !order.request(button_nonce), "reentrant generic Stop and duplicate dispatch rejected");
    check(order.button_handler() == button_nonce, "handler alone receives the original nonce");
    check(!order.button_handler() && !order.claim_generic(), "handler cannot echo twice or be replaced by generic Stop");

    HostStopOrder stopped;
    check(stopped.claim_generic() && !stopped.request(button_nonce), "independent Stop won before button request");
    HostStopOrder revoked;
    revoked.veto_new_button();
    check(!revoked.request(button_nonce) && revoked.claim_generic(), "earlier owner REVOKE rejects later scoped button");
}

void check_fault_records() {
    const auto scope = " " + std::string(attempt) + " " + std::string(run) + " " + std::string(connection) + " ";
    for (const auto mode : fault_names) {
        const auto wire = "FTP3 FAULT" + scope + std::string(mode) + "\n";
        const auto command = instruction(wire, attempt, run);
        check(command && command->kind == Instruction::fault && command->fault && command->fault->nonce == connection &&
            fault_name(command->fault->mode) == mode && !urgent_instruction(command->kind), "bound ordinary fault record");
        check(!instruction(wire, attempt, begin), "reject crossed fault run");
        check(!instruction(replace(wire, connection, attempt), attempt, run), "reject reflected attempt nonce");
        check(!instruction(replace(wire, connection, run), attempt, run), "reject reflected run nonce");
        check(!instruction(replace(wire, mode, "unknown"), attempt, run), "reject unknown fault mode");
    }
    check(urgent_instruction(Instruction::host_stop) && urgent_instruction(Instruction::revoke), "preserve urgent Stop and revoke");
    const auto prefix = " " + std::string(run) + " " + std::string(connection) + " ";
    const auto held = "F3 HELD" + prefix + "encode 7";
    const auto settled = "F3 SETTLED" + prefix + "release 8";
    const auto first = fault_message(held), second = fault_message(settled);
    check(first && !first->settled && first->run == run && first->nonce == connection && first->mode == FaultMode::encode &&
        first->frame == 7, "bind browser held witness");
    check(second && second->settled && second->mode == FaultMode::release && second->frame == 8, "bind browser settled witness");
    check(!fault_message(held + "\n") && !fault_message(settled + " "), "reject trailing separator on browser sideband");
    check(!fault_message(replace(held, "encode", "expiry")), "browser sideband cannot claim native-only cause");
    check(!fault_message(replace(held, " 7", " 07")) && !fault_message(replace(held, " 7", " 0")), "reject invalid browser frame number");
    check(!fault_message(replace(held, "HELD", "ARM")), "reject reflected browser arm direction");
    check(!fault_message(replace(held, connection, run)), "reject reflected browser nonce");
}

void check_single_click() {
    check(click_state(1, 1, 0, true, false) == ClickState::pending, "first press waits for button-up");
    check(click_state(1, 1, 1, false, false) == ClickState::complete, "one synthetic click qualifies");
    check(click_state(1, 1, 1, false, true) == ClickState::complete, "reported click remains valid at finalization");
    check(click_state(1, 2, 1, true, true) == ClickState::invalid, "reject late down after reporting INPUT");
    check(click_state(1, 2, 2, false, true) == ClickState::invalid, "reject second complete click after reporting INPUT");
    check(click_state(1, 1, 2, false, true) == ClickState::invalid, "reject unmatched extra up after reporting INPUT");
    check(click_state(1, 1, 1, true, true) == ClickState::invalid, "reject final held input");
}

void check_stream() {
    std::vector<std::string> delivered;
    const auto add = [&](auto line) { delivered.emplace_back(line); return true; };
    LineReader lines;
    check(lines.append("one", add) && !lines.at_boundary() && delivered.empty(), "hold fragmented record");
    check(lines.append("\ntwo\nthree", add) && !lines.at_boundary() && delivered == std::vector<std::string>{"one\n", "two\n"},
        "coalesced records retain order");
    check(lines.append("\n", add) && lines.at_boundary() && delivered.back() == "three\n", "final LF across chunks");
    LineReader maximal;
    check(maximal.append(std::string(n2::maximum_frame - 1, 'a') + "\n", add) && maximal.at_boundary(), "accept exact 4096 bytes");
    LineReader excessive;
    check(!excessive.append(std::string(n2::maximum_frame, 'a') + "\n", add), "reject oversized record before growing buffer");
    LineReader nonprintable;
    check(!nonprintable.append("bad\tbyte\n", add), "reject nonprintable byte");
    LineReader refused;
    check(!refused.append("record\n", [](auto) { return false; }), "bounded caller refusal reaches reader");
}

void check_initial_check_gate() {
    constexpr std::string_view hello_nonce = "abcdef00000000000000000000000011";
    constexpr std::string_view first_check = "abcdef00000000000000000000000012";
    constexpr std::string_view second_check = "abcdef00000000000000000000000013";
    constexpr std::uint64_t expected_gen = 1;
    constexpr Time dispatched = 100, connected = 110, authenticated = 120, launch_until = 5'100;
    constexpr Time unix_base = 1'700'000'000'000;

    check(!InitialCheckGate::page_ready(false, expected_gen, expected_gen, true), "require H2 READY before visibility reply");
    check(!InitialCheckGate::page_ready(true, expected_gen, std::nullopt, true), "require current page before visibility reply");
    check(!InitialCheckGate::page_ready(true, expected_gen, expected_gen, false), "require completed navigation before visibility reply");
    check(!InitialCheckGate::page_ready(true, expected_gen, std::uint64_t{2}, true), "reject wrong WebView generation");
    check(!InitialCheckGate::page_ready(true, std::uint64_t{0}, std::uint64_t{0}, true), "reject zero expected generation");
    check(!InitialCheckGate::page_ready(true, expected_gen, expected_gen, true, true), "reject failed surface");
    check(InitialCheckGate::page_ready(true, expected_gen, expected_gen, true), "accept ready completed matching page");

    n2::Launch dispatch(std::string(attempt), 42, 7, dispatched, launch_until);
    n2::Peer peer{std::string(connection), 42, 7, 7, connected, authenticated, true, true, true, true};
    const auto link = n2::Host::bind(dispatch, peer, authenticated);
    check(link != nullptr && link->phase() == n2::Phase::new_link, "bind synthetic N2 host");

    const auto hello_wire = n2::encode(n2::Kind::hello, hello_nonce);
    const auto check_wire = n2::encode(n2::Kind::check, first_check);
    const auto duplicate_wire = n2::encode(n2::Kind::check, second_check);
    const auto replayed_wire = n2::encode(n2::Kind::check, hello_nonce);
    const auto prepare_wire = n2::encode(n2::Kind::prepare, run);
    const auto hello_frame = n2::decode(hello_wire);
    const auto check_frame = n2::decode(check_wire);
    const auto duplicate_frame = n2::decode(duplicate_wire);
    const auto replayed_frame = n2::decode(replayed_wire);
    const auto prepare_frame = n2::decode(prepare_wire);
    check(hello_frame && check_frame && duplicate_frame && replayed_frame && prepare_frame, "encode valid N2 test frames");

    InitialCheckGate gate;
    check(!gate.should_defer(link->phase(), 0, *hello_frame, {}, false), "never defer initial HELLO");
    check(!gate.should_defer(link->phase(), 0, *check_frame, {}, false), "never defer CHECK before HELLO completes");
    const auto hello_reply = link->receive(hello_wire, peer, 130, unix_base + 130);
    check(hello_reply == n2::encode(n2::Kind::hello_ack, hello_nonce) && link->commit_reply(hello_nonce, peer, 132),
        "HELLO completes promptly before initial CHECK");
    check(link->phase() == n2::Phase::need_visible, "link enters need_visible after HELLO");

    check(!gate.should_defer(link->phase(), 0, *replayed_frame, hello_nonce, false), "never defer CHECK replaying HELLO nonce");
    check(!gate.should_defer(link->phase(), 0, *prepare_frame, hello_nonce, false), "never defer premature PREPARE");
    check(!gate.should_defer(link->phase(), 0, *check_frame, hello_nonce, true), "do not defer initial CHECK when already ready");
    check(gate.should_defer(link->phase(), 0, *check_frame, hello_nonce, false), "defer first initial CHECK before browser ready");
    check(!gate.hold(replayed_wire, 150, 155, connected, launch_until, hello_nonce), "reject replayed HELLO nonce in hold");
    check(!gate.hold(prepare_wire, 150, 155, connected, launch_until, hello_nonce), "reject non-CHECK in hold");
    check(!gate.hold(check_wire, 160, 155, connected, launch_until, hello_nonce), "reject arrival after current clock");
    check(gate.hold(check_wire, 150, 155, connected, launch_until, hello_nonce), "hold first valid initial CHECK");
    check(gate.pending() && gate.current() && gate.current()->arrived == 150 &&
        gate.current()->deadline == 150 + n2::visibility_ms, "preserve original arrival and reply deadline");
    check(!gate.should_defer(link->phase(), 0, *duplicate_frame, hello_nonce, false) &&
        !gate.hold(duplicate_wire, 160, 160, connected, launch_until, hello_nonce), "keep only the first pending initial CHECK");
    check(gate.live(200) && !gate.live(149) && !gate.live(150 + n2::visibility_ms), "enforce original arrival bounds");
    check(!gate.take_ready(200, false) && gate.pending(), "remain pending until H2 READY and completed page");

    const auto released = gate.take_ready(320, true);
    check(released && !gate.pending() && released->wire == check_wire && released->arrived == 150 &&
        released->deadline == 150 + n2::visibility_ms, "release initial CHECK when ready with original arrival");
    const auto preserved_deadline = InitialCheckGate::reply_deadline(released->arrived, connected, launch_until, 0);
    check(preserved_deadline && *preserved_deadline == 150 + n2::visibility_ms, "normal receive path preserves original deadline");
    const auto visible_reply = link->receive(released->wire, peer, 320, unix_base + 320);
    check(visible_reply == n2::encode(n2::Kind::visible, first_check), "normal receive path produces VISIBLE");
    check(link->commit_reply(first_check, peer, 322, 321) && link->phase() == n2::Phase::ready,
        "commit VISIBLE transitions host to ready");
    const Time visible_until = 321 + n2::visibility_ms;
    check(!gate.should_defer(link->phase(), visible_until, *duplicate_frame, hello_nonce, false),
        "never defer subsequent CHECK after initial visibility");
    check(InitialCheckGate::reply_deadline(400, connected, launch_until, visible_until) == visible_until,
        "clamp subsequent deadline by active visibility lease");

    h2::Gate web_gate(*link, attempt, expected_gen, "wss://127.0.0.1:18443");
    const h2::Context ready_ctx{{322, unix_base + 322}, peer,
        {attempt, launch_until, launch_until, launch_until, visible_until}, expected_gen, h2::page_uri, true};
    check(web_gate.receive("H2 READY", h2::page_uri, ready_ctx), "H2 READY accepted immediately once visibility commits");
    const auto prepare_reply = link->receive(prepare_wire, peer, 323, unix_base + 323);
    check(prepare_reply == n2::encode(n2::Kind::prepare_ack, run) && link->commit_reply(run, peer, 324),
        "N2 PREPARE commits immediately after VISIBLE");
    const h2::Context prepare_ctx{{324, unix_base + 324}, peer,
        {attempt, launch_until, launch_until, launch_until, visible_until}, expected_gen, h2::page_uri, true};
    check(web_gate.begin_prepare_post(prepare_ctx) == h2::encode(h2::Kind::prepare, h2::Sender::native, run, "wss://127.0.0.1:18443"),
        "H2 PREPARE posts immediately without browser startup delay");

    InitialCheckGate expiring;
    check(expiring.hold(check_wire, 150, 155, connected, 900, hello_nonce) && expiring.current()->deadline == 900,
        "clamp pending initial CHECK to launch deadline");
    check(!expiring.live(900) && !expiring.take_ready(900, true), "refuse expired pending initial CHECK");

    InitialCheckGate startup_clamped;
    check(startup_clamped.hold(check_wire, 4'000, 4'010, connected, 8'000, hello_nonce) &&
        startup_clamped.current()->deadline == connected + n2::startup_ms,
        "clamp pending initial CHECK to startup budget");
    check(!startup_clamped.live(connected + n2::startup_ms) && !startup_clamped.take_ready(connected + n2::startup_ms, true),
        "refuse initial CHECK past startup budget");

    InitialCheckGate stopped;
    check(stopped.hold(check_wire, 150, 155, connected, launch_until, hello_nonce), "hold before stop");
    stopped.clear();
    check(!stopped.pending() && !stopped.live(160) && !stopped.take_ready(160, true), "stop immediately clears pending initial CHECK");
}

} // namespace

int main() try {
    check_launch();
    check_snapshots();
    check_button_race();
    check_fault_records();
    check_single_click();
    check_stream();
    check_initial_check_gate();
    std::cout << "FTP3 integrated protocol passed " << assertions << " checks.\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
