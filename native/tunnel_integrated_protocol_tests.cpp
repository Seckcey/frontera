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

} // namespace

int main() try {
    check_launch();
    check_snapshots();
    check_button_race();
    check_fault_records();
    check_single_click();
    check_stream();
    std::cout << "FTP3 integrated protocol passed " << assertions << " checks.\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
