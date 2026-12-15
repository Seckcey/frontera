#include "tunnel_session_protocol.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <vector>

namespace {

using namespace frontera::tunnel_foreground;
constexpr std::string_view attempt = "101112131415161718191a1b1c1d1e1f";
constexpr std::string_view kx = "az7mdGNYPL49wI_p0HZcJmb_UhDdUnydhwXkSSfIDVU";
constexpr std::string_view sign = "dPyio7OJ-xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw";
constexpr std::string_view control = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
constexpr std::string_view media = "AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE";
constexpr Time unix_now = 1'797'264'000'000;
std::vector<std::string> vectors;
int checks = 0;

void check(bool ok, std::string_view what) {
    if (!ok) throw std::runtime_error(std::string(what));
    ++checks;
}

std::string nonce(unsigned id) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string raw(32, '0');
    for (auto at = raw.rbegin(); id; ++at, id >>= 4) *at = digits[id & 15];
    return raw;
}

Peer good() { return {nonce(1000), 42, 7, 7, 110, 111, true, true, true, true}; }

std::unique_ptr<Host> bind(std::size_t limit = maximum_nonces, Time expires = 20'100) {
    Launch launch(std::string(attempt), 42, 7, 100, expires);
    auto host = Host::bind(launch, good(), 112, limit);
    check(static_cast<bool>(host), "trusted admission");
    return host;
}

void exchange(Host& host, std::size_t request, std::size_t response, unsigned id, Time received_at, Time written_at,
    std::optional<Time> visible_at = std::nullopt) {
    check(host.receive(vectors.at(request), good(), received_at, unix_now) == vectors.at(response), "shared host response");
    check(host.commit_reply(nonce(id), good(), written_at, visible_at.value_or(written_at)), "commit shared host response");
}

std::unique_ptr<Host> ready(std::size_t limit = maximum_nonces) {
    auto host = bind(limit);
    exchange(*host, 0, 1, 1, 120, 121);
    exchange(*host, 2, 3, 2, 130, 131);
    return host;
}

std::unique_ptr<Host> preparing() {
    auto host = ready();
    check(host->receive(vectors.at(4), good(), 140, unix_now) == vectors.at(5)
        && host->phase() == Phase::ready && host->preparation_nonce().empty(),
        "PREPARE builds its acknowledgement before any preparation begins");
    check(!host->complete_preparation(nonce(3), kx, sign, good(), 140), "completion cannot bypass the acknowledgement");
    check(host->commit_reply(nonce(3), good(), 141)
        && host->phase() == Phase::preparing && host->preparation_nonce() == nonce(3), "arm preparation after ACK write");
    return host;
}

std::unique_ptr<Host> prepared() {
    auto host = preparing();
    check(host->complete_preparation(nonce(3), kx, sign, good(), 800), "asynchronous preparation accepted");
    exchange(*host, 8, 9, 5, 1000, 1001);
    return host;
}

std::string replace(std::string text, std::string_view from, std::string_view to) {
    const auto at = text.find(from);
    if (at == text.npos) throw std::runtime_error("invalid test edit");
    return text.replace(at, from.size(), to);
}

void golden_transcript() {
    check(vectors.size() == 16, "exact golden transcript");
    for (const auto& vector : vectors) {
        const auto parsed = decode(vector);
        check(parsed.has_value(), "decode shared frame");
        std::string payload;
        for (const auto field : parsed->fields) {
            if (field.empty()) break;
            if (!payload.empty()) payload.push_back(' ');
            payload.append(field);
        }
        check(encode(parsed->kind, parsed->nonce, payload) == vector, "canonical shared frame");
    }
    auto host = bind(maximum_nonces, 2500);
    exchange(*host, 0, 1, 1, 120, 121);
    exchange(*host, 2, 3, 2, 130, 131);
    exchange(*host, 4, 5, 3, 140, 141);
    exchange(*host, 6, 7, 4, 1000, 1001);
    check(host->phase() == Phase::preparing && !host->complete_preparation(nonce(99), kx, sign, good(), 1002),
        "pending preparation cannot be finished by a different request nonce");
    check(!host->complete_preparation(nonce(3), kx, kx, good(), 1003)
        && host->complete_preparation(nonce(3), kx, sign, good(), 1004)
        && !host->complete_preparation(nonce(3), sign, kx, good(), 1005), "freeze exactly one distinct key pair");
    exchange(*host, 8, 9, 5, 2000, 2001);
    exchange(*host, 10, 11, 6, 2100, 2101);
    check(host->phase() == Phase::active && source_origin == "https://frontera-host.invalid", "host-only BEGIN active");
    exchange(*host, 12, 13, 7, 3010, 3011);
    auto hidden = good();
    hidden.visible = hidden.stop_visible = false;
    check(host->local_stop(nonce(8), hidden, 3020) == vectors.at(14) && host->phase() == Phase::stopped
        && host->accept_stop_ack(vectors.at(15), hidden, 3021)
        && !host->accept_stop_ack(vectors.at(15), hidden, 3022), "independent STOP and single exact acknowledgement");
}

void admission_and_clocks() {
    Launch launch(std::string(attempt), 42, 7, 100, 20'100);
    auto peer = good();
    peer.connected_at = 100;
    peer.authenticated_at = 100;
    check(!Host::bind(launch, peer, 112), "stale authentication");
    peer = good();
    peer.process = 8;
    check(!Host::bind(launch, peer, 112), "wrong process");
    peer = good();
    peer.console_session = 8;
    check(!Host::bind(launch, peer, 112), "wrong console");
    for (const auto session : {std::uint32_t{0}, std::numeric_limits<std::uint32_t>::max()}) {
        Launch invalid_console(std::string(attempt), 42, session, 100, 20'100);
        peer = good();
        peer.session = peer.console_session = session;
        check(!Host::bind(invalid_console, peer, 112), "invalid console session cannot bind even when all session IDs match");
    }
    peer = good();
    peer.stop_visible = false;
    check(!Host::bind(launch, peer, 112), "Stop not visible");
    peer = good();
    peer.trusted = false;
    check(!Host::bind(launch, peer, 112), "untrusted peer");
    peer = good();
    peer.on_demand = false;
    check(!Host::bind(launch, peer, 112), "manual peer cannot claim a launch");
    check(!Host::bind(launch, good(), 5110), "startup cutoff");
    Launch expired(std::string(attempt), 42, 7, 100, 150);
    check(!Host::bind(expired, good(), 150), "request lifetime cutoff");
    check(Host::bind(launch, good(), 112) && !Host::bind(launch, good(), 112), "single bind");

    Launch delayed(std::string(attempt), 42, 7, 100, 20'100);
    peer = good();
    peer.connected_at = 5000;
    peer.authenticated_at = 5010;
    auto host = Host::bind(delayed, peer, 5015);
    check(host && host->observe(peer, 9999) && !host->observe(peer, 10000), "startup starts from connected clock");
    host = bind();
    check(host->observe(good(), 5109) && !host->observe(good(), 5110), "startup deadline persists until first CHECK write");
    host = ready();
    check(host->observe(good(), 2130) && !host->observe(good(), 2131), "two-second visibility deadline");
    host = ready();
    peer = good();
    peer.connection = nonce(1001);
    check(!host->observe(peer, 132), "another connection cannot inherit the launch");
    host = ready();
    peer = good();
    peer.connected_at = 109;
    check(!host->observe(peer, 132), "same token with changed connection birth is refused");
    host = ready();
    check(!host->observe(good(), 130) && !host->observe(good(), 132), "clock rollback fails closed");
}

void delayed_checks() {
    auto host = bind();
    exchange(*host, 0, 1, 1, 120, 121);
    exchange(*host, 2, 3, 2, 130, 1950, 135);
    check(host->observe(good(), 2134) && !host->observe(good(), 2135),
        "delayed VISIBLE expires from the verified UI observation");

    host = preparing();
    exchange(*host, 6, 7, 4, 1000, 2000, 1005);
    check(host->phase() == Phase::preparing && host->observe(good(), 3004) && !host->observe(good(), 3005),
        "delayed PENDING expires from the verified UI observation");

    host = preparing();
    check(host->complete_preparation(nonce(3), kx, sign, good(), 800), "prepare before delayed PREPARED");
    exchange(*host, 8, 9, 5, 1000, 2000, 1005);
    check(host->phase() == Phase::prepared && host->observe(good(), 3004) && !host->observe(good(), 3005),
        "delayed PREPARED expires from the verified UI observation");

    host = prepared();
    exchange(*host, 10, 11, 6, 1200, 1201);
    exchange(*host, 12, 13, 7, 2000, 2900, 2005);
    check(host->phase() == Phase::active && host->observe(good(), 4004) && !host->observe(good(), 4005),
        "delayed active VISIBLE expires from the verified UI observation");

    host = ready();
    const auto raw = nonce(10);
    check(host->receive(encode(Kind::check, raw), good(), 2000, unix_now) == encode(Kind::visible, raw)
        && host->observe(good(), 2130) && !host->commit_reply(raw, good(), 2131, 2005)
        && host->phase() == Phase::stopped, "a pending CHECK cannot extend the prior deadline");

    const auto require_rejected_observation = [](std::optional<Time> visible_at, Time written_at, std::string_view reason) {
        auto host = bind();
        exchange(*host, 0, 1, 1, 120, 121);
        check(host->receive(vectors[2], good(), 130, unix_now) == vectors[3]
            && !host->commit_reply(nonce(2), good(), written_at, visible_at)
            && host->phase() == Phase::stopped, reason);
    };
    require_rejected_observation(std::nullopt, 1950, "CHECK must supply a verified visibility observation");
    require_rejected_observation(129, 1950, "CHECK cannot use a pre-request visibility observation");
    require_rejected_observation(1951, 1950, "CHECK cannot use a future visibility observation");
    require_rejected_observation(130, 2130, "CHECK cannot use a stale visibility observation");
}

void protocol_errors() {
    auto bad_port = replace(vectors[10], "8443", std::string_view("8443\0", 5));
    const std::vector<std::string> invalid{
        "FRONTERA-REQUEST-1\n", "FRONTERA-SESSION-1\n", vectors[0].substr(0, vectors[0].size() - 1),
        replace(vectors[0], "\n", "\r\n"), vectors[0] + vectors[2], replace(vectors[0], "\n", " extra\n"),
        replace(vectors[0], " HELLO ", "  HELLO "), replace(vectors[0], "0001", "0000"),
        replace(vectors[0], "0001", "000A"), replace(vectors[0], "HELLO", "hello"), replace(vectors[9], sign, kx),
        replace(vectors[9], kx, std::string(kx.substr(0, kx.size() - 1)) + "V"),
        replace(vectors[10], " HOST ", " VIEWER "), replace(vectors[10], media, control), bad_port,
        replace(vectors[10], "1797264030000", "01797264030000"),
        replace(vectors[10], "relay.frontera.test:8443", "viewer.frontera.test:8443"),
        replace(vectors[10], "1797264030000", "9223372036854775808"), std::string(4096, 'x') + "\n",
    };
    for (const auto& wire : invalid) check(!decode(wire), "reject malformed or noncanonical frame");
    auto non_ascii = vectors[0];
    non_ascii[0] = '\xff';
    check(!decode(non_ascii), "non-ASCII frame");

    auto host = bind();
    check(host->receive(vectors[4], good(), 119, unix_now).empty() && host->phase() == Phase::stopped,
        "out-of-order PREPARE is terminal");
    host = bind();
    check(host->receive(vectors[0], good(), 120, unix_now) == vectors[1]
        && host->receive(vectors[2], good(), 121, unix_now).empty()
        && !host->commit_reply(nonce(1), good(), 122), "another command while reply is outstanding closes");
    host = bind();
    check(host->receive(vectors[0], good(), 120, unix_now) == vectors[1]
        && !host->commit_reply(nonce(2), good(), 121), "out-of-order write receipt");
    host = ready();
    check(host->receive(vectors[2], good(), 132, unix_now).empty() && host->phase() == Phase::stopped,
        "consumed nonce rejects replay");
    host = bind();
    check(host->receive(vectors[0], good(), 120, unix_now) == vectors[1]
        && !host->commit_reply(nonce(1), good(), 2120), "exclusive reply deadline");
    host = ready(2);
    check(host->receive(vectors[4], good(), 132, unix_now).empty() && host->phase() == Phase::stopped,
        "bounded nonce history fails closed at exhaustion");
}

void preparation_stop_and_authorization() {
    auto host = preparing();
    exchange(*host, 6, 7, 4, 1000, 1001);
    check(host->observe(good(), 3000) && !host->observe(good(), 3001)
        && !host->complete_preparation(nonce(3), kx, sign, good(), 3002), "PENDING only extends observed visibility");
    host = preparing();
    check(host->receive(vectors[6], good(), 1000, unix_now) == vectors[7]
        && host->local_stop(nonce(8), good(), 1001) == vectors[14]
        && !host->commit_reply(nonce(4), good(), 1002)
        && !host->complete_preparation(nonce(3), kx, sign, good(), 1003)
        && host->receive(vectors[10], good(), 1004, unix_now).empty(), "STOP preempts an outstanding reply and late work");
    check(!host->accept_stop_ack(encode(Kind::stop_ack, nonce(9)), good(), 1005)
        && !host->accept_stop_ack(vectors[15], good(), 1006), "wrong STOP ACK does not reopen the exchange");
    host = preparing();
    auto hidden = good();
    hidden.stop_visible = false;
    check(!host->complete_preparation(nonce(3), kx, sign, hidden, 800) && host->phase() == Phase::stopped,
        "losing visible Stop during preparation revokes the channel");
    host = preparing();
    check(host->receive(vectors[6], good(), 1000, unix_now) == vectors[7]
        && host->complete_preparation(nonce(3), kx, sign, good(), 1001)
        && host->commit_reply(nonce(4), good(), 1002, 1001)
        && host->phase() == Phase::prepared, "committing pending CHECK does not erase a concurrent completion");
    exchange(*host, 8, 9, 5, 1003, 1004);
    host = preparing();
    check(host->complete_preparation(nonce(3), kx, sign, good(), 800)
        && host->receive(vectors[10], good(), 801, unix_now).empty(),
        "BEGIN cannot skip the CHECK that reports the prepared keys");
    host = prepared();
    check(host->receive(replace(vectors[10], attempt, nonce(9)), good(), 1200, unix_now).empty(),
        "BEGIN must bind pending dispatch attempt");
    host = prepared();
    check(host->receive(vectors[10], good(), 1200, unix_now + 30'000).empty(), "BEGIN hard expiry already reached");
    host = prepared();
    check(host->receive(vectors[10], good(), 1200, unix_now + 29'999) == vectors[11]
        && !host->commit_reply(nonce(6), good(), 1201), "BEGIN acknowledgement cannot activate after hard expiry");
    host = prepared();
    check(host->receive(vectors[10], good(), 1200, unix_now) == vectors[11]
        && host->local_stop(nonce(8), good(), 1201) == vectors[14]
        && !host->commit_reply(nonce(6), good(), 1202)
        && host->accept_stop_ack(vectors[15], good(), 1203), "STOP preempts a pending BEGIN acknowledgement");
    host = prepared();
    exchange(*host, 10, 11, 6, 1200, 1201);
    check(host->receive(replace(vectors[10], nonce(6), nonce(8)), good(), 1202, unix_now).empty()
        && host->phase() == Phase::stopped, "one BEGIN even when duplicate arrives with a fresh nonce");
}

void full_run() {
    auto host = prepared();
    const Time start = 1200;
    const auto begin = replace(vectors[10], "1797264030000", std::to_string(unix_now + maximum_run_ms));
    check(host->receive(begin, good(), start, unix_now) == vectors[11]
        && host->commit_reply(nonce(6), good(), start + 1), "admit full-length synthetic lease");
    unsigned id = 10;
    for (Time now = start + 1 + pulse_ms; now < start + maximum_run_ms; now += pulse_ms, ++id) {
        const auto raw = nonce(id);
        check(host->receive(encode(Kind::check, raw), good(), now, unix_now + now - start) == encode(Kind::visible, raw)
            && host->commit_reply(raw, good(), now, now), "full run fits bounded pulse history");
    }
    check(!host->observe(good(), start + maximum_run_ms), "visibility does not extend hard expiry");
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 2) throw std::runtime_error("usage: tunnel_session_protocol_tests <foreground-v2.txt>");
        std::ifstream file(argv[1]);
        if (!file) throw std::runtime_error("missing shared fixture");
        for (std::string line; std::getline(file, line);) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            vectors.push_back(line + "\n");
        }
        golden_transcript();
        admission_and_clocks();
        delayed_checks();
        protocol_errors();
        preparation_stop_and_authorization();
        full_run();
        std::cout << "Frontera tunnel native foreground passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << failure.what() << '\n';
        return 1;
    }
}
