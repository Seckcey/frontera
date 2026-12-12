#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include "foreground_protocol.hpp"

#include <fcntl.h>
#include <io.h>

#include <cstdio>
#include <iostream>
#include <string>

namespace {

using namespace frontera::foreground;

int failures = 0;
int checks = 0;

void expect(bool passed, std::string_view name) {
    ++checks;
    if (!passed) {
        ++failures;
        std::cerr << "FAIL " << name << '\n';
    }
}

Check challenge(unsigned number, Receipt receipt = Receipt::waiting) {
    constexpr auto hex = "0123456789abcdef";
    Check result;
    result.nonce.fill('0');
    for (auto i = result.nonce.rbegin(); number > 0; ++i, number >>= 4) *i = hex[number & 15];
    result.receipt = receipt;
    return result;
}

bool acknowledge(Lease& lease, const Check& check, std::uint64_t now) {
    return lease.accept(check, now) && lease.visible(now);
}

void stream_test() {
    HANDLE reader = nullptr;
    HANDLE writer = nullptr;
    if (!CreatePipe(&reader, &writer, nullptr, 0)) {
        expect(false, "create an anonymous in-process synthetic byte stream");
        return;
    }
    Frame frame;
    constexpr std::array<std::string_view, 3> pieces = {
        "CHECK 89abcdef", "0123456789abcdef01234567 ", "VERIFIED\n"
    };
    bool complete = true;
    for (std::size_t i = 0; i < pieces.size(); ++i) {
        const auto size = static_cast<DWORD>(pieces[i].size());
        char bytes[max_frame]{};
        DWORD sent = 0;
        DWORD read = 0;
        if (!WriteFile(writer, pieces[i].data(), size, &sent, nullptr) || sent != size
            || !ReadFile(reader, bytes, size, &read, nullptr) || read != size) {
            complete = false;
            break;
        }
        const auto wanted = i + 1 == pieces.size() ? Frame::State::complete : Frame::State::partial;
        complete &= frame.append({bytes, read}) == wanted;
    }
    CloseHandle(writer);
    char trailing = 0;
    DWORD count = 0;
    const auto drained = !ReadFile(reader, &trailing, 1, &count, nullptr) && GetLastError() == ERROR_BROKEN_PIPE;
    CloseHandle(reader);
    const auto parsed = parse_check(frame.line());
    expect(complete && parsed && parsed->receipt == Receipt::verified && drained,
        "fragmented LF frame and real byte-stream disconnect");
}

bool emit(std::string_view line) {
    return static_cast<bool>(std::cout.write(line.data(), static_cast<std::streamsize>(line.size())).flush());
}

int fixture_stdio() {
    if (_setmode(_fileno(stdin), _O_BINARY) < 0 || _setmode(_fileno(stdout), _O_BINARY) < 0 || !emit(hello)) return 1;
    Lease lease(0);
    std::uint64_t now = 1000;
    for (const auto expected : {Receipt::waiting, Receipt::verified}) {
        Frame frame;
        auto state = Frame::State::partial;
        while (state == Frame::State::partial) {
            const auto next = std::cin.get();
            if (next == std::istream::traits_type::eof()) return 1;
            const auto byte = static_cast<char>(next);
            state = frame.append({&byte, 1});
        }
        if (state != Frame::State::complete) return 1;
        const auto check = parse_check(frame.line());
        if (!check || check->receipt != expected || !lease.accept(*check, now)) return 1;
        const auto reply = visible_reply(*check);
        if (!emit({reply.data(), reply.size()}) || !lease.visible(now)) return 1;
        now += 1000;
    }
    lease.end();
    return emit(stop) ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 1) {
        return argc == 2 && std::string_view(argv[1]) == "--fixture-foreground-stdio" ? fixture_stdio() : 2;
    }
    const wchar_t* normal[] = {L"Frontera.exe"};
    const wchar_t* status[] = {L"Frontera.exe", L"--support-status"};
    const wchar_t* extra[] = {L"Frontera.exe", L"--support-status", L"--other"};
    const wchar_t* reordered[] = {L"Frontera.exe", L"--other", L"--support-status"};
    const wchar_t* value[] = {L"Frontera.exe", L"--support-status=other"};
    expect(select_launch(1, normal) == Launch::attended && select_launch(2, status) == Launch::support
        && select_launch(3, extra) == Launch::refused && select_launch(3, reordered) == Launch::refused
        && select_launch(2, value) == Launch::refused, "only the exact lone argument starts the support surface");
    const wchar_t* managed[] = {L"Frontera.exe", L"--support-session"};
    const wchar_t* managed_extra[] = {L"Frontera.exe", L"--support-session", L""};
    const wchar_t* managed_second[] = {L"Frontera.exe", L"--other", L"--support-session"};
    expect(select_launch(2, managed) == Launch::managed && select_launch(3, managed_extra) == Launch::refused
        && select_launch(3, managed_second) == Launch::refused, "managed launch accepts only its exact lone argument");
    for (const auto* option : {L"--support-session=token", L"--Support-Session", L"-support_session",
                              L"/support-session", L" --support-session ", L"\u2013\u2013support-session"}) {
        const wchar_t* arguments[] = {L"Frontera.exe", option};
        expect(select_launch(2, arguments) == Launch::refused, "malformed managed option cannot start an attended host");
    }
    const wchar_t* request[] = {L"Frontera.exe", L"--support-request"};
    const wchar_t* request_extra[] = {L"Frontera.exe", L"--support-request", L"--support-session"};
    const wchar_t* request_second[] = {L"Frontera.exe", L"--other", L"--support-request"};
    expect(select_launch(2, request) == Launch::request && select_launch(3, request_extra) == Launch::refused
        && select_launch(3, request_second) == Launch::refused, "on-demand launch accepts only its exact lone argument");
    for (const auto* option : {L"--support-request=token", L"--Support-Request", L"-support_request",
                              L"/support-request", L" --support-request ", L"\u2013\u2013support-request"}) {
        const wchar_t* arguments[] = {L"Frontera.exe", option};
        expect(select_launch(2, arguments) == Launch::refused, "malformed on-demand option cannot start an attended host");
    }

    constexpr std::string_view waiting = "CHECK 0123456789abcdef0123456789abcdef WAITING\n";
    constexpr std::string_view verified = "CHECK 0123456789abcdef0123456789abcdef VERIFIED\n";
    const auto ready = parse_check(waiting);
    const auto receipt = parse_check(verified);
    expect(ready && ready->receipt == Receipt::waiting && receipt && receipt->receipt == Receipt::verified, "exact receipt frames");
    expect(hello == "FRONTERA-FOREGROUND-1\n" && stop == "STOP\n", "fixed outbound frames");
    if (ready) {
        const auto reply = visible_reply(*ready);
        expect(std::string_view(reply.data(), reply.size()) == "VISIBLE 0123456789abcdef0123456789abcdef\n", "exact visible proof");
    }
    for (const auto text : {
        "CHECK 0123456789ABCDEF0123456789ABCDEF WAITING\n", "CHECK 0123456789abcdef0123456789abcdef VERIFY\n",
        "CHECK 0123456789abcdef0123456789abcde WAITING\n", "CHECK 0123456789abcdef0123456789abcdef WAITING\r\n",
        " CHECK 0123456789abcdef0123456789abcdef WAITING\n", "CHECK 0123456789abcdef0123456789abcdef WAITING\nX",
    }) {
        expect(!parse_check(text), "reject malformed check syntax");
    }
    Frame too_long;
    Frame trailing;
    Frame non_ascii;
    expect(too_long.append(std::string(max_frame, 'x')) == Frame::State::invalid, "bounded unterminated frame");
    expect(trailing.append(std::string(waiting) + "\n") == Frame::State::invalid, "no coalesced or trailing frames");
    expect(non_ascii.append(std::string_view("x\0", 2)) == Frame::State::invalid
        && non_ascii.append(waiting) == Frame::State::invalid, "non-ASCII failure is terminal");

    Lease expires(100);
    expect(expires.current(100 + startup_ms - 1) && !expires.current(100 + startup_ms)
        && !expires.accept(challenge(1), 100 + startup_ms), "bounded startup with no first visible proof");
    Lease pending(100);
    expect(pending.accept(challenge(1), 4999) && !pending.visible(5100) && !pending.current(4999),
        "a read without a timely UI proof never buys more time");
    Lease live(100);
    expect(acknowledge(live, challenge(1), 5000) && live.current(6999) && !live.current(7000),
        "first visible proof establishes an exact two-second expiry");
    expect(!live.accept(challenge(2), 7000) && !live.current(6000), "expiry cannot be reversed by a later check");
    Lease first(100);
    expect(!first.accept(challenge(1, Receipt::verified), 101), "no verified receipt before waiting");
    Lease accepted(100);
    expect(acknowledge(accepted, challenge(1), 101)
        && acknowledge(accepted, challenge(2, Receipt::verified), 1101)
        && acknowledge(accepted, challenge(3, Receipt::verified), 2101)
        && !accepted.accept(challenge(4), 3101), "verified receipts remain verified");
    Lease replay(100);
    expect(acknowledge(replay, challenge(1), 101) && acknowledge(replay, challenge(2), 1101)
        && !replay.accept(challenge(1), 2101), "even an earlier nonadjacent nonce is rejected");
    Lease stopped(100);
    expect(stopped.accept(challenge(1), 101), "waiting proof may be pending");
    stopped.end();
    expect(!stopped.visible(102) && !stopped.accept(challenge(2), 103), "local stop cancels the pending proof and cannot reopen");
    Lease bounded(100);
    bool accepted_to_limit = true;
    for (unsigned i = 0; i < max_checks && accepted_to_limit; ++i) {
        accepted_to_limit = acknowledge(bounded, challenge(i), 100 + 1000ULL * i);
    }
    expect(accepted_to_limit && !bounded.accept(challenge(static_cast<unsigned>(max_checks)), 100 + 1000ULL * max_checks),
        "per-connection nonce history fails closed at its fixed bound");
    stream_test();
    std::cout << "Frontera foreground protocol: " << checks << " checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
