// Native tests for the peer end of the link. Runs as an ordinary user with a real local pipe and a fake owner.
// Usage: peer_tests <peer_vectors.txt>

#include "../../../native/staff_peer_link.hpp"
#include "window_check.hpp"

#include <atomic>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>

using namespace frontera::staff_peer;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

std::vector<std::uint8_t> from_hex(const std::string& text) {
    std::vector<std::uint8_t> bytes;
    for (std::size_t at = 0; text != "-" && at + 1 < text.size(); at += 2) bytes.push_back(static_cast<std::uint8_t>(std::stoul(text.substr(at, 2), nullptr, 16)));
    return bytes;
}

void vectors(const char* path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("The shared records are missing");
    LaunchId launch{};
    Challenge challenge{};
    int good = 0, bad = 0;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream words(line);
        std::string type, name, known, verdict, hex;
        int op = 0;
        if (!(words >> type) || type[0] == '#') continue;
        words >> name;
        if (type == "launch") { const auto bytes = from_hex(name); std::copy_n(bytes.begin(), launch.size(), launch.begin()); continue; }
        if (type == "challenge") { const auto bytes = from_hex(name); std::copy_n(bytes.begin(), challenge.size(), challenge.begin()); continue; }
        words >> op >> known >> verdict >> hex;
        const auto bytes = from_hex(hex);
        const auto read = decode(bytes, static_cast<PeerOp>(op), launch, known == "known" ? std::optional(challenge) : std::nullopt);
        check(read.has_value() == (verdict == "ok"), name + " should be " + verdict);
        if (read) {
            const auto again = encode(static_cast<PeerOp>(op), launch, *read);
            check(std::equal(again.begin(), again.end(), bytes.begin(), bytes.end()), name + " should encode to the same bytes");
            ++good;
        } else ++bad;
    }
    check(good >= 5 && bad >= 15, "the shared records were read");
}

void launches() {
    check(parse_launch(L"00112233445566778899aabbccddeeff").has_value(), "a launch ID is read");
    for (const auto* text : {L"", L"00112233445566778899aabbccddeef", L"00112233445566778899aabbccddeeff0", L"00112233445566778899AABBCCDDEEFF",
                             L"00112233445566778899aabbccddeefg", L"00000000000000000000000000000000", L"00112233-4455667788-99aabbccddee"})
        check(!parse_launch(text), "a malformed launch ID is refused");
}

// The owner's end, driven step by step by each case.
class Owner {
public:
    Owner() {
        static std::atomic<int> next{0};
        name = L"\\\\.\\pipe\\8West.Frontera.PeerTests." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(++next);
        pipe_ = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, nullptr);
        if (pipe_ == INVALID_HANDLE_VALUE) throw std::runtime_error("The test pipe could not be made");
        launch[0] = 5;
        challenge[0] = 6;
    }
    ~Owner() { hang_up(); }
    void wait() { if (!ConnectNamedPipe(pipe_, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) throw std::runtime_error("The peer did not connect"); }
    void send(std::span<const std::uint8_t> bytes) { DWORD written = 0; WriteFile(pipe_, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr); }
    void send(PeerOp op) { const auto record = encode(op, launch, challenge); send(record); }
    bool receive(PeerOp op) {
        Record record{};
        DWORD got = 0;
        for (std::size_t done = 0; done < record.size(); done += got)
            if (!ReadFile(pipe_, record.data() + done, static_cast<DWORD>(record.size() - done), &got, nullptr) || !got) return false;
        return decode(record, op, launch, challenge).has_value();
    }
    bool ended() { std::uint8_t byte = 0; DWORD got = 0; return !ReadFile(pipe_, &byte, 1, &got, nullptr) || !got; }
    void hang_up() { if (pipe_ != INVALID_HANDLE_VALUE) { CloseHandle(pipe_); pipe_ = INVALID_HANDLE_VALUE; } }

    std::wstring name;
    LaunchId launch{};
    Challenge challenge{};

private:
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
};

struct Case {
    PeerResult result;
    int released = 0, verified = 0;
};

template <typename Script>
Case play(Script script, std::function<void(PeerOptions&)> adjust = {}) {
    Owner owner;
    Case outcome;
    PeerOptions options;
    options.pipe = owner.name;
    options.launch = owner.launch;
    options.ready_limit_ms = 1'500;
    options.verify_owner = [&](HANDLE) { ++outcome.verified; return true; };
    options.release = [&] { ++outcome.released; return true; };
    if (adjust) adjust(options);
    std::thread peer([&] { outcome.result = run_peer(options); });
    std::string error;
    try { owner.wait(); script(owner); } catch (const std::exception& problem) { error = problem.what(); owner.hang_up(); }
    peer.join();
    if (!error.empty()) throw std::runtime_error(error);
    return outcome;
}

void link() {
    auto done = play([](Owner& owner) {
        owner.send(PeerOp::challenge);
        check(owner.receive(PeerOp::ready), "Ready echoes the challenge");
        owner.send(PeerOp::close);
        check(owner.receive(PeerOp::drained) && owner.ended(), "Drained is last and the pipe closes");
    });
    check(done.result.phase == PeerPhase::closed && done.result.authenticated && done.result.drained && done.released == 1 && done.verified == 3,
          "a complete link closes cleanly and checks its owner at every step");

    done = play([](Owner& owner) {
        const auto record = encode(PeerOp::challenge, owner.launch, owner.challenge);
        for (const auto byte : record) { owner.send(std::span(&byte, 1)); Sleep(1); }
        check(owner.receive(PeerOp::ready), "a record in pieces is read whole");
        const auto close = encode(PeerOp::close, owner.launch, owner.challenge);
        owner.send(std::span(close).first(17));
        Sleep(30);
        owner.send(std::span(close).subspan(17));
        check(owner.receive(PeerOp::drained), "also while closing");
    });
    check(done.result.phase == PeerPhase::closed, "a fragmented link closes cleanly");

    const auto refused = [](const Case& outcome, PeerFailure failure, bool authenticated, int released, const char* what) {
        check(outcome.result.phase == PeerPhase::failed && outcome.result.failure == failure && outcome.result.authenticated == authenticated &&
              !outcome.result.drained && outcome.released == released, what);
    };
    refused(play([](Owner& owner) { owner.send(PeerOp::close); check(owner.ended(), "no answer to a wrong first message"); }),
            PeerFailure::protocol, false, 0, "a wrong first message ends it");
    refused(play([](Owner& owner) { owner.launch[0] ^= 1; owner.send(PeerOp::challenge); check(owner.ended(), "no answer to another launch"); }),
            PeerFailure::protocol, false, 0, "another launch ends it");
    refused(play([](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); owner.send(PeerOp::challenge); check(owner.ended(), "no second answer"); }),
            PeerFailure::protocol, true, 1, "a replayed challenge ends it and releases");
    refused(play([](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); owner.challenge[3] ^= 1; owner.send(PeerOp::close); check(owner.ended(), "no Drained"); }),
            PeerFailure::protocol, true, 1, "a Close with another challenge ends it and releases");
    refused(play([](Owner& owner) { const auto record = encode(PeerOp::challenge, owner.launch, owner.challenge); owner.send(std::span(record).first(59)); owner.hang_up(); }),
            PeerFailure::disconnected, false, 0, "a partial record is never used");
    refused(play([](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); owner.hang_up(); }),
            PeerFailure::disconnected, true, 1, "losing the owner releases and ends it");
    refused(play([](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready) && owner.ended(), "the peer gives up by itself"); }),
            PeerFailure::timeout, true, 1, "a Ready that never closes is limited");
    refused(play([](Owner& owner) { check(owner.ended(), "nothing is sent to a refused owner"); }, [](PeerOptions& options) { options.verify_owner = [](HANDLE) { return false; }; }),
            PeerFailure::identity, false, 0, "an owner that is not the service is refused before reading");
    refused(play([](Owner& owner) { owner.send(PeerOp::challenge); check(owner.ended(), "no Ready"); },
                 [calls = std::make_shared<int>(0)](PeerOptions& options) { options.verify_owner = [calls](HANDLE) { return ++*calls == 1; }; }),
            PeerFailure::identity, false, 0, "an owner that changes before Ready is refused");
    refused(play([](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); owner.send(PeerOp::close); check(owner.ended(), "no Drained"); },
                 [](PeerOptions& options) { options.release = [] { return false; }; }),
            PeerFailure::protocol, true, 0, "Drained is never sent after a failed release");

    const auto together = [](Owner& owner, std::initializer_list<PeerOp> ops, int extra = 0) {
        std::vector<std::uint8_t> bytes;
        for (const auto op : ops) { const auto record = encode(op, owner.launch, owner.challenge); bytes.insert(bytes.end(), record.begin(), record.end()); }
        bytes.insert(bytes.end(), static_cast<std::size_t>(extra), std::uint8_t{0});
        owner.send(bytes);
    };
    refused(play([&](Owner& owner) { together(owner, {PeerOp::challenge, PeerOp::close}); check(owner.ended(), "no Ready"); }),
            PeerFailure::protocol, false, 0, "a Close sent before Ready ends it");
    refused(play([&](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); together(owner, {PeerOp::close}, 1); check(owner.ended(), "no Drained"); }),
            PeerFailure::protocol, true, 1, "one byte after Close ends it and releases");
    refused(play([&](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); together(owner, {PeerOp::close, PeerOp::close}); check(owner.ended(), "no Drained"); }),
            PeerFailure::protocol, true, 1, "a second Close ends it and releases");
    refused(play([](Owner& owner) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); owner.send(PeerOp::close); check(owner.ended(), "no Drained"); },
                 [calls = std::make_shared<int>(0)](PeerOptions& options) { options.verify_owner = [calls](HANDLE) { return ++*calls < 3; }; }),
            PeerFailure::identity, true, 1, "an owner that changes during release gets no Drained");

    // Records that arrive while the peer is busy proving its owner.
    struct Step {
        HANDLE checking = CreateEventW(nullptr, FALSE, FALSE, nullptr), sent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        ~Step() { CloseHandle(checking); CloseHandle(sent); }
    };
    const auto during = [&](int which, auto act) { // which: 2 is the check before Ready, 3 the one before Drained
        Step step;
        return play([&](Owner& owner) {
            owner.send(PeerOp::challenge);
            if (which == 3) { check(owner.receive(PeerOp::ready), "Ready"); owner.send(PeerOp::close); }
            check(WaitForSingleObject(step.checking, 5'000) == WAIT_OBJECT_0, "the peer checks its owner");
            act(owner);
            SetEvent(step.sent);
            check(owner.ended(), "no answer after a surprise");
        }, [&, calls = std::make_shared<int>(0)](PeerOptions& options) {
            options.verify_owner = [&, calls, which](HANDLE) {
                if (++*calls == which) { SetEvent(step.checking); WaitForSingleObject(step.sent, 5'000); }
                return true;
            };
        });
    };
    const std::uint8_t extra[] = {0};
    refused(during(2, [](Owner& owner) { owner.send(PeerOp::close); }), PeerFailure::protocol, false, 0, "a Close during the check before Ready ends it");
    refused(during(2, [&](Owner& owner) { owner.send(extra); }), PeerFailure::protocol, false, 0, "a byte during the check before Ready ends it");
    refused(during(3, [](Owner& owner) { owner.send(PeerOp::close); }), PeerFailure::protocol, true, 1, "a Close during the check before Drained ends it");
    refused(during(3, [&](Owner& owner) { owner.send(extra); }), PeerFailure::protocol, true, 1, "a byte during the check before Drained ends it");
    for (const int which : {2, 3})
        refused(during(which, [](Owner& owner) { owner.hang_up(); }), PeerFailure::disconnected, which == 3, which == 3 ? 1 : 0, "a pipe that cannot be inspected is not quiet");

    const auto began = GetTickCount64();
    refused(play([](Owner& owner) { check(owner.ended(), "the peer gives up by itself"); }), PeerFailure::timeout, false, 0, "a silent owner is limited");
    const auto waited = GetTickCount64() - began;
    check(waited >= startup_ms - 50 && waited < startup_ms + 2'000, "to five seconds");

    for (const bool ready : {false, true}) {
        const HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        refused(play([&](Owner& owner) {
                    if (ready) { owner.send(PeerOp::challenge); check(owner.receive(PeerOp::ready), "Ready"); }
                    SetEvent(stop);
                    check(owner.ended(), "a stop request closes the pipe");
                }, [&](PeerOptions& options) { options.stop = stop; options.ready_limit_ms = INFINITE; }),
                PeerFailure::cancelled, ready, ready ? 1 : 0, "a stop request ends any phase");
        CloseHandle(stop);
    }

    PeerOptions missing;
    missing.pipe = L"\\\\.\\pipe\\8West.Frontera.PeerTests.missing";
    missing.launch[0] = 1;
    missing.verify_owner = [](HANDLE) { return true; };
    missing.release = [] { return true; };
    check(run_peer(missing).failure == PeerFailure::connect, "a missing pipe is final");
    missing.launch = {};
    check(run_peer(missing).failure == PeerFailure::arguments, "an empty launch ID is refused");
}

void windows() {
    const auto two = [](auto visit) { visit(reinterpret_cast<HWND>(1)); visit(reinterpret_cast<HWND>(2)); return true; };
    const auto cut = [&](auto visit) { two(visit); return false; };
    const auto others = [](HWND, DWORD& process) { process = 8; return true; };
    const auto second = [](HWND window, DWORD& process) { process = window == reinterpret_cast<HWND>(2) ? 7 : 8; return true; };
    const auto fails = [](HWND window, DWORD& process) { if (window == reinterpret_cast<HWND>(1)) return false; process = 8; return true; };
    const auto silent = [](HWND, DWORD&) { return true; };
    check(inspect_windows(7, two, others) == Windows::none, "other windows are not ours");
    check(inspect_windows(7, two, second) == Windows::present && inspect_windows(7, cut, second) == Windows::present, "our own window is found");
    check(inspect_windows(7, cut, others) == Windows::unknown, "an incomplete list proves nothing");
    check(saw_every_window(true, true, NO_ERROR) && saw_every_window(true, false, ERROR_INVALID_HANDLE) && saw_every_window(false, false, NO_ERROR),
          "a full list and an empty desktop are both complete");
    check(!saw_every_window(false, true, NO_ERROR) && !saw_every_window(false, false, ERROR_INVALID_HANDLE) && !saw_every_window(false, true, ERROR_ACCESS_DENIED),
          "a list that stopped or failed is not");
    check(inspect_windows(7, two, fails) == Windows::unknown && inspect_windows(7, two, silent) == Windows::unknown, "a failed owner lookup proves nothing");
}

} // namespace

// In a process of its own, because it cannot be undone.
int confined() {
    const auto write = [] {
        wchar_t folder[MAX_PATH]{}, file[MAX_PATH]{};
        return GetTempPathW(MAX_PATH, folder) && GetTempFileNameW(folder, L"fpl", 0, file) && DeleteFileW(file);
    };
    if (!write()) return 2; // Otherwise the next one would say nothing.
    HANDLE read = nullptr, open = nullptr;
    if (!CreatePipe(&read, &open, nullptr, 0)) return 3;
    if (!confine_process()) return 4;
    if (write()) return 5;
    DWORD done = 0;
    if (!WriteFile(open, "x", 1, &done, nullptr) || done != 1) return 6; // What was open stays usable.
    LUID right{};
    HANDLE token = nullptr;
    if (!LookupPrivilegeValueW(nullptr, SE_CHANGE_NOTIFY_NAME, &right) || LookupPrivilegeValueW(nullptr, L"no such right", &right)) return 7;
    if (!LookupPrivilegeValueW(nullptr, SE_CHANGE_NOTIFY_NAME, &right)) return 7;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT, &token)) return 0; // It may not even try.
    TOKEN_PRIVILEGES again{1, {{right, SE_PRIVILEGE_ENABLED}}};
    if (AdjustTokenPrivileges(token, FALSE, &again, 0, nullptr, nullptr) && GetLastError() == ERROR_SUCCESS) return 8;
    std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> medium{};
    DWORD bytes = static_cast<DWORD>(medium.size());
    if (!CreateWellKnownSid(WinMediumLabelSid, nullptr, medium.data(), &bytes)) return 9;
    TOKEN_MANDATORY_LABEL label{{medium.data(), SE_GROUP_INTEGRITY}};
    if (SetTokenInformation(token, TokenIntegrityLevel, &label, sizeof(label) + bytes)) return 10;
    return 0;
}

void confinement() {
    wchar_t image[MAX_PATH]{};
    check(GetModuleFileNameW(nullptr, image, MAX_PATH) != 0, "its own name");
    std::wstring line = L"\"" + std::wstring(image) + L"\" --confined";
    STARTUPINFOW start{sizeof(start)};
    PROCESS_INFORMATION made{};
    check(CreateProcessW(image, line.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &start, &made), "a process of its own");
    DWORD code = 99;
    if (WaitForSingleObject(made.hProcess, 20'000) != WAIT_OBJECT_0) TerminateProcess(made.hProcess, 98);
    GetExitCodeProcess(made.hProcess, &code);
    CloseHandle(made.hThread);
    CloseHandle(made.hProcess);
    check(code == 0, "it keeps no privilege, writes nowhere, uses what it had open, and cannot go back: " + std::to_string(code));
}

int main(int count, char** values) {
    try {
        if (count == 2 && std::string_view(values[1]) == "--confined") return confined();
        if (count != 2) throw std::runtime_error("Give the shared records file");
        vectors(values[1]);
        launches();
        windows();
        link();
        confinement();
        DWORD before = 0, after = 0;
        GetProcessHandleCount(GetCurrentProcess(), &before);
        for (int round = 0; round < 100; ++round) {
            const auto done = play([](Owner& owner) {
                owner.send(PeerOp::challenge);
                if (!owner.receive(PeerOp::ready)) throw std::runtime_error("Ready");
                owner.send(PeerOp::close);
                if (!owner.receive(PeerOp::drained)) throw std::runtime_error("Drained");
            });
            if (done.result.phase != PeerPhase::closed) throw std::runtime_error("a repeated link failed");
        }
        GetProcessHandleCount(GetCurrentProcess(), &after);
        check(after <= before + 4, "100 links leave no handles behind");
        std::cout << "Frontera peer link (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera peer link (native) failed: " << error.what() << '\n';
        return 1;
    }
}
