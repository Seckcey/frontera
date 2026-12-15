#include "tunnel_panel.hpp"

#include <cstdio>
#include <cstdlib>

namespace {

using namespace frontera::tunnel_panel;
namespace wire = frontera::tunnel_foreground;

constexpr auto image = L"C:\\Program Files\\8 West IT\\Agent\\Frontera\\Frontera.exe";
constexpr auto attempt = L"11111111111111111111111111111111";
constexpr auto rendezvous = L"22222222222222222222222222222222";
constexpr std::string_view hello_nonce = "33333333333333333333333333333333";
constexpr std::string_view check_nonce = "44444444444444444444444444444444";
constexpr std::string_view stop_nonce = "55555555555555555555555555555555";
unsigned passed = 0;

void require(bool passed_check, const char* subject) {
    if (!passed_check) {
        std::fprintf(stderr, "Tunnel panel failed: %s (Win32 %lu)\n", subject, GetLastError());
        std::exit(1);
    }
    ++passed;
}

void command_line() {
    const auto select = [](std::initializer_list<const wchar_t*> args) {
        return select_launch(static_cast<int>(args.size()), args.begin());
    };
    const auto good = select({image, option.data(), attempt, rendezvous});
    require(good.route == Route::panel && good.attempt == launch_nonce(attempt) &&
            good.rendezvous == launch_nonce(rendezvous), "exact launch");
    require(select({image, L"--support-status"}).route == Route::legacy, "legacy routing");
    require(select({image, option.data(), attempt, rendezvous, L"--support-status"}).route == Route::refused, "extra legacy option");
    require(select({image, L"--support-request", option.data(), attempt, rendezvous}).route == Route::refused, "mixed order");
    require(select({image, option.data(), attempt}).route == Route::refused, "missing rendezvous");
    require(select({image, L"--frontera-tunnel-v2=a", attempt, rendezvous}).route == Route::refused, "assignment");
    require(select({image, L"/Frontera_Tunnel_v2", attempt, rendezvous}).route == Route::refused, "alternate spelling");
    require(select({image, option.data(), attempt, attempt}).route == Route::refused, "reused nonce");
    require(select({image, option.data(), attempt, L"00000000000000000000000000000000"}).route == Route::refused, "zero nonce");
    require(select({image, option.data(), attempt, L"A0000000000000000000000000000000"}).route == Route::refused, "uppercase nonce");
    require(select({image, option.data(), attempt, L"２2222222222222222222222222222222"}).route == Route::refused, "non-ASCII nonce");
}

void service_identity() {
    require(same_service({64, 0}, {64, 0}), "stable Session 0 process");
    require(!same_service({64, 0}, {65, 0}), "changed service process");
    require(!same_service({64, 0}, {64, 3}), "changed service session");
    require(!same_service({64, 3}, {64, 3}), "stable process outside Session 0");
    require(!same_service({0, 0}, {0, 0}), "zero process");
    require(!same_service({64, 0}, {}), "failed peer lookup");
}

void framing() {
    Line line;
    const auto hello = wire::encode(wire::Kind::hello, hello_nonce);
    require(line.append(std::string_view(hello).substr(0, 5)) == Line::State::partial, "fragmented line");
    require(line.append(std::string_view(hello).substr(5)) == Line::State::complete && line.wire() == hello, "reassembled line");
    line.clear();
    require(line.append(hello + hello) == Line::State::invalid, "pipelined frames");
    line.clear();
    const auto ack = wire::encode(wire::Kind::stop_ack, stop_nonce);
    const auto combined = hello + ack;
    auto chunk = std::string_view(combined);
    require(line.next(chunk) == Line::State::complete && line.wire() == hello && chunk == ack, "in-flight frame precedes Stop ACK");
    line.clear();
    require(line.next(chunk) == Line::State::complete && line.wire() == ack && chunk.empty(), "coalesced Stop ACK retained");
    line.clear();
    require(line.append("invalid\r\n") == Line::State::invalid, "CRLF");
    line.clear();
    require(line.append(std::string(wire::maximum_frame, 'a')) == Line::State::invalid, "unterminated frame at limit");
    line.clear();
    require(line.append(std::string_view("a\x00\n", 3)) == Line::State::invalid, "embedded NUL");
}

std::unique_ptr<wire::Host> bound(const wire::Peer& peer) {
    wire::Launch launch(launch_nonce(attempt), 123, 5, 100, 30'100);
    return wire::Host::bind(launch, peer, 102);
}

void deadlines_and_stop() {
    const wire::Peer peer{launch_nonce(rendezvous), 123, 5, 5, 101, 102, true, true, true, true};
    auto wrong = peer;
    ++wrong.process;
    require(!bound(wrong), "wrong helper PID");
    wrong = peer;
    ++wrong.console_session;
    require(!bound(wrong), "wrong activated console session");
    wrong = peer;
    wrong.authenticated_at = 100;
    require(!bound(wrong), "authentication later than dispatch");

    auto host = bound(peer);
    require(host != nullptr, "helper bound");
    const auto hello = wire::encode(wire::Kind::hello, hello_nonce);
    const auto check = wire::encode(wire::Kind::check, check_nonce);
    require(host->receive(hello, peer, 103, 0) == wire::encode(wire::Kind::hello_ack, hello_nonce), "hello offered");
    require(host->commit_reply(hello_nonce, peer, 104), "hello committed");
    require(host->receive(check, peer, 105, 0) == wire::encode(wire::Kind::visible, check_nonce), "visibility offered");
    require(!host->commit_reply(check_nonce, peer, 106, 104), "visibility must come after request");

    host = bound(peer);
    require(host->receive(hello, peer, 103, 0) == wire::encode(wire::Kind::hello_ack, hello_nonce), "pending ordinary reply");
    require(host->local_stop(stop_nonce, peer, 104) == wire::encode(wire::Kind::stop, stop_nonce), "unsolicited Stop while pending");
    require(!host->commit_reply(hello_nonce, peer, 105), "Stop invalidates ordinary reply");
    require(host->accept_stop_ack(wire::encode(wire::Kind::stop_ack, stop_nonce), peer, 2'103), "matching Stop acknowledged within 2s");
    require(!host->accept_stop_ack(wire::encode(wire::Kind::stop_ack, stop_nonce), peer, 2'103), "duplicate Stop acknowledgment");

    host = bound(peer);
    require(!host->receive(hello, peer, 103, 0).empty() && host->commit_reply(hello_nonce, peer, 104), "new hello committed");
    require(!host->receive(check, peer, 105, 0).empty() && host->commit_reply(check_nonce, peer, 107, 106), "new visibility committed");
    require(host->observe(peer, 2'105) && !host->observe(peer, 2'106), "2s exact visibility deadline");
    host = bound(peer);
    require(host->observe(peer, 5'100) && !host->observe(peer, 5'101), "5s exact startup deadline");
}

void blocked_write() {
    wchar_t name[128]{};
    swprintf_s(name, L"\\\\.\\pipe\\Frontera.NativePanelTest.%lu.%llu", GetCurrentProcessId(), GetTickCount64());
    const Handle server(CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 128, 128, 100, nullptr));
    require(server.get() && server.get() != INVALID_HANDLE_VALUE, "isolated byte-pipe server");
    Pipe pipe(CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED |
                         SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    require(pipe.valid(), "isolated overlapped client");
    OVERLAPPED connected{};
    const Handle connected_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    connected.hEvent = connected_event.get();
    const auto connected_now = ConnectNamedPipe(server.get(), &connected);
    require(connected_now || GetLastError() == ERROR_PIPE_CONNECTED, "isolated pipe connection");
    const auto peer = server_peer(pipe.get());
    DWORD session = MAXDWORD;
    require(ProcessIdToSessionId(GetCurrentProcessId(), &session) && peer.process == GetCurrentProcessId() && peer.session == session,
            "kernel peer identity from connected handle");

    require(pipe.read() && pipe.read_pending(), "read outstanding independently of writer");
    const std::string payload(wire::maximum_frame, 'x');
    bool blocked = false;
    for (unsigned n = 0; n < 64; ++n) {
        require(pipe.write(payload), "overlapped submit");
        if (WaitForSingleObject(pipe.write_event(), 0) == WAIT_TIMEOUT) {
            blocked = true;
            break;
        }
        require(pipe.finish_write(), "write completed before full buffer");
    }
    require(blocked && !pipe.write(payload), "serialized writer refuses to replace pending buffer");
    LinkSignals ui(nullptr, ticks() + 5'000);
    require(ui.ready(), "UI signals created");
    ui.stop();
    const auto stop_at = ui.stopped_at.load();
    ui.stop();
    require(ui.stopped() && stop_at == ui.stopped_at.load() && WaitForSingleObject(ui.cancellation.get(), 0) == WAIT_OBJECT_0,
            "local cancellation is immediate and latched");
    require(pipe.end_write(stop_at + 2'000) && !pipe.write_pending() && pipe.read_pending(), "cancel blocked write while reader remains live");
}

BOOL CALLBACK capability_language(HMODULE, LPCWSTR, LPCWSTR, WORD language, LONG_PTR context) {
    auto& count = *reinterpret_cast<unsigned*>(context);
    ++count;
    return language == MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL);
}

void resource(const wchar_t* executable) {
    const HMODULE module = LoadLibraryExW(executable, nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    require(module != nullptr, "candidate mapped as data");
    unsigned count = 0;
    require(EnumResourceLanguagesExW(module, RT_RCDATA, MAKEINTRESOURCEW(capability_resource), capability_language,
        reinterpret_cast<LONG_PTR>(&count), RESOURCE_ENUM_LN, 0) && count == 1, "one neutral capability resource");
    const auto entry = FindResourceExW(module, RT_RCDATA, MAKEINTRESOURCEW(capability_resource), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL));
    const auto data = entry ? LoadResource(module, entry) : nullptr;
    const auto bytes = data ? static_cast<const char*>(LockResource(data)) : nullptr;
    require(bytes && SizeofResource(module, entry) == capability.size() &&
            std::string_view(bytes, capability.size()) == capability, "exact neutral capability marker");
    FreeLibrary(module);
}

} // namespace

int wmain(int argc, const wchar_t* const* argv) {
    require(argc == 2, "candidate path supplied");
    command_line();
    service_identity();
    framing();
    deadlines_and_stop();
    blocked_write();
    resource(argv[1]);
    std::printf("Frontera tunnel panel: %u checks passed.\n", passed);
}
