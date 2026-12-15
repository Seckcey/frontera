#include "tunnel_pipe_fixture.hpp"

#include <cstdlib>

namespace frontera::tunnel_pipe_fixture {
namespace {

constexpr std::string_view socket_target = "wss://127.0.0.1:43082";
constexpr std::string_view peer_kx = "az7mdGNYPL49wI_p0HZcJmb_UhDdUnydhwXkSSfIDVU";
constexpr std::string_view peer_sign = "dPyio7OJ-xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw";
constexpr std::string_view drain_nonce = "000000000000000000000000000000f0";

enum class Exit : int { success = 0, failed = 71, wrong_pid = 72, stale_snapshot = 73, drained_eof = 74,
    deadline = 75, malformed = 76, pipe_failure = 77 };

Exit read_failure(const Frames& pipe) {
    switch (pipe.error()) {
        case FrameError::timeout: return Exit::deadline;
        case FrameError::malformed: return Exit::malformed;
        case FrameError::boundary_eof: case FrameError::io: return Exit::pipe_failure;
        default: return Exit::failed;
    }
}

bool private_desktop(std::string_view expected) {
    constexpr std::string_view prefix = "FronteraPipe-";
    if (!expected.starts_with(prefix) || !n2::nonce_valid(expected.substr(prefix.size()))) return false;
    std::array<wchar_t, 64> actual{};
    DWORD bytes = 0;
    return GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME,
        actual.data(), static_cast<DWORD>(sizeof(actual)), &bytes)
        && std::wstring_view(actual.data()) == std::wstring(expected.begin(), expected.end());
}

Exit exchange(Frames& pipe, n2::Host& host, const n2::Peer& peer, n2::Kind command, n2::Kind answer,
    Time cutoff, std::string* nonce = nullptr) {
    const auto wire = pipe.read(cutoff);
    if (!wire) return read_failure(pipe);
    const auto request = n2::decode(*wire);
    if (!request || request->kind != command) return Exit::malformed;
    const auto before = clock_sample();
    if (!before) return Exit::failed;
    const auto reply = host.receive(*wire, peer, before->mono, before->unix_ms);
    const auto parsed = n2::decode(reply);
    const auto visible = clock_sample();
    if (!visible || !parsed || parsed->kind != answer || !pipe.write(reply, cutoff)) return Exit::failed;
    const auto after = clock_sample();
    if (!after || !host.commit_reply(request->nonce, peer, after->mono,
        command == n2::Kind::check ? std::optional<Time>{visible->mono} : std::nullopt)) return Exit::failed;
    if (nonce) *nonce = request->nonce;
    return Exit::success;
}

Exit run() {
    Frames pipe(GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE));
    BOOL in_job = FALSE;
    DWORD session = 0;
    const auto process = GetCurrentProcessId();
    const auto start = clock_sample();
    if (!pipe.valid() || !start || !IsProcessInJob(GetCurrentProcess(), nullptr, &in_job) || !in_job
        || !ProcessIdToSessionId(process, &session) || !session || session == static_cast<DWORD>(-1)) return Exit::failed;
    const auto setup_until = h2::checked_add(start->mono, n2::startup_ms);
    if (!setup_until) return Exit::failed;
    const auto setup_wire = pipe.read(*setup_until);
    if (!setup_wire) return read_failure(pipe);
    const auto setup = split<9>(*setup_wire);
    if (!setup || (*setup)[0] != "FTP2" || (*setup)[1] != "LAUNCH" || !n2::nonce_valid((*setup)[2])
        || !n2::nonce_valid((*setup)[5])) return Exit::malformed;
    const std::string attempt((*setup)[2]), connection((*setup)[5]);
    const auto pid = h2::wire_number((*setup)[3]), requested_session = h2::wire_number((*setup)[4]);
    const auto dispatch = h2::wire_number((*setup)[7]), expiry = h2::wire_number((*setup)[8]);
    if (!pid || *pid > std::numeric_limits<DWORD>::max() || !requested_session || !dispatch || !expiry
        || *dispatch > start->mono || *expiry - *dispatch != n2::startup_ms) return Exit::malformed;
    if (*requested_session != session || !private_desktop((*setup)[6])) return Exit::failed;
    if (*pid != process) return Exit::wrong_pid;

    auto connected = clock_sample();
    while (connected && connected->mono <= *dispatch && connected->mono < *expiry) {
        Sleep(1);
        connected = clock_sample();
    }
    if (!connected || connected->mono >= *expiry) return Exit::failed;
    const auto authenticated = clock_sample();
    if (!authenticated) return Exit::failed;
    n2::Launch launch(attempt, process, session, *dispatch, *expiry);
    const n2::Peer peer{connection, process, session, session, connected->mono, authenticated->mono,
        true, true, true, true};
    const auto host = n2::Host::bind(launch, peer, authenticated->mono);
    if (!host || !pipe.write("FTP2 ALIVE " + attempt + " " + std::to_string(process) + " " + std::to_string(session)
        + " " + connection + " " + std::to_string(connected->mono) + " " + std::to_string(authenticated->mono) + "\n", *expiry)) return Exit::failed;

    h2::Gate gate(*host, attempt, 1, socket_target);
    auto authorization = h2::Authorization{attempt, *expiry, *expiry, *expiry, *expiry};
    const auto context = [&](h2::Clocks now) { return h2::Context{now, peer, authorization, 1, h2::page_uri, true}; };
    std::string prepare;
    if (const auto result = exchange(pipe, *host, peer, n2::Kind::hello, n2::Kind::hello_ack, *expiry);
        result != Exit::success) return result;
    if (const auto result = exchange(pipe, *host, peer, n2::Kind::check, n2::Kind::visible, *expiry);
        result != Exit::success) return result;
    if (const auto result = exchange(pipe, *host, peer, n2::Kind::prepare, n2::Kind::prepare_ack, *expiry, &prepare);
        result != Exit::success) return result;

    const auto prepared_at = clock_sample();
    if (!prepared_at || !gate.receive("H2 READY", h2::page_uri, context(*prepared_at))
        || gate.begin_prepare_post(context(*prepared_at)) != h2::encode(h2::Kind::prepare, h2::Sender::native, prepare, socket_target)
        || !gate.finish_control_post(h2::Kind::prepare, true, context(*prepared_at))
        || !gate.receive(h2::encode(h2::Kind::prepared, h2::Sender::web, prepare,
            std::string(peer_kx).append(" ").append(peer_sign)), h2::page_uri, context(*prepared_at))) return Exit::failed;
    if (const auto result = exchange(pipe, *host, peer, n2::Kind::check, n2::Kind::prepared, *expiry);
        result != Exit::success) return result;
    const auto stage_wire = pipe.read(*expiry);
    if (!stage_wire) return read_failure(pipe);
    const auto stage_at = clock_sample();
    if (!stage_at) return Exit::failed;
    SnapshotError stage_error{};
    const auto stage = Snapshot::read(*stage_wire, attempt, prepare, {}, false, *stage_at, stage_error);
    if (!stage) return stage_error == SnapshotError::stale ? Exit::stale_snapshot : Exit::malformed;
    const std::string begin_nonce((*split<15>(*stage_wire))[4]);
    authorization = {attempt, stage->grant_bound(), stage->poll_until, stage->offer_until, stage->visible_until};

    const auto begin_wire = pipe.read(stage->cutoff());
    if (!begin_wire) return read_failure(pipe);
    const auto request = n2::decode(*begin_wire);
    if (!request || request->kind != n2::Kind::begin || request->nonce != begin_nonce) return Exit::malformed;
    const auto begin_at = clock_sample();
    if (!begin_at) return Exit::failed;
    const auto answer = gate.stage_begin(*begin_wire, context(*begin_at));
    if (answer != n2::encode(n2::Kind::begun, begin_nonce) || !pipe.write(answer, stage->cutoff())) return Exit::failed;

    const auto posted_at = clock_sample();
    if (!posted_at) return Exit::failed;
    // start_begin_post commits the written BEGUN; it is the only commit for BEGIN.
    const auto posted = gate.start_begin_post(context(*posted_at));
    const auto post = h2::decode(posted, h2::Sender::native);
    if (!post || post->kind != h2::Kind::begin || post->run != prepare
        || !gate.finish_control_post(h2::Kind::begin, true, context(*posted_at))) return Exit::failed;

    const auto active_wire = pipe.read(stage->cutoff());
    if (!active_wire) return read_failure(pipe);
    const auto active_at = clock_sample();
    if (!active_at) return Exit::failed;
    SnapshotError active_error{};
    const auto active = Snapshot::read(*active_wire, attempt, prepare, begin_nonce, true, *active_at, active_error);
    if (!active) return active_error == SnapshotError::stale ? Exit::stale_snapshot : Exit::malformed;
    if (active->observed < stage->observed || active->unix_ms < stage->unix_ms
        || active->join_until != stage->join_until || active->hard_until != stage->hard_until
        || active->native_until != stage->native_until || active->visible_until != stage->visible_until
        || active->offer_until != stage->offer_until || active->poll_until != stage->poll_until) return Exit::failed;
    authorization = {attempt, active->grant_bound(), active->poll_until, active->offer_until, active->visible_until};
    if (!gate.poll(context(*active_at)) || gate.phase() != h2::Phase::running
        || gate.receive(h2::encode(h2::Kind::frame, h2::Sender::web, prepare, "1 1"), h2::page_uri, context(*active_at))
        || gate.begin_frame_work(1, context(*active_at)) || gate.held_input() || gate.input_count()
        || !pipe.write("FTP2 NO_MEDIA " + attempt + " " + prepare + " 2\n", active->cutoff())) return Exit::failed;

    const auto revoke = pipe.read(active->cutoff());
    const auto drain_at = clock_sample();
    if (!drain_at) return Exit::failed;
    const auto cleanup = context(*drain_at);
    const auto stop = gate.stop(cleanup); // Every pipe failure revokes the local gate.
    host->close();
    const bool boundary_eof = !revoke && pipe.error() == FrameError::boundary_eof;
    if (!revoke && !boundary_eof) return read_failure(pipe);
    if (revoke && *revoke != "FTP2 REVOKE " + attempt + " " + prepare + "\n") return Exit::malformed;

    if (stop.empty() || gate.phase() != h2::Phase::stopping || host->phase() != n2::Phase::stopped
        || gate.held_input() || !gate.finish_stop_post(true, cleanup)
        || !gate.receive(h2::encode(h2::Kind::drain, h2::Sender::web, prepare, drain_nonce), h2::page_uri, cleanup)
        || gate.begin_drained_post(cleanup) != h2::encode(h2::Kind::drained, h2::Sender::native, prepare, drain_nonce)
        || !gate.finish_drained_post(true, cleanup)
        || !gate.receive(h2::encode(h2::Kind::ended, h2::Sender::web, prepare, "0"), h2::page_uri, cleanup)
        || gate.phase() != h2::Phase::ended || gate.end() != h2::End::unconfirmed || gate.held_input()) return Exit::failed;
    if (boundary_eof) return Exit::drained_eof;
    const auto cleanup_until = h2::checked_add(drain_at->mono, h2::drain_ms);
    return cleanup_until && pipe.write("FTP2 DRAINED " + attempt + " " + prepare + " UNSIGNED\n", *cleanup_until)
        ? Exit::success : Exit::failed;
}

} // namespace
} // namespace frontera::tunnel_pipe_fixture

int wmain(int argc, wchar_t**) {
    using namespace frontera::tunnel_pipe_fixture;
    return static_cast<int>(argc == 1 ? run() : Exit::failed);
}
