// The helper program. The Agent's service starts it inside the console session and gives it one number: its private link. It
// does nothing without the Agent, writes no file and opens no connection to anywhere else. Only the ordinary desktop gets
// the Stop panel and the blue edges.

#include "secure_console_helper.hpp"
#include "staff_peer_link.hpp"

#include <atomic>
#include <thread>

namespace {

using namespace frontera;
using namespace frontera::secure_console;

#ifdef FRONTERA_HELPER_FIXTURE // Only for the isolated test machine.
constexpr wchar_t pipe_prefix[] = L"\\\\.\\pipe\\8West.Frontera.HelperFixture.";
constexpr wchar_t owner_name[] = L"FronteraPeerFixtureOwner";
#else
constexpr wchar_t pipe_prefix[] = L"\\\\.\\pipe\\8WestIT.Frontera.Helper.";
constexpr wchar_t owner_name[] = L"EightWestAgent";
#endif

std::uint64_t shared_now() { // The same numbers as FronteraSharedClock.
    static const LONGLONG frequency = [] { LARGE_INTEGER value{}; QueryPerformanceFrequency(&value); return value.QuadPart; }();
    LARGE_INTEGER ticks{};
    QueryPerformanceCounter(&ticks);
    return static_cast<std::uint64_t>(ticks.QuadPart / frequency * 1'000'000 + ticks.QuadPart % frequency * 1'000'000 / frequency);
}

struct Attached {
    HANDLE section = nullptr, channel = nullptr, cancel = nullptr, input_cancel = nullptr;
    void* view = nullptr;
    ~Attached() {
        if (view) UnmapViewOfFile(view);
        if (section) CloseHandle(section);
        if (channel) CloseHandle(channel);
        if (cancel) CloseHandle(cancel);
        if (input_cancel) CloseHandle(input_cancel);
    }
};

// This program has to be what the Agent has said, in the session that the Agent has said.
bool may_serve(const agent_link::Message& open) {
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || !session || session != open.session) return false;
    const auto own = read_own_token();
    return open.role == agent_link::Role::ordinary ? own == OwnToken::ordinary : open.role == agent_link::Role::secure && own == OwnToken::system;
}

int run(const LinkId& link, const std::wstring& name) {
    // Looking has a thread of its own, so a call that hangs never holds up a withdrawal. The panel wakes both.
    const HANDLE looked = CreateEventW(nullptr, FALSE, FALSE, nullptr), again = CreateEventW(nullptr, FALSE, FALSE, nullptr), ended = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!looked || !again || !ended) return 5;
    // The pipe exists before this process does, so a missing one is final. Reading and writing is all that Windows grants here.
    constexpr DWORD access = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
    const HANDLE pipe = CreateFileW(name.c_str(), access, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return 2;
    if (!staff_peer::owner_is_service(pipe, owner_name)) return 3;

    AgentEnd agent(pipe, link);
    PeerEnd* peer = nullptr;
    std::uint32_t number = 0;
    bool panel = false;
    ConsoleHelper helper(agent, [&](const agent_link::Message& open, std::function<bool()> control) {
        ConsoleHelper::Attachment made;
        const auto owned = std::make_shared<Attached>();
        owned->section = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(open.section));
        owned->channel = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(open.channel));
        owned->cancel = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(open.cancel));
        owned->input_cancel = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(open.input_cancel));
        if (!may_serve(open) || GetFileType(owned->channel) != FILE_TYPE_PIPE || open.section_bytes < slot_header_bytes || open.section_bytes > slot_bytes) return made;
        owned->view = MapViewOfFile(owned->section, FILE_MAP_WRITE, 0, 0, open.section_bytes);
        if (!owned->view) return made;
        auto end = std::make_unique<PeerEnd>(owned->channel, open.peer_link, true);
        peer = end.get();
        number = open.helper;
        panel = open.role == agent_link::Role::ordinary;
        if (panel) made.panel = session_panel(open.session, shared_now, std::move(control), [=] { SetEvent(again); SetEvent(looked); }, open.panel_position);
        made.peer = std::move(end);
        made.memory = {static_cast<std::uint8_t*>(owned->view), open.section_bytes};
        made.cancelled = [owned] { return WaitForSingleObject(owned->cancel, 0) != WAIT_TIMEOUT; }; // Also when nobody can tell.
        made.input_cancelled = [owned] { return WaitForSingleObject(owned->input_cancel, 0) != WAIT_TIMEOUT; };
        made.owner = owned;
        return made;
    }, windows_screen_source(), shared_now, windows_display(), console_input(windows_input_desk, windows_focus, shared_now, signed_by));

    std::uint64_t told = 0;
    std::thread looking;
    while (!helper.over()) {
        helper.step();
        if (helper.over()) break;
        if (helper.started() && !looking.joinable())
            looking = std::thread([&, number] {
                SurfaceObserver observer(number);
                const auto keyboard = paced_keys(windows_keys(), shared_now);
                do {
                    const auto at = shared_now();
                    const auto facts = observer.read();
                    helper.looked(facts, at, facts ? keyboard->read(facts->desktop) : agent_link::Keys::unknown);
                    SetEvent(looked);
                    const HANDLE either[] = {ended, again};
                    // With a panel, a look follows each of its proofs, so that both are equally fresh. Without news it goes on by itself.
                    if (WaitForMultipleObjects(2, either, FALSE, panel ? 150 : 100) == WAIT_OBJECT_0) break;
                } while (true);
            });
        if (std::exchange(told, helper.pages_told()) != helper.pages_told()) SetEvent(again); // The Agent judges a page together with a look.
        const auto now = shared_now(), wake = helper.next_wake();
        const HANDLE waits[] = {looked, agent.ready(), peer ? peer->ready() : looked};
        const bool failed = agent.failed() || (peer && peer->failed()); // Then the handle stays signaled and says nothing new.
        WaitForMultipleObjects(failed ? 1 : peer ? 3 : 2, waits, FALSE, wake > now ? static_cast<DWORD>((wake - now + 999) / 1'000) : 0);
    }
    agent.sent(500);
    SetEvent(ended);
    // A look that hangs is ended together with the process. Everything else has been given back.
    if (looking.joinable() && WaitForSingleObject(looking.native_handle(), 200) != WAIT_OBJECT_0) TerminateProcess(GetCurrentProcess(), 4);
    if (looking.joinable()) looking.join();
    return 0;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); // Pictures and places are in real pixels.
    const auto link = __argc == 2 ? staff_peer::parse_launch(__wargv[1]) : std::nullopt;
    return link ? run(*link, std::wstring(pipe_prefix) + __wargv[1]) : 1;
}
