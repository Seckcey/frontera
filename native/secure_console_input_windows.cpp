// What the input's threads ask Windows, and the only place where a helper types, clicks or lets go. It decides nothing. All of the
// rules are in secure_console_input.cpp.

#include "secure_console_input.hpp"

#include "protocol.hpp"

#include <wtsapi32.h>

#include <array>
#include <memory>
#include <thread>
#include <type_traits>

#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace frontera::secure_console {
namespace {

struct CloseDesktopLater { void operator()(HDESK desktop) const { if (desktop) CloseDesktop(desktop); } };
using DesktopHandle = std::unique_ptr<std::remove_pointer_t<HDESK>, CloseDesktopLater>;
struct CloseHandleLater { void operator()(HANDLE handle) const { if (handle) CloseHandle(handle); } };
using Handle = std::unique_ptr<std::remove_pointer_t<HANDLE>, CloseHandleLater>;

constexpr ACCESS_MASK typing_rights = DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_ENUMERATE | DESKTOP_JOURNALPLAYBACK;

bool name_of(HDESK desktop, wchar_t (&name)[64]) {
    DWORD bytes = 0;
    return desktop && GetUserObjectInformationW(desktop, UOI_NAME, name, sizeof(name) - sizeof(wchar_t), &bytes);
}

// Puts its thread on the desktop that has the input, and back again at the end.
class InputSeat {
public:
    explicit InputSeat(ACCESS_MASK rights) : rights_(rights) {}
    ~InputSeat() { if (before_) SetThreadDesktop(before_); }
    InputSeat(const InputSeat&) = delete;
    InputSeat& operator=(const InputSeat&) = delete;

    bool in_front() const {
        const DesktopHandle input(OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS));
        wchar_t wanted[64]{}, own[64]{};
        return own_ && name_of(input.get(), wanted) && name_of(own_.get(), own) && CompareStringOrdinal(wanted, -1, own, -1, TRUE) == CSTR_EQUAL;
    }
    bool move() {
        DesktopHandle next(OpenInputDesktop(0, FALSE, rights_));
        if (!next) return false;
        if (!before_) before_ = GetThreadDesktop(GetCurrentThreadId());
        if (!SetThreadDesktop(next.get())) return false;
        own_ = std::move(next);
        return true;
    }
    bool is(Desktop desktop) const {
        wchar_t name[64]{};
        BOOL input = FALSE;
        DWORD bytes = 0;
        return name_of(own_.get(), name) && GetUserObjectInformationW(own_.get(), UOI_IO, &input, sizeof(input), &bytes) && classify_desktop(name, input != FALSE) == desktop;
    }
    HDESK desktop() const { return own_.get(); }

private:
    ACCESS_MASK rights_;
    DesktopHandle own_;
    HDESK before_ = nullptr;
};

// This session has the physical console, and it is locked, open or without anybody, exactly as the permission says. The Agent
// judges the same with more behind it. This only makes sure that nothing of it has changed on the way here.
bool as_permitted(const InputPermit& permit) {
    const auto ask = [](WTS_INFO_CLASS what, DWORD least, auto&& use) {
        wchar_t* data = nullptr;
        DWORD bytes = 0;
        if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, what, &data, &bytes) || !data) return false;
        const bool good = bytes >= least && use(data);
        WTSFreeMemory(data);
        return good;
    };
    if (WTSGetActiveConsoleSessionId() != permit.session || !ask(WTSClientProtocolType, sizeof(USHORT), [](const wchar_t* data) { return *reinterpret_cast<const USHORT*>(data) == 0; })) return false;
    return ask(WTSSessionInfoEx, sizeof(WTSINFOEXW), [&](const wchar_t* data) {
        const auto& info = *reinterpret_cast<const WTSINFOEXW*>(data);
        const auto& level = info.Data.WTSInfoExLevel1;
        if (info.Level != 1 || level.SessionId != permit.session) return false;
        const bool somebody = level.UserName[0] != 0;
        if (permit.prelogon) return !somebody && level.SessionState == WTSConnected;
        const LONG wanted = permit.kind == staff_console::ScreenKind::ordinary ? WTS_SESSIONSTATE_UNLOCK : WTS_SESSIONSTATE_LOCK;
        return somebody && level.SessionState == WTSActive && level.SessionFlags == wanted;
    }) && WTSGetActiveConsoleSessionId() == permit.session;
}

// How high a program stands. Windows drops input from a lower one without saying so. Empty when it does not even let us look.
std::optional<DWORD> level_of(HANDLE process) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return std::nullopt;
    const Handle own(token);
    std::array<std::uint64_t, 16> room{};
    DWORD bytes = 0;
    if (!GetTokenInformation(token, TokenIntegrityLevel, room.data(), sizeof(room), &bytes)) return std::nullopt;
    const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(room.data());
    return *GetSidSubAuthority(label->Label.Sid, *GetSidSubAuthorityCount(label->Label.Sid) - 1u);
}

bool takes_our_input(HWND window) {
    DWORD number = 0;
    if (!window || !GetWindowThreadProcessId(window, &number)) return false;
    const Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, number));
    const auto theirs = process ? level_of(process.get()) : std::nullopt, ours = level_of(GetCurrentProcess());
    return theirs && ours && *theirs <= *ours;
}

// A thread remembers how the keys were when it last heard from Windows, and the typing thread never hears anything. One that
// begins now knows how they are now.
bool caps_lock(HDESK desktop) {
    bool on = false;
    std::thread([&] {
        if (!SetThreadDesktop(desktop)) return;
        MSG message{};
        PeekMessageW(&message, nullptr, 0, 0, PM_NOREMOVE);
        on = (GetKeyState(VK_CAPITAL) & 1) != 0;
    }).join();
    return on;
}

class WindowsKeyboard final : public Keyboard {
public:
    WindowsKeyboard(HKL layout, bool caps) : layout_(layout), caps_(caps) {}
    std::optional<Place> find(wchar_t character) const override {
        const auto found = VkKeyScanExW(character, layout_);
        if (found == -1) return std::nullopt;
        return Place{static_cast<std::uint16_t>(LOBYTE(found)), (HIBYTE(found) & 1) != 0, (HIBYTE(found) & ~1) != 0};
    }
    std::uint16_t scan(std::uint16_t key) const override { return static_cast<std::uint16_t>(MapVirtualKeyExW(key, MAPVK_VK_TO_VSC_EX, layout_)); }
    std::optional<wchar_t> gives(std::uint16_t key, std::uint16_t scan, bool shift) const override {
        BYTE state[256]{};
        if (shift) state[VK_SHIFT] = state[VK_LSHIFT] = 0x80;
        if (caps_) state[VK_CAPITAL] = 1;
        wchar_t made[8]{};
        constexpr UINT leave_the_keyboard_alone = 1 << 2;
        const int count = ToUnicodeEx(key, scan & 0xFF, state, made, 8, leave_the_keyboard_alone, layout_);
        const auto character = made[0];
        SecureZeroMemory(made, sizeof(made));
        return count == 1 ? std::optional(character) : std::nullopt;
    }

private:
    HKL layout_;
    bool caps_;
};

class WindowsDesk final : public InputDesk {
public:
    WindowsDesk() { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); } // Places are in real pixels.

    bool enter(Desktop desktop) override { return (seat_.in_front() || seat_.move()) && seat_.is(desktop); }

    bool settled(const InputPermit& permit) override {
        if (!enter(permit.desktop)) return false;
        const auto facts = SurfaceObserver(permit.helper).read();
        return facts && facts->session == permit.session && facts->desktop == permit.desktop && facts->layout == permit.layout && as_permitted(permit);
    }

    std::unique_ptr<Keyboard> keyboard() override {
        GUITHREADINFO info{sizeof(info)};
        if (!GetGUIThreadInfo(0, &info)) return nullptr;
        const HWND target = info.hwndFocus ? info.hwndFocus : info.hwndActive ? info.hwndActive : GetForegroundWindow();
        const DWORD thread = target ? GetWindowThreadProcessId(target, nullptr) : 0;
        layout_ = thread ? GetKeyboardLayout(thread) : nullptr;
        return layout_ ? std::make_unique<WindowsKeyboard>(layout_, caps_lock(seat_.desktop())) : nullptr;
    }

    bool reachable(bool pointer) override {
        POINT at{};
        return pointer ? GetCursorPos(&at) && takes_our_input(WindowFromPoint(at)) : takes_our_input(GetForegroundWindow());
    }

    bool modifiers_down(bool shift_too) override {
        for (const int key : {VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN}) if (GetAsyncKeyState(key) & 0x8000) return true;
        return shift_too && (GetAsyncKeyState(VK_SHIFT) & 0x8000);
    }

    bool is_down(const Stroke& stroke) override {
        if (stroke.kind == Stroke::Kind::button) {
            constexpr int keys[] = {VK_LBUTTON, VK_MBUTTON, VK_RBUTTON};
            return (GetAsyncKeyState(keys[turned(stroke.code)]) & 0x8000) != 0;
        }
        const auto key = MapVirtualKeyExW(stroke.code | (stroke.extended ? 0xE000u : 0u), MAPVK_VSC_TO_VK_EX, layout_);
        return !key || (GetAsyncKeyState(static_cast<int>(key)) & 0x8000); // A key that Windows does not know is none that we press.
    }

    std::optional<Pixel> cursor() override {
        POINT at{};
        return GetCursorPos(&at) ? std::optional(Pixel{at.x, at.y}) : std::nullopt;
    }

    std::size_t send(std::span<const Stroke> strokes) override {
        std::array<INPUT, 8> events{};
        if (strokes.empty() || strokes.size() > events.size()) return 0;
        bool good = true;
        for (std::size_t at = 0; at < strokes.size() && good; ++at) good = fill(events[at], strokes[at]);
        const UINT taken = good ? SendInput(static_cast<UINT>(strokes.size()), events.data(), sizeof(INPUT)) : 0;
        SecureZeroMemory(events.data(), sizeof(events));
        return taken;
    }

private:
    // Windows can have left and right exchanged for somebody who uses the other hand. The technician means the first button, and
    // not the one on the left.
    static std::uint16_t turned(std::uint16_t button) { return GetSystemMetrics(SM_SWAPBUTTON) && button != 1 ? static_cast<std::uint16_t>(2 - button) : button; }

    bool fill(INPUT& event, const Stroke& stroke) {
        switch (stroke.kind) {
        case Stroke::Kind::scan:
        case Stroke::Kind::unicode:
            event.type = INPUT_KEYBOARD;
            event.ki.wScan = stroke.code;
            event.ki.dwFlags = (stroke.kind == Stroke::Kind::scan ? KEYEVENTF_SCANCODE : KEYEVENTF_UNICODE) | (stroke.extended ? KEYEVENTF_EXTENDEDKEY : 0u) | (stroke.up ? KEYEVENTF_KEYUP : 0u);
            return true;
        case Stroke::Kind::move: {
            const int left = GetSystemMetrics(SM_XVIRTUALSCREEN), top = GetSystemMetrics(SM_YVIRTUALSCREEN), width = GetSystemMetrics(SM_CXVIRTUALSCREEN), height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            const auto x = std::int64_t{stroke.x} - left, y = std::int64_t{stroke.y} - top;
            if (width <= 0 || height <= 0 || width > 65'536 || height > 65'536 || x < 0 || y < 0 || x >= width || y >= height) return false;
            event.type = INPUT_MOUSE;
            event.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
            event.mi.dx = static_cast<LONG>(absolute_pixel(static_cast<std::uint32_t>(x), static_cast<std::uint32_t>(width)));
            event.mi.dy = static_cast<LONG>(absolute_pixel(static_cast<std::uint32_t>(y), static_cast<std::uint32_t>(height)));
            return true;
        }
        case Stroke::Kind::wheel:
            event.type = INPUT_MOUSE;
            event.mi.dwFlags = MOUSEEVENTF_WHEEL;
            event.mi.mouseData = static_cast<DWORD>(stroke.x);
            return true;
        case Stroke::Kind::button: {
            if (stroke.code > 2) return false;
            constexpr DWORD flags[3][2] = {{MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP}, {MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP}, {MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP}};
            if (!stroke.up) pressed_[stroke.code] = turned(stroke.code); // It is let go as it was pressed, whatever is exchanged meanwhile.
            event.type = INPUT_MOUSE;
            event.mi.dwFlags = flags[pressed_[stroke.code]][stroke.up];
            return true;
        }
        }
        return false;
    }

    InputSeat seat_{typing_rights};
    HKL layout_ = nullptr;
    std::array<std::uint16_t, 3> pressed_{0, 1, 2};
};

class WindowsFocus final : public FocusSource {
public:
    WindowsFocus() { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); }

    std::optional<FocusShape> read(Desktop desktop, const LayoutIdentity& layout) override {
        if (!seat_.in_front()) {
            reader_.reset();
            if (!seat_.move()) return std::nullopt;
        }
        if (!seat_.is(desktop)) return std::nullopt;
        if (!reader_) reader_ = std::make_unique<FocusReader>();
        return reader_->read(layout);
    }

    // Only on the desktop where the box was read. On another one nobody knows anything about it.
    FocusReading after(Desktop desktop, const LayoutIdentity& layout) override {
        return reader_ && seat_.in_front() && seat_.is(desktop) ? reader_->after(layout) : FocusReading{};
    }

private:
    InputSeat seat_{typing_rights};
    std::unique_ptr<FocusReader> reader_; // Connected to the desktop that this thread is on, so it goes first.
};

class WindowsKeys final : public KeyWatch {
public:
    agent_link::Keys read(Desktop desktop) override {
        if (desktop == Desktop::other) return agent_link::Keys::unknown;
        if (!seat_.in_front()) {
            interruptions_ = nullptr;
            if (!seat_.move()) return agent_link::Keys::unknown; // For example while the PC is locked. Then the desktop from before comes back without another move.
        }
        if (!interruptions_) interruptions_ = watch_interruptions(seat_.desktop());
        return keys_held([&] { return access(desktop); }, [](int key) { return (GetAsyncKeyState(key) & 0x8000) != 0; });
    }

private:
    KeyAccess access(Desktop desktop) const {
        KeyAccess now;
        const DesktopHandle input(OpenInputDesktop(0, FALSE, rights)); // Windows gives all of these rights or no handle.
        now.granted = input != nullptr;
        const auto front = GetForegroundWindow();
        DWORD process = 0;
        now.thread = front ? GetWindowThreadProcessId(front, &process) : 0;
        now.process = process;
        now.beneath = takes_our_input(front);
        now.here = seat_.in_front() && seat_.is(desktop);
        now.interruptions = interruptions_ ? interruptions_() : std::nullopt; // Last, so that it counts everything above as well.
        return now;
    }

    static constexpr ACCESS_MASK rights = DESKTOP_READOBJECTS | DESKTOP_ENUMERATE | DESKTOP_WRITEOBJECTS | DESKTOP_HOOKCONTROL;
    InputSeat seat_{rights};
    std::function<std::optional<std::uint32_t>()> interruptions_; // On that very desktop.
};

} // namespace

std::unique_ptr<InputDesk> windows_input_desk() { return std::make_unique<WindowsDesk>(); }
std::unique_ptr<FocusSource> windows_focus() { return std::make_unique<WindowsFocus>(); }
std::unique_ptr<KeyWatch> windows_keys() { return std::make_unique<WindowsKeys>(); }

} // namespace frontera::secure_console
