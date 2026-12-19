// The only two things that a helper does to a PC: it wakes the display with one event that moves nothing, and it asks Windows to
// leave the display on. While a display is off, Windows draws so rarely that no picture of it can be recent enough.

#include "secure_console_helper.hpp"

#include <powrprof.h>
#include <wtsapi32.h>

#include <thread>

#pragma comment(lib, "powrprof.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace frontera::secure_console {
namespace {

using agent_link::Wake;

// What Windows itself says about the display while this exists. The first answer comes right after asking.
class DisplayState {
public:
    DisplayState() {
        parameters_ = {[](PVOID self, ULONG type, PVOID data) -> ULONG {
            const auto* setting = static_cast<const POWERBROADCAST_SETTING*>(data);
            if (type == PBT_POWERSETTINGCHANGE && setting && setting->DataLength == sizeof(DWORD)) {
                auto& it = *static_cast<DisplayState*>(self);
                it.state_ = static_cast<int>(*reinterpret_cast<const DWORD*>(setting->Data));
                SetEvent(it.heard_);
            }
            return NO_ERROR;
        }, this};
        if (PowerSettingRegisterNotification(&GUID_CONSOLE_DISPLAY_STATE, DEVICE_NOTIFY_CALLBACK, &parameters_, &registration_) != ERROR_SUCCESS) registration_ = nullptr;
        if (registration_) WaitForSingleObject(heard_, 100);
    }
    ~DisplayState() {
        if (registration_) PowerSettingUnregisterNotification(registration_); // Waits for a call that is going on.
        CloseHandle(heard_);
    }
    DisplayState(const DisplayState&) = delete;
    DisplayState& operator=(const DisplayState&) = delete;
    int get() const { return state_; } // 0 off, 1 on, 2 dimmed, below zero when nobody has said.

private:
    HANDLE heard_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    std::atomic<int> state_{-1};
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS parameters_{};
    HPOWERNOTIFY registration_ = nullptr;
};

// Nothing when exactly this session has the physical console, and is as the Agent has described it. The Agent judges the same facts
// with more behind it. This only makes sure that none of them has changed on the way here.
Wake another_session(const WakeFor& screen) {
    const auto value = [](WTS_INFO_CLASS what, DWORD least, auto&& use) {
        wchar_t* data = nullptr;
        DWORD bytes = 0;
        if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, what, &data, &bytes) || !data) return Wake::unknown;
        const auto result = bytes >= least ? use(data) : Wake::unknown;
        WTSFreeMemory(data);
        return result;
    };
    DWORD own = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &own)) return Wake::unknown;
    if (own != screen.session || WTSGetActiveConsoleSessionId() != screen.session) return Wake::other_screen;
    const auto local = value(WTSClientProtocolType, sizeof(USHORT), [](const wchar_t* data) { return *reinterpret_cast<const USHORT*>(data) == 0 ? Wake::none : Wake::other_screen; });
    if (local != Wake::none) return local;
    const auto state = value(WTSSessionInfoEx, sizeof(WTSINFOEXW), [&](const wchar_t* data) {
        const auto& info = *reinterpret_cast<const WTSINFOEXW*>(data);
        const auto& level = info.Data.WTSInfoExLevel1;
        if (info.Level != 1 || level.SessionId != screen.session) return Wake::unknown;
        const bool somebody = level.UserName[0] != 0;
        if (screen.prelogon) return !somebody && level.SessionState == WTSConnected ? Wake::none : Wake::other_screen;
        if (!somebody || level.SessionState != WTSActive) return Wake::other_screen;
        return level.SessionFlags == WTS_SESSIONSTATE_LOCK ? Wake::none : level.SessionFlags == WTS_SESSIONSTATE_UNLOCK ? Wake::unlocked : Wake::unknown;
    });
    if (state != Wake::none) return state;
    return WTSGetActiveConsoleSessionId() == screen.session ? Wake::none : Wake::other_screen;
}

// Nothing when the display may be woken right now, and otherwise why not.
Wake refused(const WakeFor& screen, HDESK input, const DisplayState& display, const std::function<bool()>& still) {
    BOOL saver = FALSE, in_front = FALSE;
    if (const auto session = another_session(screen); session != Wake::none) return session;
    if (!SystemParametersInfoW(SPI_GETSCREENSAVERRUNNING, 0, &saver, 0)) return Wake::unknown;
    if (saver) return Wake::screen_saver;
    if (display.get() != 0) return display.get() < 0 ? Wake::unknown : Wake::display_on;
    // These two last, because they can change in an instant. The Agent takes its word back at once when it changes its mind.
    wchar_t name[64]{};
    DWORD bytes = 0;
    if (!GetUserObjectInformationW(input, UOI_NAME, name, sizeof(name) - sizeof(wchar_t), &bytes) || !GetUserObjectInformationW(input, UOI_IO, &in_front, sizeof(in_front), &bytes)) return Wake::unknown;
    if (!in_front || classify_desktop(name, true) != screen.desktop) return Wake::other_screen;
    return still() ? Wake::none : Wake::late;
}

// On a thread of its own, with a desktop handle that exists only for this. No other thread has the right to send input.
Wake wake_once(const WakeFor& screen, const std::function<bool()>& still) {
    if (!still()) return Wake::late;
    const DisplayState display;
    const HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_JOURNALPLAYBACK);
    if (!input) return Wake::unknown;
    auto result = Wake::refused;
    std::thread([&] { // It has to end before its desktop can be closed.
        if (!SetThreadDesktop(input)) return;
        INPUT nothing{};
        nothing.type = INPUT_MOUSE;
        nothing.mi.dwFlags = MOUSEEVENTF_MOVE; // By nothing in both directions. Fixed here, and nobody can ask for another one.
        if (const auto why = refused(screen, input, display, still); why != Wake::none) { result = why; return; }
        if (SendInput(1, &nothing, sizeof(nothing)) == 1) result = Wake::sent;
    }).join();
    CloseDesktop(input);
    return result;
}

class WindowsDisplay final : public DisplayPort {
public:
    ~WindowsDisplay() override {
        keep(false);
        if (!thread_.joinable()) return;
        if (idle()) thread_.join(); else thread_.detach(); // It holds nothing of this object.
    }
    bool begin_wake(const WakeFor& screen, std::function<bool()> still) override {
        if (thread_.joinable()) return false;
        thread_ = std::thread([state = state_, screen, still = std::move(still)] { *state = static_cast<int>(wake_once(screen, still)); });
        return true;
    }
    std::optional<Wake> finished() override {
        if (told_ || !thread_.joinable() || !*state_) return std::nullopt;
        told_ = true;
        return static_cast<Wake>(state_->load());
    }
    bool idle() const override { return !thread_.joinable() || *state_ != 0; }
    bool keep(bool on) override {
        if (on && !request_) {
            wchar_t why[] = L"Remote support is showing this screen";
            REASON_CONTEXT reason{};
            reason.Version = POWER_REQUEST_CONTEXT_VERSION;
            reason.Flags = POWER_REQUEST_CONTEXT_SIMPLE_STRING;
            reason.Reason.SimpleReasonString = why;
            const HANDLE made = PowerCreateRequest(&reason);
            if (made != INVALID_HANDLE_VALUE && PowerSetRequest(made, PowerRequestDisplayRequired)) request_ = made;
            else if (made != INVALID_HANDLE_VALUE) CloseHandle(made);
        }
        if (!on && request_) {
            PowerClearRequest(request_, PowerRequestDisplayRequired);
            if (CloseHandle(request_)) request_ = nullptr; // Closing it ends it as well.
        }
        return request_ != nullptr;
    }

private:
    std::shared_ptr<std::atomic<int>> state_ = std::make_shared<std::atomic<int>>(0);
    std::thread thread_;
    HANDLE request_ = nullptr;
    bool told_ = false;
};

} // namespace

std::unique_ptr<DisplayPort> windows_display() { return std::make_unique<WindowsDisplay>(); }

} // namespace frontera::secure_console
