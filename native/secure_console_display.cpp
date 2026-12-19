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

// Locked, or nobody has signed in. Only an answer that says so counts.
Wake protected_session() {
    WTSINFOEXW* info = nullptr;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx, reinterpret_cast<wchar_t**>(&info), &bytes) || !info) return Wake::unknown;
    auto result = Wake::unknown;
    if (bytes >= sizeof(WTSINFOEXW) && info->Level == 1) {
        const auto& level = info->Data.WTSInfoExLevel1;
        if (level.SessionFlags == WTS_SESSIONSTATE_LOCK || (!level.UserName[0] && level.SessionState == WTSConnected)) result = Wake::none;
        else if (level.SessionFlags == WTS_SESSIONSTATE_UNLOCK) result = Wake::unlocked;
    }
    WTSFreeMemory(info);
    return result;
}

// Nothing when the display may be woken right now, and otherwise why not.
Wake refused(Desktop expected, HDESK input, const DisplayState& display, const std::function<bool()>& still) {
    wchar_t name[64]{};
    DWORD bytes = 0;
    BOOL in_front = FALSE, saver = FALSE;
    if (!GetUserObjectInformationW(input, UOI_NAME, name, sizeof(name) - sizeof(wchar_t), &bytes) || !GetUserObjectInformationW(input, UOI_IO, &in_front, sizeof(in_front), &bytes)) return Wake::unknown;
    if (!in_front || classify_desktop(name, true) != expected) return Wake::other_screen;
    if (const auto session = protected_session(); session != Wake::none) return session;
    if (!SystemParametersInfoW(SPI_GETSCREENSAVERRUNNING, 0, &saver, 0)) return Wake::unknown;
    if (saver) return Wake::screen_saver;
    if (display.get() != 0) return display.get() < 0 ? Wake::unknown : Wake::display_on;
    return still() ? Wake::none : Wake::late; // Last, because this one is taken back at once when the Agent changes its mind.
}

// On a thread of its own, with a desktop handle that exists only for this. No other thread has the right to send input.
Wake wake_once(Desktop expected, const std::function<bool()>& still) {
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
        if (const auto why = refused(expected, input, display, still); why != Wake::none) { result = why; return; }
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
    bool begin_wake(Desktop desktop, std::function<bool()> still) override {
        if (thread_.joinable()) return false;
        thread_ = std::thread([state = state_, desktop, still = std::move(still)] { *state = static_cast<int>(wake_once(desktop, still)); });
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
