// The only two things that a helper does to a PC: it wakes the display with one event that moves nothing, and it asks Windows to
// leave the display on. While a display is off, Windows draws so rarely that no picture of it can be recent enough.

#include "secure_console_helper.hpp"

#include <thread>

namespace frontera::secure_console {
namespace {

using agent_link::Wake;

// On a thread of its own, with a desktop handle that exists only for this. No other thread has the right to send input.
Wake wake_once(Desktop expected, const std::function<bool()>& still) {
    if (!still()) return Wake::late;
    BOOL saver = FALSE;
    if (!SystemParametersInfoW(SPI_GETSCREENSAVERRUNNING, 0, &saver, 0)) return Wake::unknown;
    if (saver) return Wake::screen_saver;
    const HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_JOURNALPLAYBACK);
    if (!input) return Wake::unknown;
    auto result = Wake::refused;
    std::thread([&] { // It has to end before its desktop can be closed.
        wchar_t name[64]{};
        DWORD bytes = 0;
        if (!GetUserObjectInformationW(input, UOI_NAME, name, sizeof(name) - sizeof(wchar_t), &bytes) || classify_desktop(name, true) != expected) { result = Wake::other_screen; return; }
        if (!SetThreadDesktop(input)) return;
        INPUT nothing{};
        nothing.type = INPUT_MOUSE;
        nothing.mi.dwFlags = MOUSEEVENTF_MOVE; // By nothing in both directions. Fixed here, and nobody can ask for another one.
        if (!still()) { result = Wake::late; return; }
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
