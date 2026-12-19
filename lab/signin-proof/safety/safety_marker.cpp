#include "safety_contract.hpp"

#include <windows.h>

#include <array>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace frontera::safety {
namespace {

constexpr UINT deliver_message = WM_APP + 1, read_message = WM_APP + 2, reset_message = WM_APP + 3, stall_message = WM_APP + 4, end_message = WM_APP + 5;
constexpr LRESULT accepted_reply = 1, refused_reply = 2;
constexpr wchar_t class_name[] = L"8West.Frontera.SafetyMarker";

struct Face {
    Marker marker;
    std::set<std::uint32_t> held;
    HWND window = nullptr, stop = nullptr;
    // A caller that stops waiting can be gone when its answer is ready. So the answer stays here, with the question's number.
    std::mutex lock;
    Marker answer;
    std::uint64_t answered = 0;
};

LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM first, LPARAM second) {
    if (message == WM_NCCREATE) SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(second)->lpCreateParams));
    auto* face = reinterpret_cast<Face*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (!face) return DefWindowProcW(window, message, first, second);
    switch (message) {
    case deliver_message: {
        if (static_cast<std::uint32_t>(first) != face->marker.identity) {
            ++face->marker.refused;
            return refused_reply;
        }
        const auto slot = static_cast<std::uint32_t>(LOWORD(second));
        switch (static_cast<Effect>(HIWORD(second))) {
        case Effect::down: face->held.insert(slot); break;
        case Effect::up: face->held.erase(slot); break;
        case Effect::release: face->held.clear(); break;
        case Effect::none: break;
        }
        ++face->marker.accepted;
        face->marker.holds = static_cast<int>(face->held.size());
        return accepted_reply;
    }
    case read_message: {
        const std::scoped_lock held(face->lock);
        face->answer = face->marker;
        face->answered = first;
        return accepted_reply;
    }
    case stall_message:
        Sleep(static_cast<DWORD>(first));
        return 0;
    case reset_message:
        face->marker = {face->marker.identity};
        face->held.clear();
        return accepted_reply;
    case WM_COMMAND:
        if (HIWORD(first) == BN_CLICKED && reinterpret_cast<HWND>(second) == face->stop) face->marker.stopped = true;
        return 0;
    default:
        return DefWindowProcW(window, message, first, second);
    }
}

} // namespace

struct Markers::Ui {
    HDESK before = GetThreadDesktop(GetCurrentThreadId()), desktop = nullptr;
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::array<Face, 2> faces;
    std::thread thread;
    DWORD thread_id = 0;
    bool made = false;
    UINT reply_ms = 0;
    std::uint64_t questions = 0;

    void run() {
        thread_id = GetCurrentThreadId();
        MSG message{};
        PeekMessageW(&message, nullptr, 0, 0, PM_NOREMOVE); // Makes the queue before anyone posts to it.
        const HINSTANCE instance = GetModuleHandleW(nullptr);
        WNDCLASSW kind{};
        kind.lpfnWndProc = procedure;
        kind.hInstance = instance;
        kind.lpszClassName = class_name;
        made = SetThreadDesktop(desktop) && RegisterClassW(&kind);
        for (std::size_t index = 0; made && index < faces.size(); ++index) {
            auto& face = faces[index];
            face.marker.identity = static_cast<std::uint32_t>(index + 1);
            face.window = CreateWindowExW(0, class_name, L"Frontera safety marker", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40 + static_cast<int>(index) * 340, 40, 320, 200,
                                          nullptr, nullptr, instance, &face);
            face.stop = face.window ? CreateWindowExW(0, L"BUTTON", L"Stop", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 20, 20, 120, 40, face.window, nullptr, instance, nullptr) : nullptr;
            made = face.stop != nullptr;
        }
        SetEvent(ready);
        while (made && GetMessageW(&message, nullptr, 0, 0) > 0) {
            if (!message.hwnd && message.message == end_message) break;
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        for (auto& face : faces) if (face.window) DestroyWindow(face.window);
        UnregisterClassW(class_name, instance);
    }

    LRESULT ask(std::uint32_t at, UINT message, WPARAM first, LPARAM second) {
        DWORD_PTR reply = 0;
        if (at < 1 || at > faces.size() || !SendMessageTimeoutW(faces[at - 1].window, message, first, second, SMTO_NORMAL | SMTO_ERRORONEXIT, reply_ms, &reply)) return 0;
        return static_cast<LRESULT>(reply);
    }

    void close() {
        if (thread.joinable()) {
            if (made) PostThreadMessageW(thread_id, end_message, 0, 0);
            thread.join();
        }
        if (desktop) {
            SetThreadDesktop(before);
            CloseDesktop(desktop);
        }
        if (ready) CloseHandle(ready);
    }
};

Markers::Markers(std::uint32_t reply_ms) : ui_(std::make_unique<Ui>()) {
    ui_->reply_ms = reply_ms;
    const auto name = L"FronteraSafety-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    ui_->desktop = CreateDesktopW(name.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (ui_->ready && ui_->desktop && SetThreadDesktop(ui_->desktop)) {
        ui_->thread = std::thread([ui = ui_.get()] { ui->run(); });
        WaitForSingleObject(ui_->ready, INFINITE);
    }
    if (ui_->made) return;
    ui_->close();
    throw std::runtime_error("The safety markers could not be shown");
}

Markers::~Markers() { ui_->close(); }

std::optional<bool> Markers::send(std::uint32_t at, std::uint32_t intended, MarkerEvent event) {
    const auto reply = ui_->ask(at, deliver_message, intended, MAKELPARAM(event.slot, event.effect));
    if (!reply) return std::nullopt;
    return reply == accepted_reply;
}

std::optional<Marker> Markers::read(std::uint32_t at) {
    const auto question = ++ui_->questions;
    if (ui_->ask(at, read_message, static_cast<WPARAM>(question), 0) != accepted_reply) return std::nullopt;
    auto& face = ui_->faces[at - 1];
    const std::scoped_lock held(face.lock);
    if (face.answered != question) return std::nullopt;
    return face.answer;
}

bool Markers::press_stop(std::uint32_t at) {
    if (at < 1 || at > ui_->faces.size()) return false;
    DWORD_PTR reply = 0;
    if (!SendMessageTimeoutW(ui_->faces[at - 1].stop, BM_CLICK, 0, 0, SMTO_NORMAL, ui_->reply_ms, &reply)) return false;
    const auto marker = read(at);
    return marker && marker->stopped;
}

void Markers::stall(std::uint32_t at, std::uint32_t milliseconds) {
    if (at >= 1 && at <= ui_->faces.size()) SendNotifyMessageW(ui_->faces[at - 1].window, stall_message, milliseconds, 0); // In order with the questions.
}

void Markers::reset() {
    for (std::uint32_t at = 1; at <= ui_->faces.size(); ++at)
        if (ui_->ask(at, reset_message, 0, 0) != accepted_reply) throw std::runtime_error("A safety marker does not answer");
}

} // namespace frontera::safety
