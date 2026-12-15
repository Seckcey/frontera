#pragma once

#include "tunnel_panel_pipe.hpp"

namespace frontera::tunnel_panel {

inline constexpr UINT observe_message = WM_APP + 31;
enum class Notice : WPARAM { show, verify };

struct LinkSignals {
    LinkSignals(HWND window, Time startup) : window(window), deadline(startup) {}

    bool ready() const { return cancellation && approved && done; }
    bool stopped() const { return stopped_at.load() != 0; }

    void stop() {
        Time unset = 0;
        if (stopped_at.compare_exchange_strong(unset, std::max(ticks(), Time{1}))) SetEvent(cancellation.get());
    }

    bool ask(Notice notice) {
        observed = 0;
        return !stopped() && ResetEvent(approved.get()) &&
            PostMessageW(window, observe_message, static_cast<WPARAM>(notice), 0);
    }

    void approve(Time at) {
        observed = at;
        SetEvent(approved.get());
    }

    const HWND window;
    const Handle cancellation{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    const Handle approved{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    const Handle done{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::atomic<Time> deadline;
    std::atomic<Time> stopped_at{0}, observed{0};
};

void run_link(std::shared_ptr<LinkSignals> signals, const Arguments& args, DWORD process, DWORD session, Time dispatched);
int run_panel(HINSTANCE instance, const Arguments& args, Time dispatched);

} // namespace frontera::tunnel_panel
