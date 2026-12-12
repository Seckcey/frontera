#pragma once

#include "desktop.hpp"
#include "session_protocol.hpp"

#include <atomic>
#include <functional>
#include <memory>

namespace frontera::managed {

class SessionLink {
public:
    SessionLink();
    ~SessionLink();
    SessionLink(const SessionLink&) = delete;
    SessionLink& operator=(const SessionLink&) = delete;

    bool start(HWND window, UINT pending_message, UINT ended_message, Opening opening);
    bool dispatch(const std::function<bool(const Command&)>& accept);
    bool current() const;
    void stop();

private:
    struct State;
    std::atomic<std::shared_ptr<State>> state_{};
    bool started_ = false;
};

} // namespace frontera::managed
