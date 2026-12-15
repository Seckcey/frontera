#pragma once

#include "tunnel_smoke_profile.hpp"
#include "tunnel_integrated_protocol.hpp"

#include <functional>

namespace frontera::tunnel_integrated {

std::optional<h2::Clocks> clock_sample();

inline constexpr UINT pipe_revoke_message = WM_APP + 41;

enum class InputState { open, eof, malformed, failed };

struct WriteReceipt {
    unsigned id;
    h2::Clocks completed;
    std::optional<Time> observed;
};

struct InputRecord {
    std::string wire;
    Time arrived;
};

// Dedicated anonymous-pipe reader and writer. Neither ReadFile nor WriteFile runs on the panel STA.
class ChildPipe {
public:
    ChildPipe();
    ~ChildPipe();
    ChildPipe(const ChildPipe&) = delete;
    ChildPipe& operator=(const ChildPipe&) = delete;

    bool start();
    HANDLE wake() const;
    void target(HWND panel);
    void bind(std::string_view attempt, std::string_view run);
    std::optional<InputRecord> read();
    std::optional<Instruction> take_urgent();
    std::optional<std::string> take_button_proof();
    bool claim_generic_stop();
    std::optional<WriteReceipt> receipt();
    InputState input_state() const;
    bool write_failed() const;
    bool authorization_failed() const;
    bool revoke_requested() const;
    void revoke_ordinary();

    bool send(std::string wire, Time deadline, bool cleanup, unsigned id = 0, std::function<bool()> visible = {});

private:
    struct Shared;
    static unsigned __stdcall read_thread(void* argument);
    static unsigned __stdcall write_thread(void* argument);

    std::shared_ptr<Shared> state_;
    tunnel_smoke::Handle reader_, writer_;
};

} // namespace frontera::tunnel_integrated
