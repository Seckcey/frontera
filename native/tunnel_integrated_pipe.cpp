#include "tunnel_integrated_pipe.hpp"
#include "tunnel_pipe_fixture.hpp"

#include <atomic>
#include <cstdio>
#include <deque>
#include <io.h>
#include <mutex>
#include <process.h>

namespace frontera::tunnel_integrated {
namespace {

using tunnel_smoke::Handle;
constexpr std::size_t queue_limit = 32;

Handle own_pipe(DWORD kind) {
    const auto original = GetStdHandle(kind);
    if (GetFileType(original) != FILE_TYPE_PIPE || !SetHandleInformation(original, HANDLE_FLAG_INHERIT, 0)) return Handle{};
    const auto process = GetCurrentProcess();
    HANDLE copy = nullptr;
    return DuplicateHandle(process, original, process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS) ? Handle(copy) : Handle{};
}

bool suppress_smoke_diagnostics() {
    // The reused surface prints local smoke diagnostics. Neither it nor WebView
    // inherits a writable reference to the fixture protocol pipe.
    FILE* quiet_out = nullptr;
    FILE* quiet_err = nullptr;
    if (freopen_s(&quiet_out, "NUL", "w", stdout) || freopen_s(&quiet_err, "NUL", "w", stderr)) return false;
    const auto quiet_stdout = reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(quiet_out)));
    const auto quiet_stderr = reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(quiet_err)));
    return SetStdHandle(STD_OUTPUT_HANDLE, quiet_stdout) && SetStdHandle(STD_ERROR_HANDLE, quiet_stderr);
}

} // namespace

std::optional<h2::Clocks> clock_sample() { return tunnel_pipe_fixture::clock_sample(); }

struct ChildPipe::Shared {
    struct Output {
        std::string wire;
        Time deadline;
        bool cleanup;
        unsigned id;
        std::function<bool()> visible;
    };

    Handle in, out;
    Handle ready{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    Handle outgoing{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    std::mutex mutex;
    std::deque<InputRecord> input;
    std::deque<Output> output;
    std::deque<WriteReceipt> receipts;
    std::string attempt, run;
    std::optional<Instruction> urgent;
    HostStopOrder stop_order;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
    bool fault_received = false;
#endif
    std::atomic<HWND> panel = nullptr;
    std::atomic<InputState> reader_state = InputState::open;
    std::atomic_bool shutdown = false, ordinary_revoked = false, writer_failed = false, auth_failed = false, requested = false;

    void signal_urgent() {
        requested = true;
        if (const auto window = panel.load()) PostMessageW(window, pipe_revoke_message, 0, 0);
        SetEvent(ready.get());
    }

    bool put(std::string_view wire) {
        const auto arrived = clock_sample();
        if (!arrived) return false;
        bool priority = false;
        {
            const std::lock_guard lock(mutex);
            const auto control = instruction(wire, attempt, run);
            priority = control && urgent_instruction(control->kind);
            if (control && control->kind == Instruction::host_stop) {
                if (!stop_order.request(control->button_nonce)) return false;
            } else if (priority) {
                stop_order.veto_new_button();
                if (!urgent) urgent = control->kind;
            } else {
                if (wire.starts_with("FTP3 HOST_STOP ") || wire == "FTP3 HOST_STOP\n") return false;
#ifdef FRONTERA_TUNNEL_FAULT_FIXTURE
                if (!control && (wire.starts_with("FTP3 FAULT ") || wire == "FTP3 FAULT\n")) return false;
                if (control && control->kind == Instruction::fault) {
                    if (fault_received || ordinary_revoked) return false;
                    fault_received = true;
                }
#endif
                if (input.size() == queue_limit) return false;
                input.push_back({std::string(wire), arrived->mono});
            }
            if (priority) {
                requested = true;
                ordinary_revoked = true;
                std::erase_if(output, [](const auto& item) { return !item.cleanup; });
            }
        }
        if (priority) signal_urgent();
        else SetEvent(ready.get());
        return true;
    }

    void read_loop() {
        LineReader lines;
        while (!shutdown) {
            std::array<char, 512> buffer{};
            DWORD read = 0;
            const bool read_ok = ReadFile(in.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr) != FALSE;
            if (!read_ok || !read) {
                if (shutdown) return;
                const auto error = read_ok ? ERROR_BROKEN_PIPE : GetLastError();
                reader_state = error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED
                    ? (lines.at_boundary() ? InputState::eof : InputState::malformed) : InputState::failed;
                break;
            }
            if (!lines.append({buffer.data(), read}, [this](auto wire) { return put(wire); })) {
                reader_state = InputState::malformed;
                break;
            }
        }
        if (!shutdown) signal_urgent();
    }

    std::optional<Output> next() {
        const std::lock_guard lock(mutex);
        if (output.empty()) return {};
        auto result = std::move(output.front());
        output.pop_front();
        return result;
    }

    bool publish(WriteReceipt result) {
        if (!result.id) return true;
        {
            const std::lock_guard lock(mutex);
            if (receipts.size() == queue_limit) return false;
            receipts.push_back(result);
        }
        SetEvent(ready.get());
        return true;
    }

    bool write_one(const Output& item) {
        const bool visible = !item.visible || item.visible();
        const auto before = clock_sample();
        if (ordinary_revoked && !item.cleanup) return true;
        if (!visible || !before || before->mono >= item.deadline) return late(item);
        DWORD written = 0;
        if (!WriteFile(out.get(), item.wire.data(), static_cast<DWORD>(item.wire.size()), &written, nullptr) ||
            written != item.wire.size()) return false;
        const auto after = clock_sample();
        if (!after || after->mono < before->mono || after->mono >= item.deadline || after->unix_ms < before->unix_ms) return late(item);
        return publish({item.id, *after, item.visible ? std::optional(before->mono) : std::nullopt});
    }

    bool late(const Output& item) {
        if (item.cleanup) return false;
        auth_failed = true;
        ordinary_revoked = true;
        signal_urgent();
        return true;
    }

    void write_loop() {
        while (!shutdown) {
            const auto item = next();
            if (!item) {
                if (WaitForSingleObject(outgoing.get(), INFINITE) == WAIT_OBJECT_0) continue;
            } else if (write_one(*item)) continue;
            if (!shutdown) {
                writer_failed = true;
                signal_urgent();
            }
            return;
        }
    }
};

ChildPipe::ChildPipe() : state_(std::make_shared<Shared>()) {}

ChildPipe::~ChildPipe() {
    state_->panel = nullptr;
    state_->shutdown = true;
    if (state_->outgoing) SetEvent(state_->outgoing.get());
    for (const auto thread : {reader_.get(), writer_.get()}) {
        if (thread) {
            CancelSynchronousIo(thread);
            WaitForSingleObject(thread, 200);
        }
    }
}

unsigned __stdcall ChildPipe::read_thread(void* argument) {
    const std::unique_ptr<std::shared_ptr<Shared>> state(static_cast<std::shared_ptr<Shared>*>(argument));
    (*state)->read_loop();
    return 0;
}

unsigned __stdcall ChildPipe::write_thread(void* argument) {
    const std::unique_ptr<std::shared_ptr<Shared>> state(static_cast<std::shared_ptr<Shared>*>(argument));
    (*state)->write_loop();
    return 0;
}

bool ChildPipe::start() {
    if (!state_->ready || !state_->outgoing || GetStdHandle(STD_INPUT_HANDLE) == GetStdHandle(STD_OUTPUT_HANDLE)) return false;
    state_->in = own_pipe(STD_INPUT_HANDLE);
    state_->out = own_pipe(STD_OUTPUT_HANDLE);
    if (!state_->in || !state_->out || !suppress_smoke_diagnostics()) return false;
    const auto spawn = [this](unsigned (__stdcall* worker)(void*)) {
        auto* argument = new std::shared_ptr<Shared>(state_);
        const auto thread = _beginthreadex(nullptr, 0, worker, argument, 0, nullptr);
        if (!thread) delete argument;
        return Handle(reinterpret_cast<HANDLE>(thread));
    };
    reader_ = spawn(read_thread);
    writer_ = spawn(write_thread);
    return reader_ && writer_;
}

HANDLE ChildPipe::wake() const { return state_->ready.get(); }
void ChildPipe::target(HWND panel) { state_->panel = panel; }
InputState ChildPipe::input_state() const { return state_->reader_state; }
bool ChildPipe::write_failed() const { return state_->writer_failed; }
bool ChildPipe::authorization_failed() const { return state_->auth_failed; }
bool ChildPipe::revoke_requested() const { return state_->requested; }

void ChildPipe::bind(std::string_view attempt, std::string_view run) {
    const std::lock_guard lock(state_->mutex);
    state_->attempt = attempt;
    state_->run = run;
}

std::optional<InputRecord> ChildPipe::read() {
    const std::lock_guard lock(state_->mutex);
    if (state_->input.empty()) return {};
    auto wire = std::move(state_->input.front());
    state_->input.pop_front();
    return wire;
}

std::optional<Instruction> ChildPipe::take_urgent() {
    const std::lock_guard lock(state_->mutex);
    if (state_->stop_order.dispatch()) return Instruction::host_stop;
    return std::exchange(state_->urgent, std::nullopt);
}

std::optional<std::string> ChildPipe::take_button_proof() {
    const std::lock_guard lock(state_->mutex);
    return state_->stop_order.button_handler();
}

bool ChildPipe::claim_generic_stop() {
    const std::lock_guard lock(state_->mutex);
    return state_->stop_order.claim_generic();
}

std::optional<WriteReceipt> ChildPipe::receipt() {
    const std::lock_guard lock(state_->mutex);
    if (state_->receipts.empty()) return {};
    const auto receipt = state_->receipts.front();
    state_->receipts.pop_front();
    return receipt;
}

void ChildPipe::revoke_ordinary() {
    state_->ordinary_revoked = true;
    const std::lock_guard lock(state_->mutex);
    std::erase_if(state_->output, [](const auto& item) { return !item.cleanup; });
}

bool ChildPipe::send(std::string wire, Time deadline, bool cleanup, unsigned id, std::function<bool()> visible) {
    if (wire.empty() || wire.size() > n2::maximum_frame || wire.back() != '\n' || state_->writer_failed || state_->shutdown) return false;
    {
        const std::lock_guard lock(state_->mutex);
        if ((!cleanup && state_->ordinary_revoked) || state_->output.size() == queue_limit) return false;
        state_->output.push_back({std::move(wire), deadline, cleanup, id, std::move(visible)});
    }
    return SetEvent(state_->outgoing.get()) != FALSE;
}

} // namespace frontera::tunnel_integrated
