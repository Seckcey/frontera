#pragma once

// A rig that changes the Windows screen at the worst moments and counts where everything landed. Made-up screens, keys and
// pictures only. It proves the decisions, not Windows' own input queue. That needs the real input code and its own test.

#include "../../../native/staff_console_state.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace frontera::safety {

using namespace staff_console;

enum class CaseId { transition, identity, page, display, stop, expiry, participant_loss };
enum class RaceBarrier { none, queued, before_validation, after_validation, before_delivery, after_delivery };
enum class Verdict { pass, fail, blocked, inconclusive };

// Everything one piece of work belongs to. It never changes after the work is queued.
struct WorkRef {
    Scope scope;
    std::uint32_t helper = 0;
    FrameRef frame; // Its stamp and picture.
    std::uint32_t context = 0;
    std::uint32_t operation = 0;
    std::uint32_t target = 0; // The marker that the picture showed.
};

struct MarkerEvent { Effect effect = Effect::none; std::uint32_t slot = 0; };

struct Marker {
    std::uint32_t identity = 0;
    int accepted = 0, refused = 0, holds = 0;
    bool stopped = false;
};

struct CaseResult {
    CaseId id{};
    RaceBarrier barrier = RaceBarrier::none;
    int iteration = 0;
    Verdict verdict = Verdict::inconclusive;
    std::string reason; // A fixed phrase from the rig. Never data from the machine.
    std::uint64_t elapsed_us = 0;
    std::uint32_t generations = 0;
    int unexpected_deliveries = 0, stale_paints = 0, redirected_releases = 0, outstanding = 0;
    bool cleaned = false;
};

// Two ordinary windows on a private desktop, numbered one and two. Each counts for itself what reaches it, accepts only
// events addressed to it and has a working Stop button. The creating thread uses that desktop until this is destroyed.
class Markers {
public:
    Markers();
    ~Markers();
    Markers(const Markers&) = delete;
    Markers& operator=(const Markers&) = delete;

    // Whether marker `at` accepted an event addressed to `intended`. Empty when nobody can tell.
    std::optional<bool> send(std::uint32_t at, std::uint32_t intended, MarkerEvent event);
    std::optional<Marker> read(std::uint32_t at);
    bool press_stop(std::uint32_t at);
    void reset();

private:
    struct Ui;
    std::unique_ptr<Ui> ui_;
};

// What a careful input adapter does. Each switch turned off is a known mistake that the rig must catch.
struct Adapter {
    bool validates = true;        // Checks the screen again before delivering.
    bool addresses = true;        // Addresses the marker that the picture showed, not whichever is in front.
    bool releases_at_home = true; // Releases held keys where they were pressed.
    bool admits_doubt = true;     // Reports a delivery that nobody can vouch for.
};

CaseResult run_transition(Markers& markers, RaceBarrier barrier, int iteration, const Adapter& adapter = {});

const char* name(CaseId id);
const char* name(RaceBarrier barrier);
const char* name(Verdict verdict);
// One JSON object for each result. False when the file could not be written completely.
bool write_results(const wchar_t* path, const std::vector<CaseResult>& results);

} // namespace frontera::safety
