// Tests for taking one picture at a time: who owns it, when it is thrown away, and what happens when Windows hangs.
// Uses made-up screens, and ends with one short passive look at this PC's own desktop, of which nothing is kept or shown.

#include "../../../native/secure_console_capture.hpp"

#define NOMINMAX
#include <windows.h>

#include <atomic>
#include <iostream>
#include <stdexcept>

using namespace frontera;
using namespace frontera::secure_console;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

const staff_console::Scope scope{"attempt", "connection", "binding", 1, 2'000'000};
const LayoutIdentity layout{1, 0, 1, L"monitor", 0, 0, 320, 200, 1, 96};

// What is in front, and the hook that changes it in the middle of something.
struct Stage {
    std::atomic<int> front{1}, switches{0}; // What is in front, and how often that changed.
    std::atomic<bool> allowed{true}, fails{false}, hangs{false};
    std::function<void(const char*)> at = [](const char*) {}; // Called on the capture thread.
    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr), hanging = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<int> live{0};
    ~Stage() { CloseHandle(release); CloseHandle(hanging); }
};

class Screen final : public ScreenSource {
public:
    explicit Screen(std::shared_ptr<Stage> stage) : stage_(std::move(stage)) { ++stage_->live; }
    bool enter(const CaptureRef& ref) override { settled_ = stage_->switches; return ref.desktop == Desktop::winlogon; }
    bool steady() override { return settled_ == stage_->switches; }
    std::function<bool()> unbroken() override { return [stage = stage_, settled = settled_] { stage->at("last look"); return settled == stage->switches; }; }
    ~Screen() override { --stage_->live; }
    bool copy(const LayoutIdentity& wanted, Picture& into) override {
        stage_->at("before copy");
        if (stage_->hangs) { SetEvent(stage_->hanging); WaitForSingleObject(stage_->release, INFINITE); }
        if (stage_->fails || !into.reserve(wanted.width, wanted.height)) return false;
        const auto pixels = into.pixels();
        std::fill(pixels.begin(), pixels.begin() + pixels.size() / 2, static_cast<std::uint8_t>(stage_->front * 40));
        stage_->at("during copy");
        std::fill(pixels.begin() + pixels.size() / 2, pixels.end(), static_cast<std::uint8_t>(stage_->front * 40));
        stage_->at("after copy");
        return true;
    }
    std::optional<FocusShape> focus(const LayoutIdentity&) override {
        return FocusShape{7, {42, stage_->front}, 50004, true, true, {100, 100, 200, 130}};
    }

private:
    std::shared_ptr<Stage> stage_;
    int settled_ = -1;
};

struct Rig {
    std::shared_ptr<Stage> stage = std::make_shared<Stage>();
    std::atomic<std::uint32_t> generation{1};
    std::unique_ptr<ProtectedCapture> capture;
    std::uint32_t number = 0;

    Rig() {
        capture = std::make_unique<ProtectedCapture>(std::make_unique<Screen>(stage), [this](const CaptureRef& ref) { return stage->allowed && ref.stamp.generation == generation; });
    }
    CaptureRef next() { return {scope, 2, 5, Desktop::winlogon, {generation, 1}, 1, layout, ++number, GetTickCount64()}; }
    CaptureResult wait() {
        for (const auto until = GetTickCount64() + 5'000; GetTickCount64() < until; Sleep(0)) if (auto result = capture->finished()) return *result;
        throw std::runtime_error("A picture never finished");
    }
};

bool is_from(const Picture& picture, int screen) {
    const auto pixels = picture.pixels();
    return picture && std::all_of(pixels.begin(), pixels.end(), [&](std::uint8_t byte) { return byte == screen * 40; });
}

void one_at_a_time() {
    Rig rig;
    check(!rig.capture->begin({}, false), "a picture needs a number");
    const auto ref = rig.next();
    check(rig.capture->begin(ref, false) && !rig.capture->begin(rig.next(), false), "one picture at a time");
    const auto result = rig.wait();
    check(result.taken && result.ref == ref && !result.page && !rig.capture->finished(), "it is reported once");
    check(!rig.capture->begin(rig.next(), false), "and keeps its place until it is given back");
    auto other = ref;
    other.number += 100;
    check(!rig.capture->hand_over(other), "another number gets nothing");
    auto picture = rig.capture->hand_over(ref);
    check(picture && is_from(*picture, 1) && !rig.capture->hand_over(ref), "the pixels are handed over once");
    check(rig.capture->given_back(0) && rig.capture->begin(rig.next(), false), "then the next one may begin");
    rig.capture->discard(rig.wait().ref);
    check(rig.capture->given_back(0), "a picture can be given back unused");

    rig.stage->fails = true;
    check(rig.capture->begin(rig.next(), true), "a picture begins");
    const auto failed = rig.wait();
    check(!failed.taken && failed.page && failed.page->comparison == PageComparison::indeterminate && rig.capture->given_back(0), "a failed copy is no picture and no proof of a page");
    rig.stage->fails = false;
    rig.capture->begin(rig.next(), true);
    check(rig.wait().page->comparison == PageComparison::indeterminate, "doubt stays");
    check(rig.capture->page_may_start_again() && rig.capture->begin(rig.next(), true), "until the owner starts again");
    check(!rig.capture->page_may_start_again(), "which waits for a picture in progress");
    const auto first = rig.wait();
    check(first.taken && first.page->comparison == PageComparison::initial, "then there is a first picture");
    rig.capture->discard(first.ref);

    rig.stage->allowed = false;
    rig.capture->begin(rig.next(), true);
    const auto refused = rig.wait();
    check(!refused.taken && !refused.page, "without permission nothing is even looked at");
    auto wrong = rig.next();
    rig.stage->allowed = true;
    wrong.layout.width = 100'000;
    rig.capture->begin(wrong, false);
    check(!rig.wait().taken, "an impossible size is refused");
}

// The screen changes at five moments. The old picture never reaches anyone, and the new screen never carries the old name.
void races() {
    const char* const moments[] = {"queued", "before copy", "during copy", "after copy", "handing over"};
    int thrown_away = 0;
    for (const auto* moment : moments)
        for (int round = 0; round < 100; ++round) {
            Rig rig;
            const bool page = round % 2 == 0, noticed = round % 4 < 2; // Whether the Agent has already told us, or only Windows knows.
            const auto change = [&] { rig.stage->front = 2; ++rig.stage->switches; if (noticed || std::string_view(moment) == "handing over") ++rig.generation; };
            rig.stage->at = [&](const char* here) { if (std::string_view(here) == moment) change(); };
            if (round % 3 == 0) { // Somewhere in the middle of an attempt.
                rig.stage->at = [](const char*) {};
                rig.capture->begin(rig.next(), page);
                rig.capture->discard(rig.wait().ref);
                rig.stage->at = [&](const char* here) { if (std::string_view(here) == moment) change(); };
            }
            const auto ref = rig.next();
            if (std::string_view(moment) == "queued") change();
            check(rig.capture->begin(ref, page), "a picture begins");
            const auto result = rig.wait();
            if (std::string_view(moment) == "handing over") change();
            const auto picture = result.taken ? rig.capture->hand_over(ref) : std::nullopt;
            const bool known = ref.stamp.generation != rig.generation;
            check(!known || !picture, std::string("an old picture is thrown away when the screen changes: ") + moment);
            thrown_away += !picture;
            // A change that only Windows knows is the Agent's to find. A picture in two halves, or with another focus, is still no proof of a page.
            if (page && std::string_view(moment) != "queued" && std::string_view(moment) != "handing over" && result.page)
                check(result.page->comparison == PageComparison::indeterminate || result.page->comparison == PageComparison::changed, std::string("a page that moved is never the same: ") + moment);
            if (page && std::string_view(moment) != "queued" && std::string_view(moment) != "handing over") check(!picture, "nor is its picture used");
            rig.stage->at = [](const char*) {};
            check(rig.capture->given_back(1'000), "nothing is kept");
            rig.capture->page_may_start_again();
            const auto fresh = rig.next();
            check(rig.capture->begin(fresh, page) && rig.wait().taken, "the new screen gets its own");
            const auto shown = rig.capture->hand_over(fresh);
            check(shown && is_from(*shown, 2), "and only its own");
        }
    check(thrown_away >= 300, "the races were run");
}

// Another desktop comes and goes while the Agent has noticed nothing. A picture that spans it is never used, also a first one.
void there_and_back() {
    for (const bool page : {true, false}) for (const bool first : {true, false})
        for (const auto* moment : {"before copy", "during copy", "after copy"}) {
            Rig rig;
            if (!first) { rig.capture->begin(rig.next(), page); rig.capture->discard(rig.wait().ref); }
            rig.stage->at = [&](const char* here) {
                if (std::string_view(here) != moment) return;
                rig.stage->front = 2; ++rig.stage->switches; rig.stage->front = 1; ++rig.stage->switches;
            };
            check(rig.capture->begin(rig.next(), page), "a picture begins");
            const auto spanning = rig.wait();
            check(!spanning.taken && !spanning.page && rig.capture->given_back(0), std::string("a picture that spans two changes is thrown away: ") + moment);
            rig.stage->at = [](const char*) {};
            check(rig.capture->begin(rig.next(), page), "the next begins");
            const auto after = rig.wait();
            check(after.taken && (!page || after.page->comparison == (first ? PageComparison::initial : PageComparison::same)) && (!page || after.page->revision == 1), "and the page's history never saw it");
        }
    {
        Rig rig;
        const auto ref = rig.next();
        rig.capture->begin(ref, true);
        check(rig.wait().taken, "a picture is taken");
        rig.stage->switches += 2;
        check(!rig.capture->hand_over(ref) && rig.capture->given_back(0), "a change after the last look still throws it away");
    }
    for (const auto* change : {"away and back while the owner is asked", "withdrawn while the owner is asked", "withdrawn while Windows is asked", "withdrawn after it began", "nothing"}) {
        auto stage = std::make_shared<Stage>();
        const std::string_view what(change);
        bool handing = false;
        ProtectedCapture* own = nullptr;
        ProtectedCapture capture(std::make_unique<Screen>(stage), [&](const CaptureRef&) {
            if (handing && what == "away and back while the owner is asked") stage->switches += 2;
            if (handing && what == "withdrawn while the owner is asked") own->invalidate(); // And still says yes, because it looked before.
            return true;
        });
        own = &capture;
        const CaptureRef ref{scope, 2, 5, Desktop::winlogon, {1, 1}, 1, layout, 1, GetTickCount64()};
        if (what == "withdrawn after it began") stage->at = [&](const char* here) { if (std::string_view(here) == "during copy") capture.invalidate(); };
        capture.begin(ref, true);
        std::optional<CaptureResult> result;
        for (const auto until = GetTickCount64() + 5'000; !(result = capture.finished()) && GetTickCount64() < until;) Sleep(0);
        check(result && result->taken == (what != "withdrawn after it began") && result->page.has_value() == result->taken, std::string("taken: ") + change);
        if (what == "withdrawn while Windows is asked") stage->at = [&](const char* here) { if (std::string_view(here) == "last look") capture.invalidate(); };
        handing = true;
        check(capture.hand_over(ref).has_value() == (what == "nothing") && capture.given_back(0), std::string("handed over: ") + change);
        handing = false;
        stage->at = [](const char*) {};
        auto next = ref;
        next.number = 2;
        check(capture.begin(next, false), "the next one begins");
        for (result.reset(); !(result = capture.finished());) Sleep(0);
        check(result->taken && capture.hand_over(next), "and is not affected");
    }
    Rig rig;
    auto wrong = rig.next();
    wrong.desktop = Desktop::standard;
    rig.capture->begin(wrong, true);
    const auto refused = rig.wait();
    check(!refused.taken && !refused.page, "another desktop than the allowed one is not looked at");
}

void stops() {
    for (const auto* moment : {"idle", "queued", "before copy", "during copy", "after copy", "finished", "reported"}) {
        Rig rig;
        const std::string_view when(moment);
        CaptureRef ref;
        rig.stage->at = [&](const char* here) { if (when == here) rig.capture->stop(); };
        if (when != "idle") { ref = rig.next(); check(rig.capture->begin(ref, true), "a picture begins"); }
        if (when == "finished") Sleep(20);
        if (when == "reported") check(rig.wait().taken, "reported");
        if (when == "idle" || when == "queued" || when == "finished" || when == "reported") rig.capture->stop();
        check(rig.capture->given_back(2'000) && !rig.stage->live, std::string("a Stop gives everything back: ") + moment);
        check(!rig.capture->finished() && !rig.capture->hand_over(ref) && !rig.capture->begin(rig.next(), false) && !rig.capture->page_may_start_again(), "and nothing works after it");
    }

    // Windows hangs. The Stop returns at once and says honestly that something is still out.
    for (const bool late : {true, false}) {
        auto stage = std::shared_ptr<Stage>();
        const auto gone = std::make_shared<std::atomic<bool>>(false);
        const auto asked_late = std::make_shared<std::atomic<int>>(0);
        {
            Rig rig;
            stage = rig.stage;
            // An owner that writes down when it is asked after it has gone.
            rig.capture = std::make_unique<ProtectedCapture>(std::make_unique<Screen>(stage), [gone, asked_late](const CaptureRef&) { if (*gone) ++*asked_late; return true; });
            stage->hangs = true;
            check(rig.capture->begin(rig.next(), true) && WaitForSingleObject(stage->hanging, 5'000) == WAIT_OBJECT_0, "a copy hangs");
            const auto began = GetTickCount64();
            rig.capture->stop();
            check(GetTickCount64() - began < 100 && !rig.capture->given_back(50) && !rig.capture->finished(), "a Stop does not wait for it, and does not call it clean");
            if (late) { SetEvent(stage->release); check(rig.capture->given_back(2'000) && !rig.capture->finished(), "a copy that ends late is thrown away"); }
            const auto closing = GetTickCount64();
            rig.capture.reset();
            *gone = true;
            check(GetTickCount64() - closing < 1'000, "nor does closing");
        }
        SetEvent(stage->release);
        for (int wait = 0; wait < 400 && stage->live; ++wait) Sleep(5);
        check(!stage->live && !*asked_late, "and the thread ends by itself when Windows answers, without asking anyone");
    }
}

void pictures() {
    Picture picture;
    check(!picture && !picture.reserve(0, 5) && !picture.reserve(100'000, 5) && !picture.reserve(16'384, 16'384) && picture.reserve(4, 3) && picture.pixels().size() == 48, "a picture keeps to the limits");
    picture.pixels()[5] = 9;
    Picture moved(std::move(picture));
    check(!picture && moved.width() == 4 && moved.height() == 3 && moved.pixels()[5] == 9, "it has one owner");
    moved.clear();
    check(!moved && !moved.width(), "and can be wiped");
}

// A passive look at this PC. Nothing is stored, printed or compared with anything known.
void live() {
    SurfaceObserver observer(1);
    const auto seen = observer.read();
    check(seen.has_value(), "this PC can be observed");
    if (!seen->layout) { std::cout << "live capture skipped: not exactly one display\n"; return; }
    std::atomic<bool> allowed{true};
    ProtectedCapture capture(windows_screen_source(), [&](const CaptureRef&) { return allowed.load(); });
    const auto once = [&](std::uint32_t number) {
        check(capture.begin({scope, seen->session, 1, seen->desktop, {1, 1}, 1, *seen->layout, number, GetTickCount64()}, true), "a real picture begins");
        for (const auto until = GetTickCount64() + 10'000; GetTickCount64() < until; Sleep(1)) if (const auto result = capture.finished()) { if (result->taken) capture.discard(result->ref); return *result; }
        throw std::runtime_error("A real picture never finished");
    };
    for (std::uint32_t round = 1; round <= 10; ++round) { once(round); capture.page_may_start_again(); }
    DWORD before = 0, after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &before);
    const auto drawing = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    std::uint64_t slowest = 0;
    int taken = 0;
    for (std::uint32_t round = 11; round <= 110; ++round) {
        const auto began = GetTickCount64();
        taken += once(round).taken;
        slowest = std::max(slowest, GetTickCount64() - began);
        capture.page_may_start_again();
    }
    GetProcessHandleCount(GetCurrentProcess(), &after);
    check(after <= before + 5 && GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS) <= drawing, "a hundred real pictures leave nothing open");
    std::cout << "live capture: " << taken << " of 100 whole pictures of " << seen->layout->width << "x" << seen->layout->height << ", slowest " << slowest << " ms\n";
    capture.stop();
    check(capture.given_back(2'000), "and give everything back");

    // Windows draws in batches. A copy or a flush that fails is no picture.
    for (const int which : {0, 1, 2}) {
        DrawingCalls calls;
        if (which == 1) calls.copy = [](HDC, int, int, int, int, HDC, int, int, DWORD) -> BOOL { return FALSE; };
        if (which == 2) calls.flush = []() -> BOOL { return FALSE; };
        const auto source = windows_screen_source(calls);
        CaptureRef ref{scope, seen->session, 1, seen->desktop, {1, 1}, 1, *seen->layout, 1, GetTickCount64()};
        Picture picture;
        if (source->enter(ref)) check(source->copy(*seen->layout, picture) == (which == 0 && taken > 0), "a failed copy or flush is no picture");
    }
}

} // namespace

int main() {
    try {
        pictures();
        one_at_a_time();
        races();
        there_and_back();
        stops();
        live();
        std::cout << "Frontera protected capture (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera protected capture (native) failed: " << error.what() << '\n';
        return 1;
    }
}
