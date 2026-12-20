#pragma once

// Takes pictures of the lock and sign-in screens for one attempt, from inside the session, and compares the sign-in page.
// One picture at a time, on a thread of its own, so that a Windows call that hangs can never hold up a Stop. A picture belongs
// to the screen that was current when it began, and is thrown away if anything changed before it is handed over. It is never
// given to another screen. Nothing here decides who may look.

#include "secure_console_observation.hpp"
#include "secure_console_page.hpp"

#define NOMINMAX
#include <windows.h>

#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

namespace frontera::secure_console {

// Everything that one picture belongs to.
struct CaptureRef {
    staff_console::Scope scope;
    std::uint32_t session = 0, helper = 0;
    Desktop desktop = Desktop::other; // Where it was allowed. Windows moving on to another one ends it.
    staff_console::Stamp stamp;
    std::uint32_t context = 0;
    LayoutIdentity layout;
    std::uint32_t number = 0;
    std::uint64_t began_ms = 0;
    std::uint64_t until = 0; // When this one picture ends, on the clock of whoever gave leave. Nothing ever changes it, and leave can end sooner.
    bool operator==(const CaptureRef&) const = default;
};

// Pixels that wipe themselves. BGRA, row after row without gaps.
class Picture {
public:
    Picture() = default;
    ~Picture() { clear(); }
    Picture(const Picture&) = delete;
    Picture& operator=(const Picture&) = delete;
    Picture(Picture&& other) noexcept { *this = std::move(other); }
    Picture& operator=(Picture&& other) noexcept;

    bool reserve(std::uint32_t width, std::uint32_t height); // False outside the limits.
    void clear() noexcept;
    std::uint32_t width() const { return width_; }
    std::uint32_t height() const { return height_; }
    std::span<std::uint8_t> pixels() { return pixels_; }
    std::span<const std::uint8_t> pixels() const { return pixels_; }
    explicit operator bool() const { return !pixels_.empty(); }

private:
    std::uint32_t width_ = 0, height_ = 0;
    std::vector<std::uint8_t> pixels_;
};

// The two things read from Windows. Both run on the capture thread. A source that cannot give all of it gives nothing.
class ScreenSource {
public:
    virtual ~ScreenSource() = default;
    virtual bool enter(const CaptureRef& ref) = 0; // Settles on the expected desktop for one whole picture. It never moves along within it.
    virtual bool steady() = 0;                     // That desktop has had the input ever since. Away and back again is not steady.
    virtual std::function<bool()> unbroken() = 0;  // The same question about this one picture, for later and from any thread.
    virtual bool copy(const LayoutIdentity& layout, Picture& into) = 0; // A new copy of the whole display, each time.
    virtual std::optional<FocusShape> focus(const LayoutIdentity& layout) = 0;
};

// Which control has the keyboard: its number, its kind and its place. Never its name, its value or any text. It belongs to one
// thread, and to the desktop that this thread is on when it is made.
// What can be seen after something went into a text box.
struct FocusReading {
    std::optional<FocusShape> shape; // What has the keyboard, also when nobody can use it. Nothing when Windows would not say.
    // Only asked for when no text box has the keyboard.
    bool answered = false;           // The page itself was there to say so, and not only Windows in its place.
    bool closed = false;             // The text box that was read last says that it is gone, shut or hidden.
};

class FocusReader {
public:
    FocusReader(); // Connecting takes a while.
    ~FocusReader();
    FocusReader(const FocusReader&) = delete;
    FocusReader& operator=(const FocusReader&) = delete;
    std::optional<FocusShape> read(const LayoutIdentity& layout); // Nothing when Windows would not say, or when nobody can use it.
    FocusReading after(const LayoutIdentity& layout);

private:
    struct Parts;
    std::unique_ptr<Parts> parts_;
};

// Goes up whenever the input moves to another desktop or another window comes to the front, also when all is as before right afterwards.
// Nothing when Windows does not say it in a moment. Empty when nobody can watch this desktop.
std::function<std::optional<std::uint32_t>()> watch_interruptions(HDESK desktop);

struct DrawingCalls { // Tests replace one to make it fail.
    decltype(&BitBlt) copy = BitBlt;
    decltype(&GdiFlush) flush = GdiFlush;
};
std::unique_ptr<ScreenSource> windows_screen_source(const DrawingCalls& calls = {});

struct CaptureResult {
    CaptureRef ref;
    bool taken = false;                // False also when something changed while it was being taken.
    std::optional<PageReport> page;    // Only for the sign-in page. Empty when the work was no longer current, which says nothing about the page.
};

// What belongs to a picture that was handed over, for whoever types on it later.
struct CaptureWitness {
    std::function<bool()> unbroken;  // Its desktop has had the input ever since. From any thread.
    std::optional<FocusShape> focus; // Only of the sign-in page: what had the keyboard.
};

class ProtectedCapture {
public:
    // Says whether this work still belongs to the current screen: viewing allowed, Stop covered, facts fresh. Asked from both
    // threads, before and after each thing Windows does and again when the picture is handed over. Never asked again once this
    // object is gone, even if a hung call comes back much later.
    using Current = std::function<bool(const CaptureRef&)>;

    ProtectedCapture(std::unique_ptr<ScreenSource> source, Current current);
    // Whatever was allowed is not any more. Every picture that began before this is worthless, also while it is being handed over.
    // Never waits, so the owner calls it first and from any thread.
    void invalidate();
    ~ProtectedCapture(); // Gives up on a hung call after a moment. Then only the end of this process returns its memory.
    ProtectedCapture(const ProtectedCapture&) = delete;
    ProtectedCapture& operator=(const ProtectedCapture&) = delete;

    bool begin(const CaptureRef& ref, bool sign_in_page); // False while another one is in progress or waits to be given back.
    std::optional<CaptureResult> finished(); // Once for each picture.
    // The pixels, if this is still the picture's own screen. Otherwise they are wiped. Either way it is given back.
    std::optional<Picture> hand_over(const CaptureRef& ref, CaptureWitness* witness = nullptr);
    void discard(const CaptureRef& ref);
    // Also wipes the first picture of the page, right away on the capture's own thread. page_forgotten says when that is done.
    bool page_forgotten();
    bool page_may_start_again(); // After the work on the page before has settled. False while a picture is in progress.

    void stop();
    // True once nothing is held here any more. Never true while a Windows call hangs.
    bool given_back(std::uint32_t wait_ms);

private:
    struct Shared;
    static void run(std::shared_ptr<Shared> shared);

    std::shared_ptr<Shared> shared_; // The thread keeps its own share, so it can outlive this object safely.
    std::thread thread_;
};

} // namespace frontera::secure_console
