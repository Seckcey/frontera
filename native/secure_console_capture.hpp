#pragma once

// Takes pictures of the lock and sign-in screens for one attempt, from inside the session, and compares the sign-in page.
// One picture at a time, on a thread of its own, so that a Windows call that hangs can never hold up a Stop. A picture belongs
// to the screen that was current when it began, and is thrown away if anything changed before it is handed over. It is never
// given to another screen. Nothing here decides who may look.

#include "secure_console_observation.hpp"
#include "secure_console_page.hpp"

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
    staff_console::Stamp stamp;
    std::uint32_t context = 0;
    LayoutIdentity layout;
    std::uint32_t number = 0;
    std::uint64_t began_ms = 0;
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
    virtual bool copy(const LayoutIdentity& layout, Picture& into) = 0; // A new copy of the whole display, each time.
    virtual std::optional<FocusShape> focus(const LayoutIdentity& layout) = 0;
};
std::unique_ptr<ScreenSource> windows_screen_source();

struct CaptureResult {
    CaptureRef ref;
    bool taken = false;                // False also when something changed while it was being taken.
    std::optional<PageReport> page;    // Only for the sign-in page.
};

class ProtectedCapture {
public:
    // Says whether this work still belongs to the current screen: viewing allowed, Stop covered, facts fresh. Asked from both
    // threads, before and after each copy and again when the picture is handed over.
    using Current = std::function<bool(const CaptureRef&)>;

    ProtectedCapture(std::unique_ptr<ScreenSource> source, Current current);
    ~ProtectedCapture(); // Gives up on a hung call after a moment. Then only the end of this process returns its memory.
    ProtectedCapture(const ProtectedCapture&) = delete;
    ProtectedCapture& operator=(const ProtectedCapture&) = delete;

    bool begin(const CaptureRef& ref, bool sign_in_page); // False while another one is in progress or waits to be given back.
    std::optional<CaptureResult> finished(); // Once for each picture.
    // The pixels, if this is still the picture's own screen. Otherwise they are wiped. Either way it is given back.
    std::optional<Picture> hand_over(const CaptureRef& ref);
    void discard(const CaptureRef& ref);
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
