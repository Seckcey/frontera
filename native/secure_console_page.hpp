#pragma once

// Is the technician still looking at the same sign-in page? Pure: pictures, focus and the time come from the caller.
//
// Typing and a blinking caret change pixels only inside the box that has the keyboard. Windows says which box that is: an
// opaque number, its kind and its place. So the page is the same while that box is the same and every other pixel is exactly
// as it was in the first picture. Anything else is another page. Nothing here asks for a name, a value or any text, and no
// part of a picture leaves this process.

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace frontera::secure_console {

struct Box {
    std::int32_t left = 0, top = 0, right = 0, bottom = 0;
    bool operator==(const Box&) const = default;
};

// What has the keyboard. The identity is the number that Windows gave this control. A text box keeps it as long as it exists.
// Other controls can get a new one at every look, so there it says nothing.
struct FocusShape {
    std::uint32_t process = 0;
    std::vector<std::int32_t> identity;
    std::int32_t kind = 0;
    bool edit = false, masked = false;
    Box box; // In pixels of the picture.
};

// Still the same control with the keyboard. Only a text box may change its inside, so only there the identity is needed.
// Anywhere else every pixel of the page has to stay as it was.
bool same_focus(const FocusShape& left, const FocusShape& right);

struct PageSample {
    std::uint32_t width = 0, height = 0, dpi = 0;
    std::span<const std::uint8_t> pixels; // BGRA, row after row without gaps.
    std::optional<FocusShape> before, after; // Read on both sides of the copy. Empty when Windows would not say.
    std::uint64_t time_ms = 0;               // When the copy began.
};

enum class PageComparison { indeterminate, initial, same, changed };

struct PageReport {
    std::uint64_t sequence = 0, time_ms = 0;
    std::uint32_t revision = 0;
    PageComparison comparison = PageComparison::indeterminate;
};

class PageComparer {
public:
    // Between two comparisons anything may have happened after this long. A slower computer needs a quarter of a second for one at
    // 1920x1080, and before every key the helper looks again at what matters most. The Agent has the same limit.
    static constexpr std::uint64_t gap_ms = 1'000;

    PageComparer() = default;
    ~PageComparer() { forget(); }
    PageComparer(const PageComparer&) = delete;
    PageComparer& operator=(const PageComparer&) = delete;

    PageReport compare(const PageSample& sample);

    // After doubt, nothing is compared until the owner has settled the work on the page before. Then it calls this, and the
    // next good picture is a first one.
    void start_again();

private:
    PageReport doubt(PageReport report);
    void forget() noexcept;

    std::vector<std::uint8_t> first_; // The first picture of this page. It never moves along with later ones.
    std::uint32_t width_ = 0, height_ = 0, dpi_ = 0;
    FocusShape focus_;
    std::uint64_t sequence_ = 0, last_ms_ = 0;
    std::uint32_t revision_ = 0;
    bool open_ = true; // A first picture may be taken now.
};

// The part of the focused box where typing shows, or nothing when it is not a text box of an ordinary size.
std::optional<Box> typing_area(const FocusShape& focus, std::uint32_t width, std::uint32_t height, std::uint32_t dpi);

} // namespace frontera::secure_console
