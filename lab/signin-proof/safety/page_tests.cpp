// Tests for the sign-in page comparison on drawn pages. No real page, name or password.
// Usage: page_tests <page_vectors.txt>

#include "../../../native/secure_console_page.hpp"

#include <algorithm>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>

using namespace frontera::secure_console;

namespace {

int checks = 0;
void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

// A page the way Windows draws it: a background, a name, a field with its frame and line, buttons and tiles.
struct Drawing {
    std::string page = "a", focus = "field";
    int typed = 0;
    bool caret = false;
    std::uint32_t dpi = 96;

    std::uint32_t width = 800, height = 500;
    std::vector<std::uint8_t> pixels;

    int at(int pixels_at_96) const { return static_cast<int>(static_cast<std::int64_t>(pixels_at_96) * dpi / 96); }
    void fill(int left, int top, int right, int bottom, std::uint8_t blue, std::uint8_t green, std::uint8_t red) {
        for (int y = std::max(0, top); y < std::min<int>(height, bottom); ++y)
            for (int x = std::max(0, left); x < std::min<int>(width, right); ++x) {
                auto* pixel = pixels.data() + (std::size_t(y) * width + x) * 4;
                pixel[0] = blue; pixel[1] = green; pixel[2] = red; pixel[3] = 0;
            }
    }
    void mark(int left, int top, int right, int bottom) { fill(at(left), at(top), at(right), at(bottom), 230, 230, 230); }
    void draw() {
        if (page == "small") { width = 640; height = 480; }
        pixels.assign(std::size_t(width) * height * 4, 0);
        for (std::uint32_t y = 0; y < height; ++y) for (std::uint32_t x = 0; x < width; ++x) fill(x, y, x + 1, y + 1, static_cast<std::uint8_t>(90 + x % 97), static_cast<std::uint8_t>(y % 61), 20);
        mark(300, 60, 380, 140);                                                    // The account's picture.
        for (int letter = 0; letter < (page == "b" ? 9 : 5); ++letter) mark(290 + letter * 12, 160, 298 + letter * 12, 172); // Its name.
        const auto box = field_box();
        fill(box.left, box.top, box.right, box.bottom, 40, 28, 20);
        fill(box.left, box.bottom - at(2), box.right, box.bottom, 212, 120, 0);     // The line under the focused field.
        for (int dot = 0; dot < std::min(typed, 22); ++dot) mark(210 + dot * 9, 214, 216 + dot * 9, 220);
        if (!typed) mark(210, 211, 262, 223);                                       // "Password", until something is typed.
        else mark(430, 212, 442, 220);                                              // The eye.
        if (caret) mark(211 + std::min(typed, 22) * 9, 207, 212 + std::min(typed, 22) * 9, 227);
        mark(465, 212, 477, 222);                                                   // The arrow.
        if (page == "method") mark(330, 300, 350, 320);
        if (page == "error") mark(250, 250, 420, 262);
        if (page == "prompt") mark(150, 120, 520, 330);
    }
    Box field_box() const { return {at(200), at(200), at(456), at(232)}; }
    std::optional<FocusShape> shape(const std::string& name) const {
        if (name == "none") return std::nullopt;
        static int looks = 100; // As Windows does, a control that is not a text box gets a new number at every look.
        if (name == "button") return FocusShape{7, {42, 1, ++looks}, 50000, false, false, {at(459), at(204), at(489), at(228)}};
        if (name == "tile") return FocusShape{7, {42, 1, ++looks}, 50007, false, false, {at(20), at(400), at(180), at(460)}};
        return FocusShape{7, {42, 1, name == "field2" ? 5 : 1}, 50004, true, true, field_box()};
    }
    PageSample sample(std::uint64_t time) {
        draw();
        PageSample made{width, height, dpi, pixels, shape(focus == "moving" ? "field" : focus), shape(focus == "moving" ? "button" : focus), time};
        if (page == "bad") made.pixels = {};
        return made;
    }
};

using Compare = std::function<PageReport(const PageSample&)>;

// Plays the shared cases. Returns the first answer that is not the expected one, or nothing.
std::string play(const char* path, const std::function<std::pair<Compare, std::function<void()>>()>& make, int& steps) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("The shared cases are missing");
    const std::map<std::string, PageComparison> answers{{"initial", PageComparison::initial}, {"same", PageComparison::same}, {"changed", PageComparison::changed}, {"unclear", PageComparison::indeterminate}};
    std::string name;
    std::pair<Compare, std::function<void()>> comparer;
    std::uint64_t time = 1'000, sequence = 0;
    steps = 0;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream words(line);
        std::string type;
        if (!(words >> type) || type[0] == '#') continue;
        if (type == "case") { words >> name; comparer = make(); time = 1'000; sequence = 0; continue; }
        if (type == "again") { comparer.second(); continue; }
        std::uint64_t after = 0;
        Drawing drawing;
        int caret = 0;
        std::string answer;
        std::uint32_t revision = 0;
        words >> after >> drawing.page >> drawing.focus >> drawing.typed >> caret >> answer >> revision;
        drawing.caret = caret != 0;
        time += after;
        const auto report = comparer.first(drawing.sample(time));
        ++steps;
        ++sequence;
        if (report.comparison != answers.at(answer) || report.revision != revision || report.sequence != sequence || report.time_ms != time) return name + ", step " + std::to_string(sequence);
    }
    return {};
}

std::pair<Compare, std::function<void()>> real() {
    const auto comparer = std::make_shared<PageComparer>();
    return {[comparer](const PageSample& sample) { return comparer->compare(sample); }, [comparer] { comparer->start_again(); }};
}

void long_typing() {
    for (const std::uint32_t dpi : {96u, 120u, 144u, 192u}) {
        PageComparer comparer;
        Drawing drawing;
        drawing.dpi = dpi;
        drawing.width = 800 * dpi / 96;
        drawing.height = 500 * dpi / 96;
        std::uint64_t time = 1'000;
        check(comparer.compare(drawing.sample(time)).comparison == PageComparison::initial, "a first picture");
        for (int key = 0; key < 240; ++key) { // Typing to 23 characters and back, about ten times.
            drawing.typed = key / 23 % 2 ? 23 - key % 23 : key % 23;
            drawing.caret = key % 2;
            check(comparer.compare(drawing.sample(time += 100)).comparison == PageComparison::same, "typing keeps the page at " + std::to_string(dpi) + " dpi");
        }
        for (int blink = 0; blink < 120; ++blink) {
            drawing.caret = !drawing.caret;
            const auto report = comparer.compare(drawing.sample(time += 100));
            check(report.comparison == PageComparison::same && report.revision == 1, "so does a blinking caret");
        }
    }
}

// One pixel anywhere else is another page. Only the inside of the focused text box is free.
void single_pixels() {
    Drawing drawing;
    drawing.draw();
    const auto box = drawing.field_box();
    const auto area = typing_area(*drawing.shape("field"), drawing.width, drawing.height, 96);
    check(area && area->left > box.left && area->top > box.top && area->right < box.right && area->bottom < box.bottom, "the frame belongs to the page");
    const auto with_pixel = [&](int x, int y, const char* focus) {
        PageComparer comparer;
        Drawing first;
        first.focus = focus;
        check(comparer.compare(first.sample(1'000)).comparison == PageComparison::initial, "a first picture");
        auto sample = first.sample(1'100);
        first.pixels[(std::size_t(y) * first.width + x) * 4 + 1] ^= 1;
        sample.pixels = first.pixels;
        return comparer.compare(sample).comparison;
    };
    for (const auto& [x, y] : std::vector<std::pair<int, int>>{{area->left, area->top}, {area->right - 1, area->top}, {area->left, area->bottom - 1}, {area->right - 1, area->bottom - 1}, {300, 215}}) {
        check(with_pixel(x, y, "field") == PageComparison::same, "a pixel where typing shows is free");
        check(with_pixel(x, y, "button") == PageComparison::changed, "but not when the keyboard is elsewhere");
    }
    for (const auto& [x, y] : std::vector<std::pair<int, int>>{{area->left - 1, 215}, {area->right, 215}, {300, area->top - 1}, {300, area->bottom}, {0, 0}, {799, 0}, {0, 499}, {799, 499}, {box.left, box.top}, {300, box.bottom - 1}, {0, 215}, {799, 215}})
        check(with_pixel(x, y, "field") == PageComparison::changed, "one pixel outside is another page");
    { // The unused byte of a pixel says nothing.
        PageComparer comparer;
        Drawing first;
        comparer.compare(first.sample(1'000));
        auto sample = first.sample(1'100);
        first.pixels[3] = 255;
        sample.pixels = first.pixels;
        check(comparer.compare(sample).comparison == PageComparison::same, "the unused byte does not count");
    }
}

void shapes() {
    Drawing drawing;
    const auto field = *drawing.shape("field");
    const auto with = [&](auto change) { auto other = field; change(other); return other; };
    for (const auto& odd : {with([](auto& it) { it.edit = false; }), with([](auto& it) { it.box.right = it.box.left + 59; }), with([](auto& it) { it.box = {0, 100, 601, 132}; }),
                            with([](auto& it) { it.box.bottom = it.box.top + 65; }), with([](auto& it) { it.box.bottom = it.box.top + 19; }), with([](auto& it) { it.box.left = -1; }),
                            with([](auto& it) { it.box = {700, 100, 801, 132}; }), with([](auto& it) { it.box = {100, 480, 300, 512}; }), with([](auto& it) { it.box = {300, 100, 100, 132}; })})
        check(!typing_area(odd, 800, 500, 96), "an unusual box gets no free area");
    check(!typing_area(field, 800, 500, 0) && !typing_area(field, 800, 500, 1'000) && typing_area(field, 800, 500, 96).has_value(), "nor does an unusual scale");

    const auto tile = *drawing.shape("tile");
    auto moved = tile;
    moved.box.top += 60;
    moved.box.bottom += 60;
    for (const bool before : {true, false}) { // A control that is not a text box may have no number at all, on either side.
        for (const auto* name : {"tile", "field"}) {
            PageComparer comparer;
            Drawing page;
            page.focus = name;
            comparer.compare(page.sample(1'000));
            auto sample = page.sample(1'100);
            (before ? sample.before : sample.after)->identity.clear();
            check(comparer.compare(sample).comparison == (std::string_view(name) == "tile" ? PageComparison::same : PageComparison::indeterminate), "only a text box needs its number");
        }
    }
    check(tile.identity != drawing.shape("tile")->identity && same_focus(tile, *drawing.shape("tile")) && !same_focus(tile, moved) && !same_focus(tile, field), "a tile is known by its kind and place");

    // Every part of the focus counts, with exactly the same pixels.
    const std::vector<std::function<void(FocusShape&)>> changes{[](auto& it) { it.process = 8; }, [](auto& it) { it.identity.back() = 9; }, [](auto& it) { it.identity.push_back(1); }, [](auto& it) { it.kind = 50'030; },
                                                                [](auto& it) { it.edit = false; }, [](auto& it) { it.masked = false; }, [](auto& it) { it.box.right += 1; }, [](auto& it) { it.box.top -= 1; }};
    for (const auto& change : changes) {
        PageComparer comparer;
        comparer.compare(drawing.sample(1'000));
        auto sample = drawing.sample(1'100);
        change(*sample.before);
        sample.after = sample.before;
        check(comparer.compare(sample).comparison == PageComparison::changed, "another focus is another page");
        PageComparer torn;
        torn.compare(drawing.sample(1'000));
        sample = drawing.sample(1'100);
        change(*sample.after);
        check(torn.compare(sample).comparison == PageComparison::indeterminate, "a focus that moved during the copy is unclear");
    }
    for (const auto& spoil : std::vector<std::function<void(PageSample&)>>{[](auto& it) { it.pixels = it.pixels.first(it.pixels.size() - 1); }, [](auto& it) { it.width = 0; }, [](auto& it) { it.width = 100'000; it.height = 100'000; },
             [](auto& it) { it.dpi = 0; }, [](auto& it) { it.before->identity.clear(); it.after = it.before; }, [](auto& it) { it.before->process = 0; it.after = it.before; }, [](auto& it) { it.time_ms = 999; }}) {
        PageComparer comparer;
        comparer.compare(drawing.sample(1'000));
        auto sample = drawing.sample(1'100);
        spoil(sample);
        check(comparer.compare(sample).comparison == PageComparison::indeterminate && comparer.compare(drawing.sample(1'200)).comparison == PageComparison::indeterminate, "a spoiled picture is unclear until the owner starts again");
    }
}

// The cases are worth something only if they notice each mistake.
void known_mistakes(const char* path) {
    struct Mistake { const char* what; std::function<std::pair<Compare, std::function<void()>>()> make; const char* finding; };
    const auto wrap = [](auto change) {
        return [change] {
            const auto inner = real();
            return std::pair<Compare, std::function<void()>>{[inner, change](const PageSample& sample) { return change(inner, sample); }, inner.second};
        };
    };
    const std::vector<Mistake> mistakes{
        {"calls another account the same page", wrap([](const auto& inner, const PageSample& sample) { auto report = inner.first(sample); if (report.comparison == PageComparison::changed) { report.comparison = PageComparison::same; --report.revision; } return report; }), "another_account, step 3"},
        {"takes typing for another page", wrap([](const auto& inner, const PageSample& sample) { auto still = sample; if (still.before) { still.before->edit = false; still.after = still.before; } return inner.first(still); }), "typing, step 2"},
        {"accepts an old first picture", wrap([clock = std::make_shared<std::uint64_t>(0)](const auto& inner, const PageSample& sample) { auto young = sample; young.time_ms = *clock += 1; auto report = inner.first(young); report.time_ms = sample.time_ms; return report; }), "a_gap, step 3"},
        {"ignores a focus in motion", wrap([](const auto& inner, const PageSample& sample) { auto calm = sample; calm.after = calm.before; return inner.first(calm); }), "focus_in_motion, step 2"},
        {"starts again by itself", wrap([](const auto& inner, const PageSample& sample) { auto report = inner.first(sample); if (report.comparison == PageComparison::indeterminate) inner.second(); return report; }), "focus_unknown, step 3"},
    };
    for (const auto& mistake : mistakes) {
        int steps = 0;
        const auto found = play(path, mistake.make, steps);
        check(found == mistake.finding, std::string("a comparison that ") + mistake.what + " is noticed (found: " + (found.empty() ? "nothing" : found) + ")");
        std::cout << "noticed: a comparison that " << mistake.what << '\n';
    }
}

} // namespace

int main(int count, char** values) {
    try {
        if (count != 2) throw std::runtime_error("Give the shared cases file");
        int steps = 0;
        const auto wrong = play(values[1], real, steps);
        check(wrong.empty() && steps >= 50, "the shared cases: " + wrong);
        checks += steps;
        long_typing();
        single_pixels();
        shapes();
        known_mistakes(values[1]);
        std::cout << "Frontera sign-in page (native) passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Frontera sign-in page (native) failed: " << error.what() << '\n';
        return 1;
    }
}
