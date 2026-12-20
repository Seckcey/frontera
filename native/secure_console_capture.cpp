#include "secure_console_capture.hpp"
#include "secure_console_glow.hpp"

#include <uiautomation.h>
#include <wrl/client.h>

#include <algorithm>
#include <atomic>
#include <type_traits>
#include <utility>

namespace frontera::secure_console {
namespace {

using Microsoft::WRL::ComPtr;

struct CloseDesktopLater { void operator()(HDESK desktop) const { if (desktop) CloseDesktop(desktop); } };
using DesktopHandle = std::unique_ptr<std::remove_pointer_t<HDESK>, CloseDesktopLater>;

// Counts every time the input moves to another desktop, so that one which went away and came back is noticed too. Comparing names
// would miss that. Windows tells a thread of its own here. A question waits until everything Windows said before it is counted.
class DesktopWatch {
public:
    static std::shared_ptr<DesktopWatch> start(HDESK desktop, bool windows_too = false) {
        HDESK own = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), desktop, GetCurrentProcess(), reinterpret_cast<HANDLE*>(&own), 0, FALSE, DUPLICATE_SAME_ACCESS)) return nullptr;
        const auto watch = std::shared_ptr<DesktopWatch>(new DesktopWatch(own, windows_too));
        return watch->works_ ? watch : nullptr;
    }
    ~DesktopWatch() {
        if (works_) PostThreadMessageW(id_, WM_QUIT, 0, 0);
        thread_.join();
        CloseHandle(heard_);
    }

    std::optional<std::uint32_t> changes(DWORD patience_ms = 200) {
        const std::scoped_lock held(asking_);
        const auto question = ++question_;
        if (!PostThreadMessageW(id_, WM_APP, question, 0)) return std::nullopt;
        for (const auto until = GetTickCount64() + patience_ms; answer_ != question;) {
            const auto now = GetTickCount64();
            if (now >= until || WaitForSingleObject(heard_, static_cast<DWORD>(until - now)) != WAIT_OBJECT_0) return std::nullopt;
        }
        return count_.load();
    }

private:
    DesktopWatch(HDESK desktop, bool windows_too) : desktop_(desktop), windows_too_(windows_too), thread_([this] { run(); }) { WaitForSingleObject(heard_, INFINITE); }

    void run() {
        counted_ = &count_;
        MSG message{};
        PeekMessageW(&message, nullptr, WM_USER, WM_USER, PM_NOREMOVE); // Makes the queue.
        id_ = GetCurrentThreadId();
        const auto listen = [](DWORD event) { return SetWinEventHook(event, event, nullptr, &moved, 0, 0, WINEVENT_OUTOFCONTEXT); };
        const auto hook = SetThreadDesktop(desktop_.get()) ? listen(EVENT_SYSTEM_DESKTOPSWITCH) : nullptr, front = hook && windows_too_ ? listen(EVENT_SYSTEM_FOREGROUND) : nullptr;
        const bool works = works_ = hook && (front || !windows_too_);
        SetEvent(heard_);
        for (bool over = !works; !over && GetMessageW(&message, nullptr, 0, 0) > 0;) {
            auto question = message.message == WM_APP ? static_cast<std::uint32_t>(message.wParam) : 0;
            if (!question) continue;
            while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) { // What Windows said is delivered in here.
                if (message.message == WM_APP) question = static_cast<std::uint32_t>(message.wParam);
                if (message.message == WM_QUIT) over = true;
            }
            answer_ = question;
            SetEvent(heard_);
        }
        for (const auto each : {hook, front}) if (each) UnhookWinEvent(each);
    }
    static void CALLBACK moved(HWINEVENTHOOK, DWORD, HWND, LONG, LONG, DWORD, DWORD) { ++*counted_; }

    static thread_local std::atomic<std::uint32_t>* counted_;
    DesktopHandle desktop_;
    const bool windows_too_;
    HANDLE heard_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    std::atomic<std::uint32_t> count_{0}, answer_{0};
    std::atomic<DWORD> id_{0};
    std::atomic<bool> works_{false};
    std::mutex asking_;
    std::uint32_t question_ = 0;
    std::thread thread_; // Last, so that everything above is there when it begins.
};
thread_local std::atomic<std::uint32_t>* DesktopWatch::counted_ = nullptr;

// A copy through GDI is new and whole every time, and it works on every desktop. Desktop duplication would instead report that
// nothing changed, which looks the same as a source that has frozen.
class WindowsScreen final : public ScreenSource {
public:
    explicit WindowsScreen(const DrawingCalls& calls) : calls_(calls) {}
    ~WindowsScreen() override {
        reader_.reset();
        if (before_) SetThreadDesktop(before_);
    }

    bool copy(const LayoutIdentity& layout, Picture& into) override {
        if (!steady() || !into.reserve(layout.width, layout.height) || anything_protected()) return false;
        const HDC screen = GetDC(nullptr);
        if (!screen) return false;
        const HDC memory = CreateCompatibleDC(screen);
        BITMAPINFO info{};
        info.bmiHeader = {sizeof(BITMAPINFOHEADER), static_cast<LONG>(layout.width), -static_cast<LONG>(layout.height), 1, 32, BI_RGB, 0, 0, 0, 0, 0};
        void* bits = nullptr;
        const HBITMAP bitmap = memory ? CreateDIBSection(memory, &info, DIB_RGB_COLORS, &bits, nullptr, 0) : nullptr;
        bool copied = false;
        if (bitmap) {
            const HGDIOBJ old = SelectObject(memory, bitmap);
            // Drawing is batched, so a failure can show only when the batch is flushed.
            copied = old && calls_.copy(memory, 0, 0, static_cast<int>(layout.width), static_cast<int>(layout.height), screen, layout.left, layout.top, SRCCOPY | CAPTUREBLT);
            copied = calls_.flush() && copied;
            const auto pixels = into.pixels();
            if (copied) std::copy_n(static_cast<const std::uint8_t*>(bits), pixels.size(), pixels.data());
            SecureZeroMemory(bits, pixels.size());
            if (old) SelectObject(memory, old);
            DeleteObject(bitmap);
        }
        if (memory) DeleteDC(memory);
        ReleaseDC(nullptr, screen);
        return copied && steady() && !anything_protected();
    }

    std::optional<FocusShape> focus(const LayoutIdentity& layout) override {
        if (!reader_ || !steady()) return std::nullopt;
        const auto shape = reader_->read(layout);
        return steady() ? shape : std::nullopt;
    }

    // This thread's pictures and focus come from the desktop it is on, also while another one is in front for a moment. So once
    // it is settled, a picture can never be of another desktop.
    bool enter(const CaptureRef& ref) override {
        if (!watch_ || !in_front()) {
            reader_.reset();
            watch_.reset();
            DesktopHandle next(OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS | DESKTOP_ENUMERATE | DESKTOP_WRITEOBJECTS | DESKTOP_HOOKCONTROL));
            if (!next) return false;
            if (!before_) before_ = GetThreadDesktop(GetCurrentThreadId());
            if (!SetThreadDesktop(next.get())) return false;
            own_ = std::move(next);
            watch_ = DesktopWatch::start(own_.get());
        }
        const auto changes = watch_ ? watch_->changes() : std::nullopt;
        if (!changes) return false;
        entered_ = *changes;
        wchar_t name[64]{};
        if (!name_of(own_.get(), name) || classify_desktop(name, true) != ref.desktop) return false;
        ordinary_ = ref.desktop == Desktop::standard;
        // The first connection takes a while. It belongs here, before anything is looked at. Without it there is no focus, and then no
        // page either. A lock screen needs neither.
        if (!reader_) reader_ = std::make_unique<FocusReader>();
        return true;
    }

    bool steady() override { return watch_ && in_front() && watch_->changes() == entered_; }

    std::function<bool()> unbroken() override {
        return [watch = watch_, entered = entered_] { return watch && watch->changes() == entered; };
    }

private:
    bool in_front() const {
        const DesktopHandle input(OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS));
        wchar_t wanted[64]{}, own[64]{};
        return own_ && name_of(input.get(), wanted) && name_of(own_.get(), own) && CompareStringOrdinal(wanted, -1, own, -1, TRUE) == CSTR_EQUAL;
    }
    static bool name_of(HDESK desktop, wchar_t (&name)[64]) {
        DWORD bytes = 0;
        return desktop && GetUserObjectInformationW(desktop, UOI_NAME, name, sizeof(name) - sizeof(wchar_t), &bytes);
    }

    // Windows leaves a protected window out of the copy, or blackens it. Then the copy is not what is on the screen.
    bool anything_protected() const {
        struct Check { bool ordinary, found; } check{ordinary_, false};
        const BOOL all = EnumDesktopWindows(own_.get(), [](HWND window, LPARAM data) -> BOOL {
            auto& result = *reinterpret_cast<Check*>(data);
            DWORD affinity = WDA_NONE;
            if (IsWindowVisible(window) && (!GetWindowDisplayAffinity(window, &affinity) || !panel::capture_allows(window, affinity, result.ordinary))) result.found = true;
            return TRUE;
        }, reinterpret_cast<LPARAM>(&check));
        return !all || check.found;
    }

    DrawingCalls calls_;
    bool ordinary_ = false;
    std::unique_ptr<FocusReader> reader_;
    DesktopHandle own_;
    std::shared_ptr<DesktopWatch> watch_;
    std::uint32_t entered_ = 0;
    HDESK before_ = nullptr;
};

} // namespace

struct FocusReader::Parts {
    const bool com = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
    ComPtr<IUIAutomation> automation;
    ComPtr<IUIAutomationElement> kept; // The last text box that somebody could use.
    ~Parts() {
        kept.Reset();
        automation.Reset();
        if (com) CoUninitialize();
    }
    std::optional<FocusShape> look(const LayoutIdentity& layout, ComPtr<IUIAutomationElement>& element, bool& usable);
    bool box_closed() const;
};

FocusReader::FocusReader() : parts_(std::make_unique<Parts>()) {
    if (!parts_->com || FAILED(CoCreateInstance(CLSID_CUIAutomation8, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&parts_->automation)))) return;
    ComPtr<IUIAutomation2> patience;
    if (SUCCEEDED(parts_->automation.As(&patience))) { patience->put_ConnectionTimeout(200); patience->put_TransactionTimeout(200); }
    ComPtr<IUIAutomationElement> first;
    parts_->automation->GetFocusedElement(&first);
}
FocusReader::~FocusReader() = default;

std::optional<FocusShape> FocusReader::read(const LayoutIdentity& layout) {
    ComPtr<IUIAutomationElement> element;
    bool usable = false;
    auto shape = parts_->look(layout, element, usable);
    if (!shape || !usable) return std::nullopt;
    if (shape->edit) parts_->kept = element;
    return shape;
}

namespace {

// The page behind the window with the keyboard takes messages. While it does not, Windows answers in its place, and that looks like
// an answer.
bool page_answers() {
    GUITHREADINFO info{sizeof(info)};
    const HWND window = GetGUIThreadInfo(0, &info) && info.hwndFocus ? info.hwndFocus : GetForegroundWindow();
    DWORD_PTR said = 0;
    return window && SendMessageTimeoutW(window, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, 100, &said) != 0;
}

} // namespace

FocusReading FocusReader::after(const LayoutIdentity& layout) {
    ComPtr<IUIAutomationElement> element;
    bool usable = false;
    FocusReading now;
    now.shape = parts_->look(layout, element, usable);
    if (now.shape && now.shape->edit) return now; // Nearly always the same box as before. Then nobody has to wait for more.
    const bool before = page_answers();
    element.Reset();
    now.shape = parts_->look(layout, element, usable);
    now.closed = parts_->box_closed();
    now.answered = before && page_answers();
    return now;
}

// Only what the box itself says. Asked like this, Windows does not put in a value of its own when there is no answer.
bool FocusReader::Parts::box_closed() const {
    if (!kept) return false;
    for (const auto& [property, open] : {std::pair<PROPERTYID, bool>{UIA_IsEnabledPropertyId, true}, {UIA_IsOffscreenPropertyId, false}}) {
        VARIANT value;
        VariantInit(&value);
        const HRESULT asked = kept->GetCurrentPropertyValueEx(property, TRUE, &value);
        const bool closed = asked == static_cast<HRESULT>(UIA_E_ELEMENTNOTAVAILABLE) || (SUCCEEDED(asked) && value.vt == VT_BOOL && (value.boolVal != VARIANT_FALSE) != open);
        VariantClear(&value);
        if (closed) return true;
    }
    return false;
}

// What has the keyboard, also when nobody can use it.
std::optional<FocusShape> FocusReader::Parts::look(const LayoutIdentity& layout, ComPtr<IUIAutomationElement>& element, bool& usable) {
    if (!automation || FAILED(automation->GetFocusedElement(&element)) || !element) return std::nullopt;
    CONTROLTYPEID kind = 0;
    BOOL masked = FALSE, enabled = FALSE, hidden = TRUE;
    RECT box{};
    int process = 0;
    SAFEARRAY* numbers = nullptr;
    if (FAILED(element->get_CurrentControlType(&kind)) || FAILED(element->get_CurrentIsPassword(&masked)) || FAILED(element->get_CurrentIsEnabled(&enabled)) ||
        FAILED(element->get_CurrentIsOffscreen(&hidden)) || FAILED(element->get_CurrentBoundingRectangle(&box)) || FAILED(element->get_CurrentProcessId(&process))) return std::nullopt;
    FocusShape shape{static_cast<std::uint32_t>(process), {}, kind, kind == UIA_EditControlTypeId, masked != FALSE,
                     {box.left - layout.left, box.top - layout.top, box.right - layout.left, box.bottom - layout.top}};
    // Only a text box needs its number, see same_focus.
    if (SUCCEEDED(element->GetRuntimeId(&numbers)) && numbers) {
        LONG low = 0, high = -1;
        bool complete = SUCCEEDED(SafeArrayGetLBound(numbers, 1, &low)) && SUCCEEDED(SafeArrayGetUBound(numbers, 1, &high)) && high - low < 32;
        for (LONG at = low; complete && at <= high; ++at) {
            int part = 0;
            complete = SUCCEEDED(SafeArrayGetElement(numbers, &at, &part));
            shape.identity.push_back(part);
        }
        SafeArrayDestroy(numbers);
        if (!complete) shape.identity.clear();
    }
    usable = enabled && !hidden;
    return shape;
}

// A look waits for this, so it gets much less time than a picture does.
std::function<std::optional<std::uint32_t>()> watch_interruptions(HDESK desktop) {
    const auto watch = DesktopWatch::start(desktop, true);
    return watch ? std::function<std::optional<std::uint32_t>()>([watch] { return watch->changes(20); }) : nullptr;
}

std::unique_ptr<ScreenSource> windows_screen_source(const DrawingCalls& calls) { return std::make_unique<WindowsScreen>(calls); }

Picture& Picture::operator=(Picture&& other) noexcept {
    if (this == &other) return *this;
    clear();
    width_ = std::exchange(other.width_, 0);
    height_ = std::exchange(other.height_, 0);
    pixels_ = std::exchange(other.pixels_, {});
    return *this;
}

bool Picture::reserve(std::uint32_t width, std::uint32_t height) {
    if (!staff_console::valid_screen(width, height)) return false;
    const auto size = std::size_t{width} * height * 4;
    if (pixels_.size() != size) {
        clear();
        pixels_.resize(size);
    }
    width_ = width;
    height_ = height;
    return true;
}

void Picture::clear() noexcept {
    if (!pixels_.empty()) SecureZeroMemory(pixels_.data(), pixels_.size());
    pixels_.clear();
    pixels_.shrink_to_fit();
    width_ = height_ = 0;
}

struct ProtectedCapture::Shared {
    std::unique_ptr<ScreenSource> source;
    std::atomic<std::uint64_t> revision{0}; // Goes up with every change of what is allowed.
    std::mutex owner; // Held while the owner is asked, and to let go of it. So it is never asked after it has gone.
    Current current;
    std::mutex lock;
    std::condition_variable changed;
    enum class Phase { idle, wanted, working, done } phase = Phase::idle; // Done holds until the picture is given back.
    CaptureRef ref;
    std::uint64_t began = 0; // The revision that this picture began with.
    bool page_wanted = false, reported = false, start_again = false, stopping = false, thread_over = false, remembers = false; // The last one: a page has been compared.
    CaptureResult result;
    Picture picture;
    CaptureWitness witness;
    PageComparer pages; // Used on the capture thread only.

    bool ask(const CaptureRef& about) {
        const std::scoped_lock held(owner);
        return current && current(about);
    }
    bool cancelled() {
        const std::scoped_lock held(lock);
        return stopping;
    }
    void give_back() {
        picture.clear();
        witness = {};
        result = {};
        ref = {};
        reported = false;
        phase = Phase::idle;
        changed.notify_all();
    }
};

ProtectedCapture::ProtectedCapture(std::unique_ptr<ScreenSource> source, Current current) : shared_(std::make_shared<Shared>()) {
    shared_->source = std::move(source);
    shared_->current = std::move(current);
    thread_ = std::thread(run, shared_);
}

ProtectedCapture::~ProtectedCapture() {
    stop();
    {
        const std::scoped_lock held(shared_->owner);
        shared_->current = nullptr;
    }
    if (given_back(500)) thread_.join();
    else thread_.detach();
}

void ProtectedCapture::run(std::shared_ptr<Shared> shared) {
    auto& it = *shared;
    for (;;) {
        CaptureRef ref;
        bool page_wanted = false;
        std::uint64_t began = 0;
        {
            std::unique_lock held(it.lock);
            it.changed.wait(held, [&] { return it.stopping || it.phase == Shared::Phase::wanted || (it.start_again && it.phase == Shared::Phase::idle); });
            if (it.stopping) break;
            if (it.phase == Shared::Phase::idle) {
                it.pages.start_again();
                it.start_again = it.remembers = false;
                it.changed.notify_all();
                continue;
            }
            if (it.page_wanted) it.remembers = true;
            it.phase = Shared::Phase::working;
            ref = it.ref;
            began = it.began;
            page_wanted = it.page_wanted;
            if (std::exchange(it.start_again, false)) it.pages.start_again();
        }
        // Windows is asked without the lock, so that a Stop never waits for it. After each answer everything is checked again, and
        // the page's history moves only when all of it still holds.
        CaptureResult result{ref, false, std::nullopt};
        Picture picture;
        CaptureWitness witness;
        const auto holds = [&] { return !it.cancelled() && it.ask(ref) && !it.cancelled() && it.source->steady() && it.revision == began; };
        if (!it.cancelled() && it.ask(ref) && !it.cancelled() && it.source->enter(ref) && holds()) {
            PageSample sample;
            sample.time_ms = GetTickCount64();
            bool good = true;
            if (page_wanted) {
                sample.before = it.source->focus(ref.layout);
                good = holds();
            }
            const bool copied = good && it.source->copy(ref.layout, picture);
            good = good && holds();
            if (good && page_wanted) {
                sample.after = it.source->focus(ref.layout);
                witness.focus = sample.after;
                good = holds();
            }
            if (good && page_wanted) {
                if (copied) { sample.width = picture.width(); sample.height = picture.height(); sample.pixels = picture.pixels(); }
                sample.dpi = ref.layout.dpi;
                result.page = it.pages.compare(sample);
            }
            const bool same_page = !page_wanted || (result.page && (result.page->comparison == PageComparison::initial || result.page->comparison == PageComparison::same));
            result.taken = good && copied && same_page;
        }
        if (!result.taken) picture.clear();
        if (result.taken) witness.unbroken = it.source->unbroken();

        const std::scoped_lock held(it.lock);
        if (it.stopping) break;
        it.picture = std::move(picture);
        it.witness = result.taken ? std::move(witness) : CaptureWitness{};
        it.result = std::move(result);
        it.phase = Shared::Phase::done;
        it.changed.notify_all();
    }
    it.source.reset(); // On its own thread, where its desktop and its connection belong.
    it.pages.start_again(); // Wipes the page's first picture.
    const std::scoped_lock held(it.lock);
    it.give_back();
    it.thread_over = true;
    it.changed.notify_all();
}

bool ProtectedCapture::begin(const CaptureRef& ref, bool sign_in_page) {
    const std::scoped_lock held(shared_->lock);
    if (shared_->stopping || shared_->phase != Shared::Phase::idle || !ref.number) return false;
    shared_->ref = ref;
    shared_->began = shared_->revision;
    shared_->page_wanted = sign_in_page;
    shared_->phase = Shared::Phase::wanted;
    shared_->changed.notify_all();
    return true;
}

std::optional<CaptureResult> ProtectedCapture::finished() {
    const std::scoped_lock held(shared_->lock);
    if (shared_->phase != Shared::Phase::done || std::exchange(shared_->reported, true)) return std::nullopt;
    auto result = shared_->result;
    if (!result.taken) shared_->give_back();
    return result;
}

std::optional<Picture> ProtectedCapture::hand_over(const CaptureRef& ref, CaptureWitness* witness) {
    CaptureWitness seen;
    {
        const std::scoped_lock held(shared_->lock);
        if (shared_->phase == Shared::Phase::done && shared_->ref == ref) seen = shared_->witness;
    }
    // Without the lock, like every question to Windows. The owner may take its time, so Windows is asked after it, and whatever
    // changed for the owner meanwhile shows in the revision.
    const bool current = seen.unbroken && shared_->ask(ref) && seen.unbroken();
    const std::scoped_lock held(shared_->lock);
    if (shared_->phase != Shared::Phase::done || !shared_->reported || shared_->ref != ref) return std::nullopt;
    std::optional<Picture> picture;
    if (current && !shared_->stopping && shared_->revision == shared_->began) {
        picture = std::move(shared_->picture);
        if (witness) *witness = std::move(seen);
    }
    shared_->give_back();
    return picture;
}

void ProtectedCapture::discard(const CaptureRef& ref) {
    const std::scoped_lock held(shared_->lock);
    if (shared_->phase == Shared::Phase::done && shared_->ref == ref) shared_->give_back();
}

bool ProtectedCapture::page_may_start_again() {
    const std::scoped_lock held(shared_->lock);
    if (shared_->stopping || shared_->phase != Shared::Phase::idle) return false;
    shared_->start_again = true;
    shared_->changed.notify_all();
    return true;
}

bool ProtectedCapture::page_forgotten() {
    const std::scoped_lock held(shared_->lock);
    return shared_->thread_over || (!shared_->remembers && !shared_->start_again);
}

void ProtectedCapture::invalidate() { ++shared_->revision; }

void ProtectedCapture::stop() {
    const std::scoped_lock held(shared_->lock);
    shared_->stopping = true;
    if (shared_->phase == Shared::Phase::done) shared_->give_back(); // The rest is given back by the thread.
    shared_->changed.notify_all();
}

bool ProtectedCapture::given_back(std::uint32_t wait_ms) {
    std::unique_lock held(shared_->lock);
    return shared_->changed.wait_for(held, std::chrono::milliseconds(wait_ms), [&] { return shared_->thread_over || (!shared_->stopping && shared_->phase == Shared::Phase::idle); });
}

} // namespace frontera::secure_console
