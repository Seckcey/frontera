// THROWAWAY PROOF. Not production code and never shipped.
// Answers one question on a disposable Windows test machine: can a process started by a LocalSystem
// service follow the console between the sign-in desktop and the user's desktop, see it, send input to
// it and show a Stop window on it?
//
//   signin_proof launch [--uiaccess] <output folder> <step file>   run as LocalSystem in session 0
//   signin_proof sas                                              run as LocalSystem in session 0
//
// Typed text is never written to the log, only its length.
#define NOMINMAX
#include "../../native/staff_console_encoder.hpp"

#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <wtsapi32.h>
#include <uiautomation.h>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "user32")
#pragma comment(lib, "gdi32")
#pragma comment(lib, "advapi32")
#pragma comment(lib, "wtsapi32")
#pragma comment(lib, "d3d11")
#pragma comment(lib, "dxgi")
#pragma comment(lib, "ole32")
#pragma comment(lib, "windowscodecs")

using Microsoft::WRL::ComPtr;

namespace {

std::wstring folder;
FILE* log_file = nullptr;
ULONGLONG started = 0;

void say(const char* format, ...) {
    char line[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    FILE* out = log_file ? log_file : stdout;
    fprintf(out, "%7llu %s\n", GetTickCount64() - started, line);
    fflush(out);
}

std::string name_of(HDESK desktop) {
    char name[64]{};
    DWORD needed = 0;
    if (!desktop || !GetUserObjectInformationA(desktop, UOI_NAME, name, sizeof(name), &needed)) return "?";
    return name;
}

// Puts the calling thread on whichever desktop currently receives input.
class InputDesktop {
public:
    ~InputDesktop() { if (desktop_) CloseDesktop(desktop_); }
    bool attach() {
        const HDESK next = OpenInputDesktop(0, FALSE, GENERIC_ALL);
        if (!next) { error_ = GetLastError(); return false; }
        if (!SetThreadDesktop(next)) { error_ = GetLastError(); CloseDesktop(next); return false; }
        if (desktop_) CloseDesktop(desktop_);
        desktop_ = next;
        name_ = name_of(next);
        return true;
    }
    const std::string& name() const { return name_; }
    DWORD error() const { return error_; }

private:
    HDESK desktop_ = nullptr;
    std::string name_ = "?";
    DWORD error_ = 0;
};

std::string input_desktop_name() {
    const HDESK desktop = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    const auto name = name_of(desktop);
    if (desktop) CloseDesktop(desktop);
    return name;
}

struct Image {
    UINT width = 0, height = 0;
    std::vector<std::uint8_t> bgra;
    const std::uint8_t* at(int x, int y) const { return bgra.data() + (std::size_t(y) * width + x) * 4; }
    bool blank() const {
        for (std::size_t i = 0; i + 4 <= bgra.size(); i += 4 * 97)
            if (bgra[i] > 8 || bgra[i + 1] > 8 || bgra[i + 2] > 8) return false;
        return true;
    }
};

class Duplicator {
public:
    HRESULT open() {
        close();
        ComPtr<IDXGIFactory1> factory;
        HRESULT hr = CreateDXGIFactory1(IID_PPV_ARGS(&factory));
        if (FAILED(hr)) return hr;
        hr = DXGI_ERROR_NOT_FOUND;
        ComPtr<IDXGIAdapter1> adapter;
        for (UINT a = 0; SUCCEEDED(factory->EnumAdapters1(a, &adapter)); ++a) {
            ComPtr<IDXGIOutput> output;
            for (UINT o = 0; SUCCEEDED(adapter->EnumOutputs(o, &output)); ++o) {
                DXGI_OUTPUT_DESC desc{};
                ComPtr<IDXGIOutput1> output1;
                if (FAILED(output->GetDesc(&desc)) || !desc.AttachedToDesktop || desc.DesktopCoordinates.left ||
                    desc.DesktopCoordinates.top || FAILED(output.As(&output1))) continue;
                hr = D3D11CreateDevice(adapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr, 0, nullptr, 0,
                                       D3D11_SDK_VERSION, &device_, nullptr, &context_);
                if (SUCCEEDED(hr)) hr = output1->DuplicateOutput(device_.Get(), &duplication_);
                if (SUCCEEDED(hr)) return hr;
            }
        }
        return hr;
    }
    void close() { duplication_.Reset(); context_.Reset(); device_.Reset(); }
    bool ready() const { return duplication_ != nullptr; }

    HRESULT next(UINT timeout, Image* image) {
        DXGI_OUTDUPL_FRAME_INFO info{};
        ComPtr<IDXGIResource> resource;
        HRESULT hr = duplication_->AcquireNextFrame(timeout, &info, &resource);
        if (FAILED(hr)) return hr;
        if (image) hr = copy(resource.Get(), *image);
        const HRESULT released = duplication_->ReleaseFrame();
        return FAILED(hr) ? hr : released;
    }

private:
    HRESULT copy(IDXGIResource* resource, Image& image) {
        ComPtr<ID3D11Texture2D> texture, staging;
        HRESULT hr = resource->QueryInterface(IID_PPV_ARGS(&texture));
        if (FAILED(hr)) return hr;
        D3D11_TEXTURE2D_DESC desc{};
        texture->GetDesc(&desc);
        desc.Usage = D3D11_USAGE_STAGING;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        desc.BindFlags = desc.MiscFlags = 0;
        hr = device_->CreateTexture2D(&desc, nullptr, &staging);
        if (FAILED(hr)) return hr;
        context_->CopyResource(staging.Get(), texture.Get());
        D3D11_MAPPED_SUBRESOURCE map{};
        hr = context_->Map(staging.Get(), 0, D3D11_MAP_READ, 0, &map);
        if (FAILED(hr)) return hr;
        image.width = desc.Width;
        image.height = desc.Height;
        image.bgra.resize(std::size_t(desc.Width) * desc.Height * 4);
        for (UINT y = 0; y < desc.Height; ++y)
            memcpy(image.bgra.data() + std::size_t(y) * desc.Width * 4,
                   static_cast<std::uint8_t*>(map.pData) + std::size_t(y) * map.RowPitch, std::size_t(desc.Width) * 4);
        context_->Unmap(staging.Get(), 0);
        return S_OK;
    }
    ComPtr<ID3D11Device> device_;
    ComPtr<ID3D11DeviceContext> context_;
    ComPtr<IDXGIOutputDuplication> duplication_;
};

bool gdi_capture(Image& image) {
    const int width = GetSystemMetrics(SM_CXSCREEN), height = GetSystemMetrics(SM_CYSCREEN);
    const HDC screen = GetDC(nullptr);
    if (!screen) return false;
    const HDC memory = CreateCompatibleDC(screen);
    BITMAPINFO info{};
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), width, -height, 1, 32, BI_RGB};
    void* bits = nullptr;
    const HBITMAP bitmap = CreateDIBSection(memory, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    const HGDIOBJ old = SelectObject(memory, bitmap);
    const bool copied = bitmap && BitBlt(memory, 0, 0, width, height, screen, 0, 0, SRCCOPY | CAPTUREBLT);
    GdiFlush();
    if (copied) {
        image.width = width;
        image.height = height;
        image.bgra.assign(static_cast<std::uint8_t*>(bits), static_cast<std::uint8_t*>(bits) + std::size_t(width) * height * 4);
    }
    SelectObject(memory, old);
    if (bitmap) DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return copied;
}

bool save_png(const Image& image, const std::wstring& path) {
    ComPtr<IWICImagingFactory> factory;
    ComPtr<IWICStream> stream;
    ComPtr<IWICBitmapEncoder> encoder;
    ComPtr<IWICBitmapFrameEncode> frame;
    WICPixelFormatGUID format = GUID_WICPixelFormat32bppBGRA;
    auto pixels = image.bgra;
    for (std::size_t i = 3; i < pixels.size(); i += 4) pixels[i] = 255;
    return SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))) &&
           SUCCEEDED(factory->CreateStream(&stream)) &&
           SUCCEEDED(stream->InitializeFromFilename(path.c_str(), GENERIC_WRITE)) &&
           SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) &&
           SUCCEEDED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache)) &&
           SUCCEEDED(encoder->CreateNewFrame(&frame, nullptr)) && SUCCEEDED(frame->Initialize(nullptr)) &&
           SUCCEEDED(frame->SetSize(image.width, image.height)) && SUCCEEDED(frame->SetPixelFormat(&format)) &&
           SUCCEEDED(frame->WritePixels(image.height, image.width * 4, UINT(pixels.size()), pixels.data())) &&
           SUCCEEDED(frame->Commit()) && SUCCEEDED(encoder->Commit());
}

// The first duplicated frame can be empty, so keep reading briefly until one has pixels.
HRESULT duplicate_once(Image& image) {
    Duplicator duplicator;
    HRESULT hr = duplicator.open();
    if (FAILED(hr)) return hr;
    const auto until = GetTickCount64() + 1500;
    HRESULT last = DXGI_ERROR_WAIT_TIMEOUT;
    while (GetTickCount64() < until) {
        Image candidate;
        last = duplicator.next(100, &candidate);
        if (SUCCEEDED(last)) {
            image = std::move(candidate);
            if (!image.blank()) return S_OK;
        } else if (last != DXGI_ERROR_WAIT_TIMEOUT) return last;
    }
    return image.width ? S_OK : last;
}

bool send_key(WORD key, bool down) {
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki.wVk = key;
    input.ki.wScan = WORD(MapVirtualKeyW(key, MAPVK_VK_TO_VSC));
    if (!down) input.ki.dwFlags = KEYEVENTF_KEYUP;
    return SendInput(1, &input, sizeof(input)) == 1;
}

unsigned type_text(const std::string& text) {
    unsigned sent = 0;
    for (const char c : text) {
        const SHORT scan = VkKeyScanW(static_cast<unsigned char>(c));
        if (scan == -1) continue;
        const bool shift = scan & 0x100;
        if (shift) send_key(VK_SHIFT, true);
        const bool typed = send_key(LOBYTE(scan), true) && send_key(LOBYTE(scan), false);
        if (shift) send_key(VK_SHIFT, false);
        if (typed) ++sent;
        Sleep(30);
    }
    return sent;
}

bool click(int x, int y) {
    INPUT input[3]{};
    for (auto& item : input) item.type = INPUT_MOUSE;
    input[0].mi.dx = MulDiv(x, 65535, GetSystemMetrics(SM_CXSCREEN) - 1);
    input[0].mi.dy = MulDiv(y, 65535, GetSystemMetrics(SM_CYSCREEN) - 1);
    input[0].mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
    input[1].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    input[2].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    return SendInput(3, input, sizeof(INPUT)) == 3;
}

// A stand-in for the Stop panel: solid magenta so a capture can tell whether Windows really shows it.
constexpr RECT panel_bounds{20, 20, 380, 110};
volatile LONG panel_clicks = 0;

class Panel {
public:
    void show() {
        hide();
        ready_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        thread_ = std::thread([this] {
            InputDesktop desktop;
            if (!desktop.attach()) { say("panel: desktop refused, error %lu", desktop.error()); SetEvent(ready_); return; }
            WNDCLASSW type{};
            type.lpfnWndProc = [](HWND w, UINT m, WPARAM wp, LPARAM lp) -> LRESULT {
                if (m == WM_LBUTTONDOWN) InterlockedIncrement(&panel_clicks);
                if (m == WM_DESTROY) PostQuitMessage(0);
                return DefWindowProcW(w, m, wp, lp);
            };
            type.hInstance = GetModuleHandleW(nullptr);
            type.hbrBackground = CreateSolidBrush(RGB(255, 0, 255));
            type.lpszClassName = L"FronteraSigninProof";
            RegisterClassW(&type);
            window_ = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, type.lpszClassName, L"Stop",
                WS_POPUP | WS_VISIBLE, panel_bounds.left, panel_bounds.top, panel_bounds.right - panel_bounds.left,
                panel_bounds.bottom - panel_bounds.top, nullptr, nullptr, type.hInstance, nullptr);
            say("panel: window %s on %s, error %lu", window_ ? "created" : "FAILED", desktop.name().c_str(), window_ ? 0 : GetLastError());
            if (window_) { SetWindowPos(window_, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); UpdateWindow(window_); }
            SetEvent(ready_);
            MSG item{};
            while (window_ && GetMessageW(&item, nullptr, 0, 0) > 0) DispatchMessageW(&item);
            DeleteObject(type.hbrBackground);
            UnregisterClassW(type.lpszClassName, type.hInstance);
        });
        WaitForSingleObject(ready_, 5000);
    }
    void hide() {
        if (!thread_.joinable()) return;
        if (window_) PostMessageW(window_, WM_CLOSE, 0, 0);
        thread_.join();
        window_ = nullptr;
        CloseHandle(ready_);
    }
    ~Panel() { hide(); }

private:
    HWND window_ = nullptr;
    HANDLE ready_ = nullptr;
    std::thread thread_;
};

// Windows allows one duplication per process, so pass duplicate=false while watch is running.
void shot(const InputDesktop& desktop, const std::string& label, bool duplicate = true) {
    const std::wstring wide(label.begin(), label.end());
    Image duplicated, copied;
    const HRESULT hr = duplicate ? duplicate_once(duplicated) : S_FALSE;
    const bool gdi = gdi_capture(copied);
    const auto panel = [](const Image& i) {
        if (i.width < 400 || i.height < 120) return "n/a";
        const auto p = i.at(200, 65);
        return p[0] > 240 && p[1] < 16 && p[2] > 240 ? "VISIBLE" : "not visible";
    };
    say("shot %s on %s: DXGI 0x%08lx %ux%u%s panel %s | GDI %s%s panel %s", label.c_str(), desktop.name().c_str(),
        hr, duplicated.width, duplicated.height, duplicated.width && duplicated.blank() ? " BLANK" : "", panel(duplicated),
        gdi ? "ok" : "FAILED", gdi && copied.blank() ? " BLANK" : "", panel(copied));
    if (duplicated.width) save_png(duplicated, folder + L"\\" + wide + L"-dxgi.png");
    if (gdi) save_png(copied, folder + L"\\" + wide + L"-gdi.png");
}

// Follows the input desktop for a while in a separate thread, as a live session would.
volatile bool watching = false;
void watch(ULONGLONG duration) {
    InputDesktop desktop;
    Duplicator duplicator;
    ULONGLONG lost_at = GetTickCount64(), frames = 0;
    const auto until = lost_at + duration;
    HRESULT reported = S_OK;
    while (watching && GetTickCount64() < until) {
        if (desktop.name() != input_desktop_name() || !duplicator.ready()) {
            if (duplicator.ready()) { say("watch: left %s after %llu frames", desktop.name().c_str(), frames); lost_at = GetTickCount64(); }
            duplicator.close();
            frames = 0;
            HRESULT hr = desktop.attach() ? duplicator.open() : HRESULT_FROM_WIN32(desktop.error());
            if (FAILED(hr)) {
                if (hr != reported) say("watch: waiting, 0x%08lx", hr);
                reported = hr;
                Sleep(50);
                continue;
            }
            reported = S_OK;
        }
        const HRESULT hr = duplicator.next(50, nullptr);
        if (SUCCEEDED(hr)) {
            if (!frames++) say("watch: first frame on %s after %llu ms", desktop.name().c_str(), GetTickCount64() - lost_at);
        } else if (hr != DXGI_ERROR_WAIT_TIMEOUT) {
            say("watch: capture lost 0x%08lx on %s", hr, desktop.name().c_str());
            lost_at = GetTickCount64();
            duplicator.close();
        }
    }
    say("watch: ended on %s", desktop.name().c_str());
}

// Test safety: the sign-in page falls back to the last real user when idle. Continue only while the plain
// "Other user" picture is showing on this 1280x800 machine, so a step can never act on someone's account.
bool other_user_showing() {
    Image image;
    if (!gdi_capture(image) || image.width != 1280 || image.height != 800) return false;
    for (const int x : {612, 625, 640, 655, 668}) {
        const auto p = image.at(x, 290);
        if (p[0] < 215 || p[1] < 215 || p[2] < 215) return false;
    }
    return true;
}

// Where the keyboard goes, in shapes and numbers only. Never asks for a name, a value or any text.
void focus_shape(const char* label) {
    static ComPtr<IUIAutomation> automation;
    const auto begin = GetTickCount64();
    HRESULT hr = automation ? S_OK : CoCreateInstance(CLSID_CUIAutomation8, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&automation));
    ComPtr<IUIAutomationElement> element;
    if (SUCCEEDED(hr)) hr = automation->GetFocusedElement(&element);
    if (FAILED(hr) || !element) { say("focus %s: none, 0x%08lx after %llu ms", label, hr, GetTickCount64() - begin); return; }
    CONTROLTYPEID type = 0;
    BOOL password = FALSE, enabled = FALSE, offscreen = FALSE;
    RECT box{};
    int process = 0;
    element->get_CurrentControlType(&type);
    element->get_CurrentIsPassword(&password);
    element->get_CurrentIsEnabled(&enabled);
    element->get_CurrentIsOffscreen(&offscreen);
    element->get_CurrentBoundingRectangle(&box);
    element->get_CurrentProcessId(&process);
    std::string id;
    SAFEARRAY* runtime = nullptr;
    if (SUCCEEDED(element->GetRuntimeId(&runtime)) && runtime) {
        LONG low = 0, high = -1;
        SafeArrayGetLBound(runtime, 1, &low);
        SafeArrayGetUBound(runtime, 1, &high);
        for (LONG at = low; at <= high; ++at) { int part = 0; SafeArrayGetElement(runtime, &at, &part); id += (id.empty() ? "" : ".") + std::to_string(part); }
        SafeArrayDestroy(runtime);
    }
    say("focus %s: type %ld password %d enabled %d offscreen %d box %ld,%ld,%ld,%ld process %d id %s, %llu ms", label, type, password, enabled, offscreen, box.left, box.top, box.right, box.bottom,
        process, id.c_str(), GetTickCount64() - begin);
}

// Runs the production capture and page comparison ten times a second, as an attempt would. Logs answers and times, no pictures.
volatile bool paging = false;
void pages() {
    using namespace frontera::secure_console;
    SurfaceObserver observer(1);
    ProtectedCapture capture(windows_screen_source(), [](const CaptureRef&) { return true; });
    const char* const names[] = {"UNCLEAR", "initial", "same", "CHANGED"};
    std::uint32_t number = 0, revision = 0;
    unsigned counts[4] = {}, streak = 0, missed = 0;
    ULONGLONG slowest = 0, oldest = 0, from = GetTickCount64();
    while (paging) {
        const auto began = GetTickCount64();
        const auto seen = observer.read();
        if (seen && seen->layout && seen->desktop == Desktop::winlogon) {
            const CaptureRef ref{{"a", "c", "b", 1, 1}, seen->session, 1, seen->desktop, {1, 1}, 1, *seen->layout, ++number, began};
            std::optional<CaptureResult> result;
            if (capture.begin(ref, true)) while (!(result = capture.finished()) && GetTickCount64() - began < 2'000) Sleep(1);
            if (result && result->page) {
                const auto answer = static_cast<int>(result->page->comparison);
                ++counts[answer];
                slowest = std::max(slowest, GetTickCount64() - began);
                oldest = std::max(oldest, GetTickCount64() - result->page->time_ms);
                if (answer == 2) ++streak;
                if (answer != 2 || result->page->revision != revision) { say("page: %s revision %u, after %u the same", names[answer], result->page->revision, streak); streak = 0; }
                revision = result->page->revision;
                if (result->taken) capture.discard(ref);
                if (answer == 0) capture.page_may_start_again();
            } else ++missed;
        }
        const auto spent = GetTickCount64() - began;
        Sleep(spent < 100 ? static_cast<DWORD>(100 - spent) : 1);
    }
    capture.stop();
    say("pages: initial %u, same %u, changed %u, unclear %u, missed %u, slowest %llu ms, oldest answer %llu ms, over %llu ms, given back %d", counts[1], counts[2], counts[3], counts[0], missed, slowest, oldest, GetTickCount64() - from, capture.given_back(1'000));
}

int worker(const std::wstring& steps) {
    _wfopen_s(&log_file, (folder + L"\\worker.log").c_str(), L"a");
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    DWORD session = 0, ui = 0, size = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        GetTokenInformation(token, TokenUIAccess, &ui, sizeof(ui), &size);
        CloseHandle(token);
    }
    say("worker: session %lu, console session %lu, uiaccess %lu", session, WTSGetActiveConsoleSessionId(), ui);

    InputDesktop desktop;
    Panel panel;
    std::thread watcher, pager;
    std::ifstream file(steps);
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream words(line);
        std::string step;
        if (!(words >> step) || step[0] == '#') continue;
        if (step == "wait") { DWORD ms = 0; words >> ms; Sleep(ms); continue; }
        if (step == "watch") {
            ULONGLONG ms = 0;
            words >> ms;
            if (watcher.joinable()) watcher.join();
            watching = true;
            watcher = std::thread(watch, ms);
            continue;
        }
        if (step == "observe") { // What the production observer proves here. Prints no monitor or account name.
            static frontera::secure_console::SurfaceObserver observer(1);
            const auto seen = observer.read();
            if (!seen) { say("observe: FAILED"); continue; }
            say("observe: session %u, desktop %s, display %s %ux%u rotation %u dpi %u, uiaccess %d", seen->session,
                seen->desktop == frontera::secure_console::Desktop::standard ? "Default" : seen->desktop == frontera::secure_console::Desktop::winlogon ? "Winlogon" : "Other",
                seen->layout ? "one" : "NONE", seen->layout ? seen->layout->width : 0, seen->layout ? seen->layout->height : 0,
                seen->layout ? seen->layout->rotation : 0, seen->layout ? seen->layout->dpi : 0, seen->ui_access);
            continue;
        }
        if (step == "focus") { std::string label; words >> label; if (desktop.attach()) focus_shape(label.c_str()); continue; }
        if (step == "pages") { std::string state; words >> state; if (state == "on") { paging = true; pager = std::thread(pages); } else { paging = false; if (pager.joinable()) pager.join(); } continue; }
        if (step == "trip") { // Real changes of desktop, away and back, at four moments of a picture. What Windows shows is the same before and after.
            using namespace frontera;
            static HDESK home = nullptr, away = nullptr;
            static std::string_view moment;
            static int failed = 0;
            static const auto go = [](std::string_view here) { if (here == moment && (!SwitchDesktop(away) || !SwitchDesktop(home))) ++failed; };
            secure_console::SurfaceObserver observer(1);
            const auto seen = observer.read();
            home = OpenInputDesktop(0, FALSE, GENERIC_ALL);
            away = CreateDesktopW(L"FronteraAway", nullptr, nullptr, 0, GENERIC_ALL, nullptr);
            if (!seen || !seen->layout || !home || !away) { say("trip: cannot start"); continue; }
            secure_console::DrawingCalls calls;
            calls.copy = [](HDC to, int x, int y, int w, int h, HDC from, int fx, int fy, DWORD how) -> BOOL { go("before"); return BitBlt(to, x, y, w, h, from, fx, fy, how); };
            calls.flush = []() -> BOOL { const BOOL done = GdiFlush(); go("after"); return done; };
            secure_console::ProtectedCapture capture(secure_console::windows_screen_source(calls), [](const secure_console::CaptureRef&) { return true; });
            std::uint32_t number = 0;
            for (const auto* when : {"never", "before", "after", "reported", "between", "never"}) {
                int taken = 0, handed = 0;
                failed = 0;
                for (int round = 0; round < 20; ++round) {
                    moment = when;
                    const secure_console::CaptureRef ref{{"a", "c", "b", 1, 1}, seen->session, 1, seen->desktop, {1, 1}, 1, *seen->layout, ++number, GetTickCount64()};
                    std::optional<secure_console::CaptureResult> result;
                    if (capture.begin(ref, false)) for (const auto until = GetTickCount64() + 5'000; !(result = capture.finished()) && GetTickCount64() < until;) Sleep(1);
                    if (!result || !result->taken) { go("between"); continue; }
                    ++taken;
                    go("reported");
                    handed += capture.hand_over(ref).has_value();
                    go("between"); // Between two pictures it harms neither.
                }
                say("trip: %s, %s: %d of 20 taken, %d handed over, %d changes failed", seen->desktop == secure_console::Desktop::winlogon ? "Winlogon" : "Default", when, taken, handed, failed);
            }
            moment = "never";
            SwitchDesktop(home);
            CloseDesktop(away);
            CloseDesktop(home);
            continue;
        }
        if (step == "fit") { // How large the screen is as a picture for the technician. Sizes only. Nothing is kept.
            using namespace frontera;
            secure_console::SurfaceObserver observer(1);
            const auto seen = observer.read();
            if (!seen || !seen->layout) { say("fit: no display"); continue; }
            const secure_console::CaptureRef ref{{"a", "c", "b", 1, 1}, seen->session, 1, seen->desktop, {1, 1}, 1, *seen->layout, 1, GetTickCount64()};
            secure_console::ProtectedCapture capture(secure_console::windows_screen_source(), [](const secure_console::CaptureRef&) { return true; });
            std::optional<secure_console::CaptureResult> result;
            if (capture.begin(ref, false)) for (const auto until = GetTickCount64() + 5'000; !(result = capture.finished()) && GetTickCount64() < until;) Sleep(1);
            const auto picture = result && result->taken ? capture.hand_over(ref) : std::nullopt;
            if (!picture) { say("fit: no picture"); continue; }
            for (const std::size_t room : {32, 40, 48}) {
                const auto began = GetTickCount64();
                const auto made = staff_peer::encode_picture(*picture, room * 1024 - 73, [] { return true; });
                say("fit: %s in %zu KiB: step %d, %ux%u, %zu bytes, %llu ms", seen->desktop == secure_console::Desktop::winlogon ? "Winlogon" : "Default", room, made.steps, made.width, made.height, made.jpeg.size(), GetTickCount64() - began);
            }
            continue;
        }
        if (step == "note") { std::string label; words >> label; say("-- %s", label.c_str()); continue; }
        if (step == "unwatch") { watching = false; continue; }
        if (step == "until") {
            std::string wanted;
            ULONGLONG ms = 0;
            words >> wanted >> ms;
            const auto begin = GetTickCount64();
            while (input_desktop_name() != wanted && GetTickCount64() - begin < ms) Sleep(50);
            say("until %s: %s after %llu ms", wanted.c_str(), input_desktop_name() == wanted ? "reached" : "NOT REACHED", GetTickCount64() - begin);
            continue;
        }
        if (!desktop.attach()) { say("%s: no input desktop, error %lu", step.c_str(), desktop.error()); continue; }
        if (step == "guard") {
            ULONGLONG ms = 0;
            words >> ms;
            const auto until = GetTickCount64() + ms;
            bool right = other_user_showing();
            while (!right && GetTickCount64() < until) { Sleep(50); desktop.attach(); right = other_user_showing(); }
            if (right) continue;
            say("guard: another account is showing. STOPPED");
            shot(desktop, "guard-stopped", false);
            break;
        }
        if (step == "shot") { std::string label; words >> label; shot(desktop, label); }
        else if (step == "gshot") { std::string label; words >> label; shot(desktop, label, false); }
        else if (step == "lock") say("lock: %s", LockWorkStation() ? "requested" : "FAILED");
        else if (step == "key") {
            std::string code;
            words >> code;
            const WORD key = WORD(std::stoul(code, nullptr, 0));
            const bool sent = send_key(key, true) & send_key(key, false);
            say("key 0x%02x on %s: %s", key, desktop.name().c_str(), sent ? "sent" : "REFUSED");
        } else if (step == "chord") { // hold the first key, press the second
            std::string first, second;
            words >> first >> second;
            const WORD a = WORD(std::stoul(first, nullptr, 0)), b = WORD(std::stoul(second, nullptr, 0));
            const bool sent = send_key(a, true) & send_key(b, true) & send_key(b, false) & send_key(a, false);
            say("chord on %s: %s", desktop.name().c_str(), sent ? "sent" : "REFUSED");
        } else if (step == "text") {
            std::string text;
            std::getline(words >> std::ws, text);
            say("text on %s: %u of %zu characters sent", desktop.name().c_str(), type_text(text), text.size());
            SecureZeroMemory(text.data(), text.size());
        } else if (step == "click") {
            int x = 0, y = 0;
            words >> x >> y;
            say("click %d,%d on %s: %s", x, y, desktop.name().c_str(), click(x, y) ? "sent" : "REFUSED");
        } else if (step == "panel") {
            std::string state;
            words >> state;
            if (state == "on") panel.show(); else panel.hide();
        } else if (step == "panelclick") {
            const auto before = panel_clicks;
            click(200, 65);
            Sleep(300);
            say("panelclick: %s", panel_clicks > before ? "RECEIVED" : "not received");
        } else say("unknown step %s", step.c_str());
    }
    watching = paging = false;
    if (watcher.joinable()) watcher.join();
    if (pager.joinable()) pager.join();
    say("worker: done on %s", input_desktop_name().c_str());
    return 0;
}

int launch(bool uiaccess, const std::wstring& steps) {
    const DWORD session = WTSGetActiveConsoleSessionId();
    HANDLE own = nullptr, token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own) ||
        !DuplicateTokenEx(own, TOKEN_ALL_ACCESS, nullptr, SecurityImpersonation, TokenPrimary, &token) ||
        !SetTokenInformation(token, TokenSessionId, const_cast<DWORD*>(&session), sizeof(session))) {
        say("launch: token refused, error %lu", GetLastError());
        return 2;
    }
    DWORD on = 1;
    if (uiaccess && !SetTokenInformation(token, TokenUIAccess, &on, sizeof(on))) {
        say("launch: uiaccess refused, error %lu", GetLastError());
        return 2;
    }
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring command = L"\"" + std::wstring(self) + L"\" worker \"" + folder + L"\" \"" + steps + L"\"";
    const HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
    STARTUPINFOW startup{sizeof(startup)};
    wchar_t desktop[] = L"WinSta0\\Winlogon";
    startup.lpDesktop = desktop;
    PROCESS_INFORMATION process{};
    if (!CreateProcessAsUserW(token, self, command.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                              nullptr, nullptr, &startup, &process)) {
        say("launch: start refused, error %lu", GetLastError());
        return 2;
    }
    AssignProcessToJobObject(job, process.hProcess);
    ResumeThread(process.hThread);
    const DWORD wait = WaitForSingleObject(process.hProcess, 240000);
    DWORD code = 0;
    GetExitCodeProcess(process.hProcess, &code);
    say("launch: session %lu, worker %s, exit 0x%lx", session, wait == WAIT_OBJECT_0 ? "finished" : "TIMED OUT", code);
    CloseHandle(job);
    return wait == WAIT_OBJECT_0 && code == 0 ? 0 : 1;
}

int sas() {
    const HMODULE library = LoadLibraryExW(L"sas.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    const auto send = library ? reinterpret_cast<void(WINAPI*)(BOOL)>(GetProcAddress(library, "SendSAS")) : nullptr;
    if (!send) { say("sas: not available"); return 2; }
    send(FALSE);
    say("sas: requested");
    return 0;
}

} // namespace

int wmain(int count, wchar_t** values) {
    started = GetTickCount64();
    std::vector<std::wstring> args(values + 1, values + count);
    if (args.size() == 1 && args[0] == L"sas") return sas();
    const bool uiaccess = args.size() > 1 && args[1] == L"--uiaccess";
    if (uiaccess) args.erase(args.begin() + 1);
    if (args.size() != 3) return 64;
    folder = args[1];
    if (args[0] == L"launch") return launch(uiaccess, args[2]);
    if (args[0] == L"worker") return worker(args[2]);
    return 64;
}
