#pragma once

// How the Stop tab looks: its colors, its fonts and the drawing of every part. All of it is opaque, and all of it is drawn by the
// processor, so no graphics driver is loaded into this program. Every drawing says whether it has succeeded, because a tab that could
// not be drawn is not proven.

#include "secure_console_panel_layout.hpp"

#include <d2d1.h>
#include <d2d1helper.h>
#include <dwrite.h>
#include <wrl/client.h>

#include <memory>

#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")

namespace frontera::secure_console::panel {

using Microsoft::WRL::ComPtr;

struct Face {
    COLORREF fill = 0, text = 0;
    bool operator==(const Face&) const = default;
};
struct Faces {
    Face normal, hover, pressed;
    bool operator==(const Faces&) const = default;
};
struct Colors {
    COLORREF surface = 0, border = 0, heading = 0, secondary = 0, accent = 0, focus = 0;
    Faces toggle, stop;
    bool contrast = false; // The person's own colors. Then both buttons have an outline as well.
    bool operator==(const Colors&) const = default;
};

inline constexpr COLORREF white = RGB(0xFF, 0xFF, 0xFF);
inline constexpr Colors light_colors{
    white, RGB(0xD6, 0xDF, 0xEC), RGB(0x17, 0x20, 0x33), RGB(0x47, 0x55, 0x69), RGB(0x39, 0x8B, 0xFF), RGB(0x15, 0x59, 0xB5),
    {{white, RGB(0x33, 0x41, 0x55)}, {RGB(0xEA, 0xF2, 0xFF), RGB(0x33, 0x41, 0x55)}, {RGB(0xD7, 0xE7, 0xFF), RGB(0x33, 0x41, 0x55)}},
    {{RGB(0xC5, 0x2A, 0x36), white}, {RGB(0xAD, 0x1D, 0x2A), white}, {RGB(0x90, 0x18, 0x25), white}}};
inline constexpr Colors dark_colors{
    RGB(0x17, 0x20, 0x33), RGB(0x38, 0x48, 0x62), RGB(0xF5, 0xF8, 0xFF), RGB(0xC1, 0xCD, 0xE0), RGB(0x39, 0x8B, 0xFF), RGB(0x93, 0xC5, 0xFD),
    {{RGB(0x17, 0x20, 0x33), RGB(0xDF, 0xE9, 0xFC)}, {RGB(0x26, 0x3B, 0x59), RGB(0xDF, 0xE9, 0xFC)}, {RGB(0x31, 0x4C, 0x72), RGB(0xDF, 0xE9, 0xFC)}},
    {{RGB(0xC5, 0x2A, 0x36), white}, {RGB(0xAF, 0x20, 0x2D), white}, {RGB(0x96, 0x1B, 0x27), white}}};

// High contrast has no colors of ours at all. `system` gives one of Windows' own.
template <class System>
Colors contrast_colors(System system) {
    const COLORREF window = system(COLOR_WINDOW), text = system(COLOR_WINDOWTEXT), marked = system(COLOR_HIGHLIGHT), marked_text = system(COLOR_HIGHLIGHTTEXT);
    const Faces button{{system(COLOR_BTNFACE), system(COLOR_BTNTEXT)}, {marked, marked_text}, {marked_text, marked}};
    return {window, text, text, text, text, text, button, button, true};
}

// How Windows is set at this moment.
inline Colors windows_colors() {
    HIGHCONTRASTW contrast{sizeof(contrast)};
    if (SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) && (contrast.dwFlags & HCF_HIGHCONTRASTON)) return contrast_colors(GetSysColor);
    DWORD light = 1, size = sizeof(light);
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &size);
    return light ? light_colors : dark_colors;
}
// How much larger than usual this person wants to read, in percent.
inline unsigned windows_text_scale() {
    DWORD percent = 100, size = sizeof(percent);
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Accessibility", L"TextScaleFactor", RRF_RT_REG_DWORD, nullptr, &percent, &size);
    return std::clamp<DWORD>(percent, 100, 225);
}

// The fonts for one screen. What is drawn is made from the very fonts that the controls have, so whoever checks those checks this.
class Lettering {
public:
    static std::unique_ptr<Lettering> make(IDWriteFactory* factory, unsigned dpi, unsigned percent) {
        auto made = std::unique_ptr<Lettering>(new Lettering);
        ComPtr<IDWriteGdiInterop> interop;
        if (!factory || FAILED(factory->GetGdiInterop(&interop))) return nullptr;
        const auto pixels = [&](int dip) { return static_cast<int>((scale(dip, dpi) * percent + 50) / 100); };
        made->factory_ = factory;
        if (!made->find(interop.Get(), {L"Segoe UI Variable Text Semibold", L"Segoe UI Semibold"}, pixels(15), made->fonts_.strong, made->strong_) ||
            !made->find(interop.Get(), {L"Segoe UI Variable Text", L"Segoe UI"}, pixels(12), made->fonts_.fine, made->fine_) ||
            !made->find(interop.Get(), {L"Segoe UI Variable Text", L"Segoe UI"}, pixels(13), made->time_font_, made->time_)) return nullptr;
        return made;
    }
    ~Lettering() { for (const auto font : {fonts_.strong, fonts_.fine, time_font_}) if (font) DeleteObject(font); }
    Lettering(const Lettering&) = delete;
    Lettering& operator=(const Lettering&) = delete;

    const Fonts& fonts() const { return fonts_; }
    IDWriteTextFormat* strong() const { return strong_.Get(); }
    IDWriteTextFormat* fine() const { return fine_.Get(); }
    IDWriteTextFormat* time() const { return time_.Get(); }

    ComPtr<IDWriteTextLayout> line(std::wstring_view text, IDWriteTextFormat* format) const {
        ComPtr<IDWriteTextLayout> made;
        return SUCCEEDED(factory_->CreateTextLayout(text.data(), static_cast<UINT32>(text.size()), format, 10'000.0f, 10'000.0f, &made)) ? made : nullptr;
    }
    // Nothing when one of them has no size, which no word of this tab has.
    std::optional<Needs> needs(unsigned dpi, bool folded) const {
        const auto size = [this](std::wstring_view text, IDWriteTextFormat* format) {
            const auto made = line(text, format);
            DWRITE_TEXT_METRICS room{};
            return made && SUCCEEDED(made->GetMetrics(&room)) ? Size{static_cast<std::int64_t>(room.width + 0.999f), static_cast<std::int64_t>(room.height + 0.999f)} : Size{};
        };
        const auto title = size(folded ? short_title : long_title, strong()), time = folded ? Size{} : size(L"00:00:00", this->time());
        const auto may = size(status_text(folded, true), fine()), only = size(status_text(folded, false), fine()), stop = size(stop_text, strong());
        const auto sharing = size(handle_text(true), fine()), watching = size(handle_text(false), fine());
        for (const auto& one : {title, may, only, stop, sharing, watching}) if (!one.width || !one.height) return std::nullopt;
        if (!folded && !time.width) return std::nullopt;
        // Whatever can be done has room, and so has a time of some hours. The tab does not change when those do.
        return Needs{{title.width + (folded ? 0 : scale(12, dpi) + time.width), title.height}, {std::max(may.width, only.width), std::max(may.height, only.height)},
                     stop, {std::max(sharing.width, watching.width), std::max(sharing.height, watching.height)}};
    }

private:
    Lettering() = default;
    bool find(IDWriteGdiInterop* interop, std::initializer_list<const wchar_t*> names, int pixels, HFONT& font, ComPtr<IDWriteTextFormat>& format) {
        for (const auto name : names) {
            LOGFONTW wanted{};
            wanted.lfHeight = -pixels;
            wanted.lfWeight = FW_NORMAL; // The name says the rest.
            wanted.lfCharSet = DEFAULT_CHARSET;
            wanted.lfQuality = CLEARTYPE_QUALITY;
            wcscpy_s(wanted.lfFaceName, name);
            ComPtr<IDWriteFont> found;
            ComPtr<IDWriteFontFamily> family;
            ComPtr<IDWriteLocalizedStrings> names_of;
            wchar_t family_name[128]{};
            if (FAILED(interop->CreateFontFromLOGFONT(&wanted, &found)) || FAILED(found->GetFontFamily(&family)) || FAILED(family->GetFamilyNames(&names_of)) ||
                FAILED(names_of->GetString(0, family_name, ARRAYSIZE(family_name))) ||
                FAILED(factory_->CreateTextFormat(family_name, nullptr, found->GetWeight(), found->GetStyle(), found->GetStretch(), static_cast<float>(pixels), L"", &format)) ||
                FAILED(format->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP))) continue;
            font = CreateFontIndirectW(&wanted);
            if (font) return true;
        }
        return false;
    }
    ComPtr<IDWriteFactory> factory_;
    Fonts fonts_;
    HFONT time_font_ = nullptr;
    ComPtr<IDWriteTextFormat> strong_, fine_, time_;
};

// Draws the parts. One per window, on the thread of that window.
class Drawing {
public:
    bool make() {
        const auto style = D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_LINE_JOIN_ROUND);
        return SUCCEEDED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, factory_.GetAddressOf())) &&
               SUCCEEDED(factory_->CreateStrokeStyle(style, nullptr, 0, &round_)) &&
               SUCCEEDED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, __uuidof(IDWriteFactory), reinterpret_cast<IUnknown**>(words_.GetAddressOf())));
    }
    IDWriteFactory* words() const { return words_.Get(); }

    // Everything that is under the parts. The ring stands around the button that has the keyboard.
    bool under(HDC dc, const Colors& colors, const Layout& layout, unsigned dpi, bool folded, Corners corners, const Rect* focused) {
        const RECT all{0, 0, static_cast<LONG>(layout.window.width()), static_cast<LONG>(layout.window.height())};
        const auto place = [&](const Rect& part) {
            return D2D1::RectF(static_cast<float>(part.left - layout.window.left), static_cast<float>(part.top - layout.window.top),
                               static_cast<float>(part.right - layout.window.left), static_cast<float>(part.bottom - layout.window.top));
        };
        return draw(dc, all, [&] {
            target_->Clear(color(colors.surface));
            if (corners == Corners::own) { // Windows draws the line around a window that it has rounded itself.
                const auto line = dip(1, dpi), half = line / 2, radius = dip(own_corner, dpi) - half;
                rounded(D2D1::RectF(half, half, static_cast<float>(all.right) - half, static_cast<float>(all.bottom) - half), radius, colors.border, line);
            }
            if (!folded && !layout.handle) {
                const auto wide = static_cast<float>(scale(bar_width, dpi)), high = static_cast<float>(scale(bar_height, dpi));
                const auto left = static_cast<float>(layout.title.left - layout.window.left - scale(bar_space, dpi)) - wide, top = static_cast<float>((all.bottom - scale(bar_height, dpi)) / 2);
                rounded(D2D1::RectF(left, top, left + wide, top + high), wide / 2, colors.accent);
            }
            if (focused) {
                ring(place(*focused), *focused == layout.stop ? stop_corner : toggle_corner, colors, dpi);
            }
            return true;
        });
    }

    // One of the parts, as Windows asks for it. `hover` is whether the mouse is on it.
    bool part(const DRAWITEMSTRUCT& item, const Colors& colors, const Lettering& letters, unsigned dpi, bool folded, bool hover, bool focused, std::wstring_view text) {
        const D2D1_SIZE_F size{static_cast<float>(item.rcItem.right - item.rcItem.left), static_cast<float>(item.rcItem.bottom - item.rcItem.top)};
        const bool pressed = (item.itemState & ODS_SELECTED) != 0;
        const bool done = draw(item.hDC, item.rcItem, [&] {
            target_->Clear(color(colors.surface));
            switch (item.CtlID) {
            case title_id: return title(colors, letters, folded, text, size);
            case status_id: return put(letters, text, letters.fine(), colors.secondary, {0, 0});
            case toggle_id: {
                const auto& face = pick(colors.toggle, hover, pressed);
                button(colors, face, size, toggle_corner, dpi, focused);
                target_->SetTransform(D2D1::Matrix3x2F::Rotation(-90, {size.width / 2, size.height / 2}));
                const bool drawn = arrow(face.text, size, dpi, folded);
                target_->SetTransform(D2D1::Matrix3x2F::Identity());
                return drawn;
            }
            case fold_id: {
                const auto& face = pick(colors.toggle, hover, pressed);
                button(colors, face, size, toggle_corner, dpi, focused);
                if (text == fold_text) return arrow(face.text, size, dpi, false);
                const auto line = letters.line(text, letters.fine());
                DWRITE_TEXT_METRICS room{};
                if (!line || FAILED(line->GetMetrics(&room)) || room.width + dip(40, dpi) > size.height || room.height > size.width) return false;
                const auto x = size.width / 2, y = size.height / 2, r = dip(4, dpi);
                if (!arrow(face.text, {size.width, dip(24, dpi)}, dpi, true)) return false;
                brush_->SetColor(color(colors.contrast ? face.text : colors.accent));
                target_->FillEllipse(D2D1::Ellipse({x, size.height - dip(12, dpi)}, r, r), brush_.Get());
                target_->SetTransform(D2D1::Matrix3x2F::Rotation(-90, {x, y}));
                const bool drawn = put(line.Get(), face.text, {std::round(x - room.width / 2), std::round(y - room.height / 2)});
                target_->SetTransform(D2D1::Matrix3x2F::Identity());
                return drawn;
            }
            case stop_id: {
                const auto& face = pick(colors.stop, hover, pressed);
                button(colors, face, size, stop_corner, dpi, focused);
                const auto line = letters.line(text, letters.strong());
                DWRITE_TEXT_METRICS room{};
                return line && SUCCEEDED(line->GetMetrics(&room)) &&
                       put(line.Get(), face.text, {std::round((size.width - room.width) / 2), std::round((size.height - room.height) / 2)});
            }
            default: return false;
            }
        });
        if (done && focused && colors.contrast) { // Windows' own sign as well, for whoever looks for that one.
            auto inner = item.rcItem;
            const auto in = static_cast<int>(scale(4, dpi));
            InflateRect(&inner, -in, -in);
            SetTextColor(item.hDC, colors.heading);
            SetBkColor(item.hDC, colors.surface);
            DrawFocusRect(item.hDC, &inner);
        }
        return done;
    }

private:
    static constexpr int stop_corner = 9, toggle_corner = 8;

    static D2D1_COLOR_F color(COLORREF of) { return D2D1::ColorF(GetRValue(of) / 255.0f, GetGValue(of) / 255.0f, GetBValue(of) / 255.0f); }
    static float dip(int value, unsigned dpi) { return static_cast<float>(value) * static_cast<float>(dpi) / 96.0f; }
    static const Face& pick(const Faces& faces, bool hover, bool pressed) { return pressed ? faces.pressed : hover ? faces.hover : faces.normal; }

    // One drawing, all at once. Windows can ask for it to be done again with everything new, and that is tried once.
    template <class Draw>
    bool draw(HDC dc, const RECT& at, Draw&& parts) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!target_) {
                const auto wanted = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_SOFTWARE, D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE), 96.0f, 96.0f);
                if (FAILED(factory_->CreateDCRenderTarget(&wanted, &target_)) || FAILED(target_->CreateSolidColorBrush(D2D1::ColorF(0), brush_.ReleaseAndGetAddressOf()))) { target_.Reset(); return false; }
                target_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE); // Without colored edges, as Windows 11 writes itself.
            }
            if (FAILED(target_->BindDC(dc, &at))) return false;
            target_->BeginDraw();
            const bool said = parts();
            const auto done = target_->EndDraw();
            if (SUCCEEDED(done)) return said;
            target_.Reset();
            if (done != D2DERR_RECREATE_TARGET) return false;
        }
        return false;
    }
    // Filled, or only its line.
    void rounded(const D2D1_RECT_F& at, float radius, COLORREF with, float line = 0) {
        brush_->SetColor(color(with));
        const auto shape = D2D1::RoundedRect(at, radius, radius);
        if (line > 0) target_->DrawRoundedRectangle(shape, brush_.Get(), line); else target_->FillRoundedRectangle(shape, brush_.Get());
    }
    // Around a button: two of space, and then a line of two.
    void ring(const D2D1_RECT_F& button, int corner, const Colors& colors, unsigned dpi) {
        const auto out = dip(3, dpi);
        rounded({button.left - out, button.top - out, button.right + out, button.bottom + out}, dip(corner, dpi) + out, colors.focus, dip(2, dpi));
    }
    void button(const Colors& colors, const Face& face, const D2D1_SIZE_F& size, int corner, unsigned dpi, bool focused) {
        if (focused) ring(D2D1::RectF(0, 0, size.width, size.height), corner, colors, dpi); // It runs through the corners of the button as well.
        rounded(D2D1::RectF(0, 0, size.width, size.height), dip(corner, dpi), face.fill);
        if (!colors.contrast) return;
        const auto line = dip(1, dpi), half = line / 2;
        rounded(D2D1::RectF(half, half, size.width - half, size.height - half), dip(corner, dpi) - half, face.text, line);
    }
    bool put(IDWriteTextLayout* line, COLORREF with, D2D1_POINT_2F at) {
        brush_->SetColor(color(with));
        target_->DrawTextLayout(at, line, brush_.Get());
        return true;
    }
    bool put(const Lettering& letters, std::wstring_view text, IDWriteTextFormat* format, COLORREF with, D2D1_POINT_2F at) {
        const auto line = letters.line(text, format);
        return line && put(line.Get(), with, at);
    }
    // The words stand on the line below, and the time stands at the other end, at the same height as they do.
    bool title(const Colors& colors, const Lettering& letters, bool folded, std::wstring_view text, const D2D1_SIZE_F& size) {
        const auto space = text.rfind(L' ');
        if (!folded && space == std::wstring_view::npos) return false; // Somebody else has written there.
        const auto words = folded ? text : text.substr(0, space);
        const auto line = letters.line(words, letters.strong());
        DWRITE_TEXT_METRICS room{};
        DWRITE_LINE_METRICS base{}, time_base{};
        UINT32 count = 0;
        if (!line || FAILED(line->GetMetrics(&room)) || FAILED(line->GetLineMetrics(&base, 1, &count)) || !put(line.Get(), colors.heading, {0, std::round(size.height - room.height)})) return false;
        if (folded) return true;
        const auto time = letters.line(text.substr(words.size() + 1), letters.time());
        DWRITE_TEXT_METRICS time_room{};
        return time && SUCCEEDED(time->GetMetrics(&time_room)) && SUCCEEDED(time->GetLineMetrics(&time_base, 1, &count)) &&
               put(time.Get(), colors.secondary, {std::round(size.width - time_room.width), std::round(size.height - room.height) + std::round(base.baseline) - std::round(time_base.baseline)});
    }
    // It points to where the tab will go: out into the screen, or back to the edge.
    bool arrow(COLORREF with, const D2D1_SIZE_F& size, unsigned dpi, bool folded) {
        const auto x = size.width / 2, y = size.height / 2, wide = dip(7, dpi) / 2 * (folded ? -1.0f : 1.0f), high = dip(6, dpi);
        ComPtr<ID2D1PathGeometry> path;
        ComPtr<ID2D1GeometrySink> sink;
        if (FAILED(factory_->CreatePathGeometry(&path)) || FAILED(path->Open(&sink))) return false;
        sink->BeginFigure({x - wide, y - high}, D2D1_FIGURE_BEGIN_HOLLOW);
        sink->AddLine({x + wide, y});
        sink->AddLine({x - wide, y + high});
        sink->EndFigure(D2D1_FIGURE_END_OPEN);
        if (FAILED(sink->Close())) return false;
        brush_->SetColor(color(with));
        target_->DrawGeometry(path.Get(), brush_.Get(), dip(7, dpi) / 4, round_.Get());
        return true;
    }

    ComPtr<ID2D1Factory> factory_;
    ComPtr<IDWriteFactory> words_;
    ComPtr<ID2D1StrokeStyle> round_;
    ComPtr<ID2D1DCRenderTarget> target_;
    ComPtr<ID2D1SolidColorBrush> brush_;
};

} // namespace frontera::secure_console::panel
