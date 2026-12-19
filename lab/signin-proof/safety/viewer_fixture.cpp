// TEST FIXTURE. Never shipped. The media peer's end of a helper in a process of its own, driven over standard input by the
// owner fixture. It says how many different colors a picture has and how bright it is. No picture ever leaves this process.
//   helper <number> <process> <section> <size> <channel> <link>
//   ask <generation> <mapping> <number> <context> <layout> <width> <height> <desktop> <page>
//   write      tries to write to the shared memory, which Windows has to refuse
//   gone

#include "../../../native/staff_shared_helper.hpp"

#include <iostream>
#include <sstream>
#include <string>
#include <unordered_set>

using namespace frontera;
using namespace frontera::staff_peer;

namespace {

bool link_of(const std::string& text, secure_console::LinkId& link) {
    if (text.size() != link.size() * 2) return false;
    for (std::size_t at = 0; at < link.size(); ++at) link[at] = static_cast<std::uint8_t>(std::stoul(text.substr(at * 2, 2), nullptr, 16));
    return true;
}

std::string describe(const CaptureAnswer& answer, double ms) {
    std::ostringstream out;
    if (!answer.picture) { out << "none ms=" << ms; return out.str(); }
    std::unordered_set<std::uint32_t> colors;
    std::uint64_t sum = 0, hash = 1469598103934665603ull;
    const auto pixels = answer.picture.pixels();
    for (std::size_t at = 0; at + 4 <= pixels.size(); at += 4) {
        const std::uint32_t color = pixels[at] | pixels[at + 1] << 8 | pixels[at + 2] << 16;
        if (colors.size() < 5'000) colors.insert(color);
        sum += pixels[at] + pixels[at + 1] + pixels[at + 2];
        hash = (hash ^ color) * 1099511628211ull;
    }
    out << "picture ms=" << ms << " size=" << answer.picture.width() << "x" << answer.picture.height() << " colors=" << colors.size() << " mean=" << sum * 4 / 3 / pixels.size() << " hash=" << hash % 100'000;
    return out.str();
}

} // namespace

int main() {
    std::unique_ptr<HelperPort> helper;
    HANDLE section = nullptr;
    LARGE_INTEGER frequency{};
    QueryPerformanceFrequency(&frequency);
    for (std::string line; std::getline(std::cin, line);) {
        std::istringstream in(line);
        std::string word, text;
        in >> word;
        if (word == "helper") {
            control::Message message;
            in >> message.helper >> message.process >> message.section >> message.size >> message.channel >> text;
            section = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(message.section));
            helper = link_of(text, message.link) ? open_shared_helper(message) : nullptr;
            std::cout << (helper ? "open" : "refused") << std::endl;
        } else if (word == "ask" && helper) {
            CaptureAsk ask;
            unsigned desktop = 0, page = 0;
            in >> ask.stamp.generation >> ask.stamp.mapping >> ask.number >> ask.context >> ask.layout >> ask.width >> ask.height >> desktop >> page;
            ask.desktop = static_cast<staff_console::Desktop>(desktop);
            ask.page = page != 0;
            LARGE_INTEGER began{}, now{};
            QueryPerformanceCounter(&began);
            const auto ms = [&] { QueryPerformanceCounter(&now); return static_cast<double>(now.QuadPart - began.QuadPart) * 1'000 / frequency.QuadPart; };
            if (!helper->begin(ask)) { std::cout << "busy" << std::endl; continue; }
            std::optional<CaptureAnswer> answer;
            while (!(answer = helper->finished()) && ms() < 2'000) Sleep(1);
            std::cout << (answer ? describe(*answer, ms()) : "late") << std::endl;
        } else if (word == "write" && helper) {
            void* view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 4'096);
            HANDLE more = nullptr;
            const bool widened = DuplicateHandle(GetCurrentProcess(), section, GetCurrentProcess(), &more, SECTION_MAP_WRITE, FALSE, 0) != 0;
            std::cout << (view || widened ? "writable" : "readonly") << std::endl;
            if (view) UnmapViewOfFile(view);
            if (more) CloseHandle(more);
        } else if (word == "gone") {
            helper.reset();
            std::cout << "gone" << std::endl;
        } else std::cout << "what" << std::endl;
    }
    return 0;
}
