// TEST FIXTURE. Never shipped. The media peer's end of a helper in a process of its own, driven over standard input by the
// owner fixture. It says how many different colors a picture has and how bright it is. No picture ever leaves this process.
//   helper <number> <process> <section> <size> <channel> <link>
//   ask <generation> <mapping> <number> <context> <layout> <width> <height> <desktop> <page>
//   write      tries to write to the shared memory with the handle as it is, and to widen the handle as LocalService, the
//              account of the real media peer. Windows has to refuse both.
//   gone

#include "../../../native/staff_shared_helper.hpp"

#include <condition_variable>
#include <deque>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>

using namespace frontera;
using namespace frontera::staff_peer;

namespace {

bool link_of(const std::string& text, secure_console::LinkId& link) {
    if (text.size() != link.size() * 2) return false;
    for (std::size_t at = 0; at < link.size(); ++at) link[at] = static_cast<std::uint8_t>(std::stoul(text.substr(at * 2, 2), nullptr, 16));
    return true;
}

std::string describe(const CaptureAnswer& answer, double ms, double left) {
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
    out << "picture ms=" << ms << " size=" << answer.picture.width() << "x" << answer.picture.height() << " colors=" << colors.size() << " mean=" << sum * 4 / 3 / pixels.size() << " hash=" << hash % 100'000 << " left=" << left;
    return out.str();
}

} // namespace

int main() {
    std::unique_ptr<HelperPort> helper;
    HANDLE section = nullptr;
    LARGE_INTEGER frequency{};
    QueryPerformanceFrequency(&frequency);
    std::mutex lock;
    std::condition_variable changed;
    std::deque<std::string> lines;
    bool over = false;
    std::thread reader([&] {
        for (std::string line; std::getline(std::cin, line);) { const std::scoped_lock held(lock); lines.push_back(line); changed.notify_one(); }
        const std::scoped_lock held(lock);
        over = true;
        changed.notify_one();
    });
    for (;;) {
        std::string line;
        {
            std::unique_lock held(lock);
            changed.wait_for(held, std::chrono::milliseconds(10), [&] { return over || !lines.empty(); });
            if (!lines.empty()) { line = lines.front(); lines.pop_front(); } else if (over) break;
        }
        if (line.empty()) { if (helper) static_cast<void>(helper->given_back()); continue; } // The helper may want to close.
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
            std::cout << (answer ? describe(*answer, ms(), answer->until - static_cast<double>(now.QuadPart) * 1'000 / frequency.QuadPart) : "late") << std::endl;
        } else if (word == "write" && helper) {
            void* view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 4'096);
            HANDLE more = nullptr, account = nullptr;
            const bool asked = LogonUserW(L"LocalService", L"NT AUTHORITY", nullptr, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &account) && ImpersonateLoggedOnUser(account);
            const bool widened = asked && DuplicateHandle(GetCurrentProcess(), section, GetCurrentProcess(), &more, SECTION_MAP_WRITE, FALSE, 0);
            const DWORD why = asked && !widened ? GetLastError() : 0;
            if (asked) RevertToSelf();
            std::cout << (view ? "writable" : !asked ? "unasked" : widened ? "widened" : why == ERROR_ACCESS_DENIED ? "readonly" : "unclear") << std::endl;
            if (view) UnmapViewOfFile(view);
            if (more) CloseHandle(more);
            if (account) CloseHandle(account);
        } else if (word == "gone") {
            helper.reset();
            std::cout << "gone" << std::endl;
        } else std::cout << "what" << std::endl;
    }
    reader.join();
    return 0;
}
