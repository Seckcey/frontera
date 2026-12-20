// TEST FIXTURE. Never shipped. The media peer's end of a helper in a process of its own, driven over standard input by the
// owner fixture. It says how many different colors a picture has and how bright it is. No picture ever leaves this process.
//   helper <number> <process> <section> <size> <channel> <link>
//   ask <generation> <mapping> <number> <context> <layout> <width> <height> <desktop> <page>
//   write      tries to write to the shared memory with the handle as it is, and to widen the handle as LocalService, the
//              account of the real media peer. Windows has to refuse both.
//   gone

#include "../../../native/staff_shared_helper.hpp"
#include "../../../native/staff_peer_crypto.hpp"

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

// The technician's browser, as far as the helper can tell: it signs that a picture was painted, and every key. Only harmless keys are
// ever asked for, and nothing of them is said back.
struct Technician {
    crypto::SigningPair signing, stranger;
    staff_console::Key32 manifest{};
    staff_console::Stamp stamp;
    staff_console::FrameId frame{};
    std::uint32_t sequence = 0, dispatches = 0, elapsed = 0;
    double painted = 0;

    Technician() {
        crypto::ready();
        crypto::make(signing);
        crypto::make(stranger);
        crypto::random(manifest);
    }
    static std::uint64_t now_us() {
        LARGE_INTEGER frequency{}, ticks{};
        QueryPerformanceFrequency(&frequency);
        QueryPerformanceCounter(&ticks);
        return static_cast<std::uint64_t>(ticks.QuadPart / frequency.QuadPart * 1'000'000 + ticks.QuadPart % frequency.QuadPart * 1'000'000 / frequency.QuadPart);
    }
    std::vector<std::uint8_t> sign(staff_console::Op op, const std::string& text, bool forged) {
        staff_console::Message message;
        message.op = op;
        message.generation = stamp.generation;
        message.mapping = stamp.mapping;
        message.frame = frame;
        if (op == staff_console::Op::input) message.input_sequence = ++sequence;
        message.elapsed_ms = op == staff_console::Op::input ? ++elapsed : 0;
        message.body.assign(text.begin(), text.end());
        const auto inner = staff_console::encode(message, staff_console::Direction::viewer_to_host);
        if (!inner) return {};
        std::vector<std::uint8_t> proof(staff_console::proof_magic.begin(), staff_console::proof_magic.end());
        staff_console::detail::write32(proof, op == staff_console::Op::input ? static_cast<std::uint32_t>((static_cast<double>(now_us()) - painted) / 1'000) : 0);
        proof.insert(proof.end(), inner->begin(), inner->end());
        proof.resize(proof.size() + staff_console::signature_bytes);
        crypto::Signature signature{};
        crypto::sign(signature, staff_console::SignedText(manifest, proof).view(), (forged ? stranger : signing).secret);
        std::copy(signature.begin(), signature.end(), proof.end() - staff_console::signature_bytes);
        return proof;
    }
};
std::string hex(std::span<const std::uint8_t> bytes) {
    std::string text;
    for (const auto byte : bytes) { text += "0123456789abcdef"[byte >> 4]; text += "0123456789abcdef"[byte & 15]; }
    return text;
}

} // namespace

int main() {
    std::unique_ptr<HelperPort> helper;
    Technician technician;
    CaptureAnswer last; // Of the last picture, without its pixels.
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
            if (answer && answer->picture) { last.ask = answer->ask; last.nonce = answer->nonce; }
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
        } else if (word == "who") { // What the Agent would find in the manifest of a real connection.
            std::cout << hex(technician.manifest) << ' ' << hex(technician.signing.open) << std::endl;
        } else if (word == "paint" && helper) {
            if (technician.stamp != last.ask.stamp) { technician.sequence = technician.elapsed = 0; technician.stamp = last.ask.stamp; }
            for (int at = 0; at < 8; ++at) technician.frame[at] = static_cast<std::uint8_t>(std::uint64_t{last.ask.number} >> (56 - 8 * at));
            std::copy(last.nonce.begin(), last.nonce.end(), technician.frame.begin() + 8);
            technician.painted = static_cast<double>(Technician::now_us());
            std::cout << (helper->painted(technician.stamp, technician.sign(staff_console::Op::ack, {}, false)) ? "painted" : "refused") << std::endl;
        } else if ((word == "type" || word == "forge") && helper) {
            in >> text;
            LARGE_INTEGER began{}, now{};
            QueryPerformanceCounter(&began);
            const auto ms = [&] { QueryPerformanceCounter(&now); return static_cast<double>(now.QuadPart - began.QuadPart) * 1'000 / frequency.QuadPart; };
            const auto proof = technician.sign(staff_console::Op::input, text, word == "forge");
            if (proof.empty() || !helper->dispatch(technician.stamp, ++technician.dispatches, Technician::now_us() + 200'000, proof)) { std::cout << "unsent" << std::endl; continue; }
            std::optional<InputAnswer> answer;
            while (!(answer = helper->answered()) && ms() < 3'000) Sleep(1);
            std::cout << (!answer ? "silent" : answer->delivery == staff_console::Delivery::delivered ? "delivered" : answer->delivery == staff_console::Delivery::refused ? "refused" : "unknown") << " ms=" << ms() << std::endl;
        } else if (word == "leave" && helper) {
            helper->leave_input();
            for (const auto end = GetTickCount64() + 3'000; !helper->input_settled() && GetTickCount64() < end;) Sleep(1);
            std::cout << (!helper->input_settled() ? "open" : helper->input_lost() ? "lost" : "settled") << std::endl;
        } else if (word == "gone") {
            helper.reset();
            std::cout << "gone" << std::endl;
        } else std::cout << "what" << std::endl;
    }
    reader.join();
    return 0;
}
