#include "staff_console_cases.hpp"
#include "staff_console_protocol.hpp"

using namespace frontera::staff_console;
using staff_console_cases::check;

int main(int count, char** values) {
    return staff_console_cases::run(count, values, "Staff console protocol", [](const std::vector<std::string>& lines) {
        int accepted = 0, refused = 0;
        for (const auto& line : lines) {
            std::istringstream words(line);
            std::string type, name, direction, verdict, hex;
            words >> type >> name >> direction >> verdict >> hex;
            if (type != "message") continue;
            std::vector<std::uint8_t> bytes;
            for (std::size_t at = 0; hex != "-" && at + 1 < hex.size(); at += 2)
                bytes.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(at, 2), nullptr, 16)));
            const auto from = direction == "host" ? Direction::host_to_viewer : Direction::viewer_to_host;
            const auto message = decode(bytes, from);
            check(message.has_value() == (verdict == "ok"), name + " should be " + verdict);
            if (message) {
                check(encode(*message, from) == bytes, name + " should encode to the same bytes");
                ++accepted;
            } else ++refused;
        }
        check(accepted >= 20 && refused >= 60, "the shared message cases were read");

        Message frame;
        frame.op = Op::frame;
        frame.generation = frame.mapping = 1;
        frame.frame[7] = frame.frame[8] = 1;
        frame.body.assign(max_message_bytes - header_bytes - frame.frame.size(), 0xFF);
        const auto largest = encode(frame, Direction::host_to_viewer);
        check(largest && largest->size() == max_message_bytes && decode(*largest, Direction::host_to_viewer), "the largest picture fits");
        frame.body.push_back(0xFF);
        check(!encode(frame, Direction::host_to_viewer), "a larger picture is refused");
        auto oversized = *largest;
        oversized.push_back(0xFF);
        check(!decode(oversized, Direction::host_to_viewer), "a larger message is refused");
    });
}
