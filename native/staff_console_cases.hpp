#pragma once

// Reads the shared frontera_console_v2 cases for the two native tests.

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace staff_console_cases {

inline int checks = 0;
inline void check(bool passed, const std::string& what) {
    if (!passed) throw std::runtime_error(what);
    ++checks;
}

inline std::vector<std::string> lines(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("The shared cases are missing");
    std::vector<std::string> all;
    for (std::string line; std::getline(file, line);) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty() && line[0] != '#') all.push_back(line);
    }
    return all;
}

// The state machine has the traces and everything that happens in them. All other cases are about the messages.
inline bool of_trace(const std::string& line) { return line.starts_with("trace ") || (line[0] >= '0' && line[0] <= '9'); }

template <typename Run>
int run(int count, char** values, const char* name, Run run) {
    try {
        if (count != 2) throw std::runtime_error("Give the shared cases file");
        run(lines(values[1]));
        std::cout << name << " passed " << checks << " checks\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << name << " failed: " << error.what() << '\n';
        return 1;
    }
}

} // namespace staff_console_cases
