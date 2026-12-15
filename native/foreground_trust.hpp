#pragma once

#include "desktop.hpp"

namespace frontera::foreground {

struct PipePeer {
    DWORD process = 0;
    DWORD session = MAXDWORD;

    bool operator==(const PipePeer&) const = default;
};

bool verify_service(const PipePeer& peer);
bool installed_helper();

} // namespace frontera::foreground
