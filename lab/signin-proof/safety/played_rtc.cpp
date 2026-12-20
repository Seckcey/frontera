// Test link only. Production requires its pinned RTC kit.
#include "../../../native/staff_rtc_played.hpp"
namespace frontera::staff_peer {
namespace {
std::unique_ptr<RtcPort> played() { return std::make_unique<PlayedRtc>(); }
}
// The WSS fixtures have no eligible network. Direct tests supply their own scripted port.
RtcOptions private_rtc() { return {{}, played}; }
}
