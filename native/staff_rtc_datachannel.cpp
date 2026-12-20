// The only translation unit that knows the upstream API.
// https://github.com/paullouisageneau/libdatachannel/blob/v0.25.0/DOC.md
#include "staff_rtc_peer.hpp"
#include "staff_direct_contract.hpp"
#include <rtc/rtc.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <deque>
#include <future>
#include <mutex>

namespace frontera::staff_peer {
namespace {
class ChannelPort final : public RtcPort {
    int pc_ = -1, picture_ = -1, back_ = -1, probe_ = -1;
    std::atomic<bool> failed_{}, closed_{}, connected_{}, consent_{};
    std::mutex lock_;
    std::deque<RtcEvent> events_;
    std::string local_, remote_;
    RtcProfile profile_;
    std::future<bool> cleanup_;
    bool paired_{}, done_{};

    static ChannelPort& port(void* p) { return *static_cast<ChannelPort*>(p); }
    void post(RtcEvent::Kind type, const char* value = nullptr, std::size_t n = 0) noexcept {
        if (closed_) return;
        try {
            const std::scoped_lock guard(lock_);
            if (closed_) return;
            if (events_.size() >= 64 || n > 16384) { failed_ = true; return; }
            RtcEvent event{type};
            if (value) event.data.assign(value, value + n);
            events_.push_back(std::move(event));
        } catch (...) { failed_ = true; }
    }
    static void RTC_API offer(int, const char* sdp, const char* type, void* p) {
        if (!sdp || !type || std::strcmp(type, "offer") != 0) { port(p).failed_ = true; return; }
        port(p).post(RtcEvent::offer, sdp, strnlen(sdp, 12289));
    }
    static void RTC_API local(int, const char* value, const char*, void* p) {
        if (!value) { port(p).failed_ = true; return; }
        if (std::strncmp(value, "a=", 2) == 0) value += 2;
        port(p).post(RtcEvent::candidate, value, strnlen(value, 1025));
    }
    static void RTC_API gathered(int, rtcGatheringState state, void* p) {
        if (state == RTC_GATHERING_COMPLETE) port(p).post(RtcEvent::gathered);
    }
    static void RTC_API change(int, rtcState state, void* p) {
        port(p).connected_ = state == RTC_CONNECTED;
        if (state == RTC_FAILED || state == RTC_DISCONNECTED || state == RTC_CLOSED) port(p).failed_ = true;
    }
    static void RTC_API ice(int, rtcIceState state, void* p) {
        port(p).consent_ = state == RTC_ICE_CONNECTED || state == RTC_ICE_COMPLETED;
        if (state == RTC_ICE_FAILED || state == RTC_ICE_DISCONNECTED || state == RTC_ICE_CLOSED) port(p).failed_ = true;
    }
    static void RTC_API extra(int, int dc, void* p) {
        port(p).failed_ = true;
        rtcDeleteDataChannel(dc);
    }
    static void RTC_API closed(int, void* p) { port(p).failed_ = true; }
    static void RTC_API error(int, const char*, void* p) { port(p).failed_ = true; }
    static void RTC_API message(int id, const char* value, int size, void* p) {
        auto& self = port(p);
        if (!value || size <= 0 || (id != self.back_ && id != self.probe_)) { self.failed_ = true; return; }
        self.post(id == self.back_ ? RtcEvent::copy : RtcEvent::probe, value, static_cast<std::size_t>(size));
    }
    bool channel(int& id, const char* label, bool disposable) {
        rtcDataChannelInit init{};
        init.protocol = "FC03";
        init.reliability.unordered = init.reliability.unreliable = disposable;
        init.reliability.maxPacketLifeTime = disposable ? 150u : 0u;
        id = rtcCreateDataChannelEx(pc_, label, &init);
        if (id < 0) return false;
        rtcSetUserPointer(id, this);
        rtcReliability reliability{};
        char protocol[32]{}, name[64]{};
        return rtcGetDataChannelLabel(id, name, sizeof(name)) > 0 && std::strcmp(name, label) == 0 &&
            rtcGetDataChannelProtocol(id, protocol, sizeof(protocol)) > 0 && std::strcmp(protocol, init.protocol) == 0 &&
            rtcGetDataChannelReliability(id, &reliability) >= 0 && reliability.unordered == disposable &&
            reliability.unreliable == disposable && reliability.maxPacketLifeTime == init.reliability.maxPacketLifeTime &&
            !reliability.maxRetransmits && rtcSetClosedCallback(id, closed) >= 0 && rtcSetErrorCallback(id, error) >= 0 &&
            rtcSetMessageCallback(id, message) >= 0;
    }
    bool pair() {
        if (closed_ || failed_ || !connected_ || !consent_ || !rtcIsOpen(back_) || !rtcIsOpen(probe_) || !rtcIsOpen(picture_)) return false;
        char localValue[1030]{}, remoteValue[1030]{};
        const int n = rtcGetSelectedCandidatePair(pc_, localValue, sizeof(localValue), remoteValue, sizeof(remoteValue));
        if (n <= 0 || n >= static_cast<int>(sizeof(localValue))) return false;
        const auto attribute = [](const char* v) { return std::strncmp(v, "a=", 2) == 0 ? v + 2 : v; };
        if (paired_) return local_ == attribute(localValue) && remote_ == attribute(remoteValue);
        local_ = attribute(localValue);
        remote_ = attribute(remoteValue);
        return true;
    }
    bool destroy() {
        bool ok = true;
        if (pc_ >= 0) ok = rtcClosePeerConnection(pc_) >= 0;
        for (int id : {picture_, back_, probe_}) if (id >= 0 && rtcDeleteDataChannel(id) < 0) ok = false;
        if (pc_ >= 0 && rtcDeletePeerConnection(pc_) < 0) ok = false;
        rtcCleanup(); // One peer per process. Wait for callbacks off the session owner.
        return ok;
    }
public:
    ~ChannelPort() override {
        close();
        if (cleanup_.valid()) cleanup_.wait();
    }
    bool start(const RtcProfile& profile) override {
        if (!profile.qualified() || closed_ || pc_ >= 0) return false;
        // The first ordinary desktop can appear well after Hello. Recheck
        // the interface inventory before allowing the library to gather.
        const auto current = private_profile();
        if (!current.qualified() || current.local != profile.local || current.prefix != profile.prefix ||
            current.interface_index != profile.interface_index || current.pair_pin != profile.pair_pin) return false;
        profile_ = current;
        rtcInitLogger(RTC_LOG_NONE, nullptr);
        rtcConfiguration config{};
        config.bindAddress = profile.local.c_str();
#if defined(FRONTERA_TEST_CERTIFICATE) && defined(FRONTERA_LINE_RTC)
        config.bindAddress = "127.0.0.1";
#endif
        config.disableAutoNegotiation = true;
        config.portRangeBegin = 49152;
        config.portRangeEnd = 65535;
        config.maxMessageSize = 16384;
        // No servers, proxy, mux, TCP, media, certificate files or verification override.
        config.disableFingerprintVerification = false;
        pc_ = rtcCreatePeerConnection(&config);
        if (pc_ < 0) return false;
        rtcSetUserPointer(pc_, this);
        return rtcSetLocalDescriptionCallback(pc_, offer) >= 0 && rtcSetLocalCandidateCallback(pc_, local) >= 0 &&
            rtcSetStateChangeCallback(pc_, change) >= 0 && rtcSetIceStateChangeCallback(pc_, ice) >= 0 &&
            rtcSetGatheringStateChangeCallback(pc_, gathered) >= 0 && rtcSetDataChannelCallback(pc_, extra) >= 0 &&
            channel(picture_, "fc03.picture", true) && channel(back_, "fc03.return", false) &&
            channel(probe_, "fc03.probe", false) && rtcSetLocalDescription(pc_, "offer") >= 0;
    }
    bool answer(View sdp) override {
        // The owner has matched the signed-in session's one SHA-256 fingerprint.
        // The library checks that SDP fingerprint against the DTLS certificate.
        return !closed_ && !failed_ && rtcSetRemoteDescription(pc_, std::string(sdp.begin(), sdp.end()).c_str(), "answer") >= 0;
    }
    bool candidate(std::string_view value, std::string_view mid) override {
        // Validate the route before giving ICE a destination. In particular,
        // never send the first check over a different adapter after a VPN change.
        if (!pilot_route(profile_, value)) return false;
        return !closed_ && !failed_ && rtcAddRemoteCandidate(pc_, std::string(value).c_str(), std::string(mid).c_str()) >= 0;
    }
    std::optional<RtcEvent> next() override {
        if (closed_) return {};
        // A peer can send its signed Stop hint and close SCTP in the same
        // poll. Let the owner authenticate that hint before it starts a
        // fallback barrier. Never deliver a picture or input after failure.
        if (paired_) {
            const std::scoped_lock guard(lock_);
            for (auto it = events_.begin(); it != events_.end(); ++it) {
                if (it->kind != RtcEvent::probe || it->data.size() != direct::header_bytes + 64 ||
                    it->data[4] != static_cast<std::uint8_t>(direct::Op::hint)) continue;
                auto hint = std::move(*it);
                events_.erase(it);
                return hint;
            }
        }
        if (failed_ || (paired_ && !pair())) return RtcEvent{};
        if (!paired_ && pair()) {
            paired_ = true;
            return RtcEvent{RtcEvent::connected, {}, local_, remote_};
        }
        const std::scoped_lock guard(lock_);
        if (events_.empty()) return {};
        auto event = std::move(events_.front());
        events_.pop_front();
        return event;
    }
    std::size_t buffered() override {
        const int n = closed_ ? -1 : rtcGetBufferedAmount(picture_);
        if (n < 0) { failed_ = true; return 16384; }
        return static_cast<std::size_t>(n);
    }
    bool send(View wire, bool probe) override {
        if (!paired_ || !pair() || wire.empty() || wire.size() > 1098) return false;
        return rtcSendMessage(probe ? probe_ : picture_, reinterpret_cast<const char*>(wire.data()), static_cast<int>(wire.size())) >= 0;
    }
    void close() override {
        if (closed_.exchange(true)) return;
        try { cleanup_ = std::async(std::launch::async, [this] { return destroy(); }); }
        catch (...) { failed_ = true; (void)destroy(); } // Quiesce callbacks, never attest the failure.
    }
    bool settled() override {
        if (cleanup_.valid() && cleanup_.wait_for(std::chrono::seconds(0)) == std::future_status::ready) done_ = cleanup_.get();
        return done_;
    }
};
std::unique_ptr<RtcPort> create() { return std::make_unique<ChannelPort>(); }
} // namespace

RtcOptions private_rtc() { return {private_profile(), create}; }
} // namespace frontera::staff_peer
