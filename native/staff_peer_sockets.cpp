#include "staff_peer_sockets.hpp"

#include <winhttp.h>
#ifdef FRONTERA_TEST_CERTIFICATE
#include <cstdio>
#include <wincrypt.h>
#endif

#include <algorithm>
#include <cmath>
#include <deque>
#include <mutex>
#include <utility>

namespace frontera::staff_peer {
namespace {

constexpr std::size_t max_queued = 2 * 1'048'576; // Far more than any correct relay can have outstanding.

enum class Happened { opened, text, binary, closed };

std::wstring wide(std::string_view text) { return {text.begin(), text.end()}; } // Only for the checked ASCII of an address.

} // namespace

// What the two lanes report, in order.
struct PeerSockets::Queue {
    struct Event { Lane lane; Happened what; Bytes data; };
    std::mutex lock;
    std::deque<Event> events;
    std::size_t bytes = 0;
    HANDLE ready = nullptr; // Duplicated, so that a late callback never signals somebody else's handle.

    ~Queue() { if (ready) CloseHandle(ready); }
    void add(Lane lane, Happened what, Bytes data = {}) {
        const std::scoped_lock held(lock);
        bytes += data.size();
        events.push_back({lane, what, std::move(data)});
        SetEvent(ready);
    }
    bool full() {
        const std::scoped_lock held(lock);
        return bytes > max_queued;
    }
};

double monotonic_ms() {
    static const double per_ms = [] { LARGE_INTEGER ticks{}; QueryPerformanceFrequency(&ticks); return static_cast<double>(ticks.QuadPart) / 1'000; }();
    LARGE_INTEGER count{};
    QueryPerformanceCounter(&count);
    return static_cast<double>(count.QuadPart) / per_ms;
}

// One lane. Windows' callbacks hold a share each until the handle they belong to is really closed.
struct PeerSockets::Lane_ {
    Lane lane;
    std::shared_ptr<Queue> queue;
    std::recursive_mutex lock; // Windows may call back inside the call that started something.
    HINTERNET connection = nullptr, request = nullptr, socket = nullptr;
    HANDLE done = CreateEventW(nullptr, TRUE, FALSE, nullptr); // Nothing more will be sent.
    std::size_t limit = 0; // The largest message this lane may receive.
    bool silent = false, closing = false, goodbye = false, ended = false, sending = false;
    struct Outgoing { bool text = false; Bytes data; double until = 0; };
    std::deque<Outgoing> outgoing; // The first one belongs to Windows while `sending`.
    std::size_t waiting = 0;
    std::array<std::uint8_t, 16'384> piece{};
    Bytes message;
#ifdef FRONTERA_TEST_CERTIFICATE
    std::optional<std::array<std::uint8_t, 32>> test_certificate;
#endif

    ~Lane_() { if (done) CloseHandle(done); }

    void report(Happened what, Bytes data = {}) { if (!silent) queue->add(lane, what, std::move(data)); }

    void drop_handles() {
        for (auto* handle : {&socket, &request, &connection}) if (auto* old = std::exchange(*handle, nullptr)) WinHttpCloseHandle(old);
    }

    // The lane is over, for whatever reason. Reported once, and not at all after the owner closed it.
    void end() {
        if (std::exchange(ended, true)) return;
        report(Happened::closed);
        // Windows may still be reading the first one. It stays until this lane goes, which is after the handle has really closed.
        while (outgoing.size() > (sending ? 1u : 0u)) outgoing.pop_back();
        waiting = 0;
        SetEvent(done);
        drop_handles();
    }

    void receive() {
        if (ended || !socket) return;
        if (WinHttpWebSocketReceive(socket, piece.data(), static_cast<DWORD>(piece.size()), nullptr, nullptr) != NO_ERROR) end();
    }

    void received(const WINHTTP_WEB_SOCKET_STATUS& status) {
        if (ended) return;
        if (status.eBufferType == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) return end();
        if (closing) return receive(); // Read and dropped until the other side says goodbye. Leaving sooner would reset the connection and lose our last words.
        message.insert(message.end(), piece.begin(), piece.begin() + std::min<std::size_t>(status.dwBytesTransferred, piece.size()));
        const bool text = status.eBufferType == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE || status.eBufferType == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE;
        const bool whole = status.eBufferType == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE || status.eBufferType == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
        if (message.size() > limit) { // One byte too many is enough for the owner to refuse it. The rest is never read.
            message.resize(limit + 1);
            report(text ? Happened::text : Happened::binary, std::move(message));
            return;
        }
        if (whole) report(text ? Happened::text : Happened::binary, std::exchange(message, {}));
        if (queue->full()) return end();
        receive();
    }

    void pump() {
        if (ended || sending || !socket) return;
        if (outgoing.empty()) {
            if (!closing || std::exchange(goodbye, true)) return;
            const auto result = WinHttpWebSocketShutdown(socket, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
            if (result != NO_ERROR && result != ERROR_IO_PENDING) end();
            return;
        }
        auto& [text, data, until] = outgoing.front();
        if (monotonic_ms() >= until) return end(); // Too old. The other side could not go on without it, so this is the end.
        sending = true;
        if (WinHttpWebSocketSend(socket, text ? WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE : WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, data.data(), static_cast<DWORD>(data.size())) != NO_ERROR) end();
    }

#ifdef FRONTERA_TEST_CERTIFICATE
    bool expected_certificate() const {
        if (!test_certificate) return true;
        PCCERT_CONTEXT certificate = nullptr;
        DWORD size = sizeof(certificate);
        if (!WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &certificate, &size) || !certificate) return false;
        const auto digest = crypto::sha256({certificate->pbCertEncoded, certificate->cbCertEncoded});
        CertFreeCertificateContext(certificate);
        return digest == *test_certificate;
    }
#else
    static bool expected_certificate() { return true; }
#endif

    void answered(std::shared_ptr<Lane_>* share) {
        DWORD status = 0, size = sizeof(status);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX) ||
            status != HTTP_STATUS_SWITCH_PROTOCOLS || !expected_certificate()) return end();
        auto* own = new std::shared_ptr<Lane_>(*share); // Given back when the socket has closed.
        socket = WinHttpWebSocketCompleteUpgrade(request, reinterpret_cast<DWORD_PTR>(own));
        if (!socket) { delete own; return end(); }
        if (auto* old = std::exchange(request, nullptr)) WinHttpCloseHandle(old);
        report(Happened::opened);
        receive();
        pump();
    }

    static void CALLBACK called(HINTERNET handle, DWORD_PTR context, DWORD status, void* information, DWORD length) {
        auto* share = reinterpret_cast<std::shared_ptr<Lane_>*>(context);
        if (!share) return;
        if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) { delete share; return; }
        const auto it = *share;
        const std::scoped_lock held(it->lock);
        if (it->ended || (handle != it->request && handle != it->socket)) return;
        switch (status) {
        case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE: if (!WinHttpReceiveResponse(it->request, nullptr)) it->end(); break;
        case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE: it->answered(share); break;
        case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
            if (information && length >= sizeof(WINHTTP_WEB_SOCKET_STATUS)) it->received(*static_cast<WINHTTP_WEB_SOCKET_STATUS*>(information)); else it->end();
            break;
        case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE:
            if (!it->outgoing.empty()) { it->waiting -= it->outgoing.front().data.size(); it->outgoing.pop_front(); }
            it->sending = false;
            it->pump();
            break;
        case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
#ifdef FRONTERA_TEST_CERTIFICATE
            if (information && length >= sizeof(WINHTTP_ASYNC_RESULT))
                std::fprintf(stderr, "Loopback WinHTTP error %lu\n", static_cast<WINHTTP_ASYNC_RESULT*>(information)->dwError);
#endif
            it->end(); break;
        case WINHTTP_CALLBACK_STATUS_SECURE_FAILURE:
#ifdef FRONTERA_TEST_CERTIFICATE
            if (information && length >= sizeof(DWORD))
                std::fprintf(stderr, "Loopback TLS flags %lu\n", *static_cast<DWORD*>(information));
#endif
            it->end(); break;
        case WINHTTP_CALLBACK_STATUS_CLOSE_COMPLETE: it->end(); break;
        default: break;
        }
    }
};

PeerSockets::PeerSockets(SocketOptions options) : queue_(std::make_shared<Queue>()), options_(std::move(options)), ready_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {
    DuplicateHandle(GetCurrentProcess(), ready_, GetCurrentProcess(), &queue_->ready, 0, FALSE, DUPLICATE_SAME_ACCESS);
    session_ = WinHttpOpen(L"Frontera", options_.use_proxy ? WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
    if (!session_) return;
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    const bool ready = WinHttpSetOption(session_, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols)) && WinHttpSetTimeouts(session_, 5'000, 5'000, 12'000, 12'000) &&
                       WinHttpSetStatusCallback(session_, &Lane_::called, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0) != WINHTTP_INVALID_STATUS_CALLBACK;
    if (!ready) WinHttpCloseHandle(std::exchange(session_, nullptr));
}

PeerSockets::~PeerSockets() {
    for (const auto& it : lanes_) {
        if (!it) continue;
        const std::scoped_lock held(it->lock);
        it->silent = true;
        it->end();
    }
    if (session_) WinHttpCloseHandle(session_);
    if (ready_) CloseHandle(ready_);
}

Clock PeerSockets::now() {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    const auto wall = static_cast<std::int64_t>(std::uint64_t{time.dwHighDateTime} << 32 | time.dwLowDateTime);
    return {monotonic_ms(), (wall - 116'444'736'000'000'000) / 10'000};
}

bool PeerSockets::connect(Lane lane, const SocketAddress& address, std::string_view path, std::string_view origin) {
    auto& slot = lanes_[static_cast<std::size_t>(lane)];
    if (!session_ || !ready_ || slot) return false;
    slot = std::make_shared<Lane_>();
    slot->lane = lane;
    slot->queue = queue_;
    slot->limit = lane == Lane::control ? max_wire_bytes : max_viewer_media_bytes;
#ifdef FRONTERA_TEST_CERTIFICATE
    slot->test_certificate = options_.test_certificate;
#endif
    const std::scoped_lock held(slot->lock);
    slot->connection = WinHttpConnect(session_, wide(address.host).c_str(), address.port, 0);
    if (slot->connection) slot->request = WinHttpOpenRequest(slot->connection, L"GET", wide(path).c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    DWORD off = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    const auto header = L"Origin: " + wide(origin);
    bool ready = slot->request && WinHttpSetOption(slot->request, WINHTTP_OPTION_DISABLE_FEATURE, &off, sizeof(off)) && WinHttpSetOption(slot->request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0) &&
                 WinHttpAddRequestHeaders(slot->request, header.c_str(), static_cast<DWORD>(header.size()), WINHTTP_ADDREQ_FLAG_ADD);
#ifdef FRONTERA_TEST_CERTIFICATE
    if (options_.test_certificate) {
        DWORD accept = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
        ready = ready && WinHttpSetOption(slot->request, WINHTTP_OPTION_SECURITY_FLAGS, &accept, sizeof(accept));
    }
#endif
    auto* share = ready ? new std::shared_ptr<Lane_>(slot) : nullptr; // Given back when the request has closed.
    const auto context = reinterpret_cast<DWORD_PTR>(share);
    if (share && !WinHttpSetOption(slot->request, WINHTTP_OPTION_CONTEXT_VALUE, const_cast<DWORD_PTR*>(&context), sizeof(context))) { delete share; ready = false; }
    if (ready && WinHttpSendRequest(slot->request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, context)) return true;
    slot->silent = true;
    slot->end();
    return false;
}

bool PeerSockets::send(Lane lane, bool text, Bytes data, double until) {
    const auto& it = lanes_[static_cast<std::size_t>(lane)];
    if (!it || data.empty()) return false;
    const std::scoped_lock held(it->lock);
    if (it->ended || it->closing || !it->socket) return false;
    it->waiting += data.size();
    it->outgoing.push_back({text, std::move(data), until});
    it->pump();
    return !it->ended;
}

std::size_t PeerSockets::buffered(Lane lane) {
    const auto& it = lanes_[static_cast<std::size_t>(lane)];
    if (!it) return 0;
    const std::scoped_lock held(it->lock);
    return it->waiting;
}

void PeerSockets::close(Lane lane) {
    const auto& it = lanes_[static_cast<std::size_t>(lane)];
    if (!it) return;
    const std::scoped_lock held(it->lock);
    it->silent = true;
    if (lane == Lane::media || !it->socket) return it->end();
    if (std::exchange(it->closing, true)) return;
    it->pump();
}

bool PeerSockets::flushed(DWORD wait_ms) {
    const auto& it = lanes_[static_cast<std::size_t>(Lane::control)];
    return !it || WaitForSingleObject(it->done, wait_ms) == WAIT_OBJECT_0;
}

bool PeerSockets::deliver(PeerTransport& transport) {
    Queue::Event event;
    {
        const std::scoped_lock held(queue_->lock);
        for (;;) {
            if (queue_->events.empty()) { ResetEvent(ready_); return false; }
            auto at = queue_->events.begin();
            if (transport.v3()) {
                // Do not overtake earlier records on either mandatory lane.
                const auto priority = std::find_if(at, queue_->events.end(), [](const auto& e) { return e.lane == Lane::control; });
                if (priority != queue_->events.end()) at = priority;
            }
            event = std::move(*at);
            queue_->events.erase(at);
            queue_->bytes -= event.data.size();
            const auto& it = lanes_[static_cast<std::size_t>(event.lane)];
            if (it && !it->silent) break; // Written and read on the owner's thread only, apart from the failed connect.
        }
    }
    switch (event.what) {
    case Happened::opened: transport.opened(event.lane); break;
    case Happened::text: transport.text(event.lane, {reinterpret_cast<const char*>(event.data.data()), event.data.size()}); break;
    case Happened::binary: transport.binary(event.lane, event.data); break;
    case Happened::closed: transport.closed(event.lane); break;
    }
    return true;
}

void run_attempt(PeerTransport& transport, PeerSockets& sockets, HANDLE wake, const std::function<void()>& asked) {
    const auto look = [&] { if (wake && WaitForSingleObject(wake, 0) == WAIT_OBJECT_0) asked(); };
    while (transport.phase() != TransportPhase::ended) {
        // The owner comes before every message, and the limits after a few. So a flood holds up neither a Stop nor a deadline.
        for (int turn = 0; turn < 64; ++turn) {
            look();
            if (transport.phase() == TransportPhase::ended || !sockets.deliver(transport)) break;
        }
        transport.tick();
        const auto due = transport.next_wake();
        if (!due) break;
        const auto left = std::clamp(std::ceil(*due - sockets.now().monotonic), 0.0, 1'000.0);
        const HANDLE waits[] = {wake ? wake : sockets.ready(), sockets.ready()}; // Windows names the first one that is signaled.
        if (WaitForMultipleObjects(wake ? 2 : 1, waits, FALSE, static_cast<DWORD>(left)) == WAIT_OBJECT_0 && wake) asked();
    }
    sockets.flushed(1'000);
}

} // namespace frontera::staff_peer
