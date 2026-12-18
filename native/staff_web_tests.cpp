#include "staff_web_resources.hpp"
#include "staff_web_identity.hpp"
#include "staff_web_proof_state.hpp"

#include <wrl.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <thread>
#include <utility>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#endif

namespace {

using namespace frontera::staff_web;
namespace wire = frontera::tunnel_web;

constexpr auto viewer = "https://viewer.frontera-offline-qualification.com:9443";
constexpr auto socket = "wss://host.frontera-offline-qualification.com";
constexpr auto run = "11111111111111111111111111111111";
constexpr auto other_run = "33333333333333333333333333333333";
constexpr auto attempt = "22222222222222222222222222222222";
constexpr auto drain_nonce_a = "44444444444444444444444444444444";
constexpr auto drain_nonce_b = "55555555555555555555555555555555";
constexpr auto sid = "BAAAAAAAAAAAAAAAAAAAAA";
constexpr auto key1 = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
constexpr auto key2 = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
constexpr auto key3 = "DAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

unsigned checked = 0;

class IdentityProbe final : public Microsoft::WRL::RuntimeClass<Microsoft::WRL::RuntimeClassFlags<Microsoft::WRL::ClassicCom>,
                                                                IPersist, ISequentialStream> {
public:
    HRESULT STDMETHODCALLTYPE GetClassID(CLSID*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Read(void*, ULONG, ULONG*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Write(const void*, ULONG, ULONG*) override { return E_NOTIMPL; }
};

class NonPumpingSlotProbe final : public IUnknown {
public:
    ULONG add_refs = 0;
    ULONG releases = 0;
    ULONG refs = 1;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** out) override {
        if (!out) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown))) {
            *out = static_cast<IUnknown*>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        ++add_refs;
        return ++refs;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ++releases;
        return --refs;
    }
};

void check(bool condition, const char* description) {
    if (!condition) {
        std::fprintf(stderr, "Staff host policy failed: %s (%lu)\n", description, GetLastError());
        std::exit(1);
    }
    ++checked;
}

std::string manifest(std::string_view display = viewer, std::string_view wss = socket) {
    return "FRONTERA-STAFF-HOST-1\nviewer=" + std::string(display) + "\nsocket=" + std::string(wss) +
        "\nbytes=1048576\nsha256=" + std::string(64, 'a') + "\nwasm=0\n";
}

std::string replace(std::string source, std::string_view from, std::string_view to) {
    const auto position = source.find(from);
    if (position == source.npos) std::exit(2);
    source.replace(position, from.size(), to);
    return source;
}

void policy() {
    const auto package = parse_manifest(manifest());
    check(package && package->bytes == maximum_script && package->digest.front() == 0xaa && !package->wasm, "canonical package");
    const auto parsed_wasm = parse_manifest(replace(manifest(), "wasm=0", "wasm=1"));
    check(parsed_wasm && parsed_wasm->wasm, "explicit WebAssembly flag");
    for (const auto address : {"https://localhost", "https://127.0.0.1:9443", "https://[::1]:9443", "https://5.6.7.8",
        "https://alias.example.com", "https://alias.home.arpa", "https://alias.frontera.test", "https://alias.frontera.internal",
        "https://Viewer.qualify.com", "https://viewer.qualify.com.", "https://owner@viewer.qualify.com", "https://viewer.qualify.com/",
        "https://viewer.qualify.com?x", "https://viewer.qualify.com#x", "https://viewer.qualify.com:443",
        "https://viewer.qualify.com:00081", "https://viewer.qualify.com:65536", "https://xn--viewer.qualify.com",
        "https://%61.viewer.qualify.com", "https://viewer.qualify.com\\", "http://viewer.qualify.com"})
        check(!parse_manifest(manifest(address)), address);
    check(!parse_manifest(manifest("https://host.frontera-offline-qualification.com:9443", socket)), "distinct host even if ports differ");
    for (const auto name : {"device.localdomain", "device.intranet", "device.loopback", "device.mail", "device.private",
                            "localtest.me", "lvh.me", "nip.io", "sslip.io", "traefik.me", "vcap.me", "xip.io"}) {
        check(!parse_manifest(manifest(std::string("https://") + name)), name);
        check(!parse_manifest(manifest(viewer, std::string("wss://edge.") + name + ":9443")), name);
    }
    check(parse_manifest(manifest("https://notnip.io", "wss://nip.io.frontera-offline-qualification.com")).has_value(),
          "alias exclusions apply at DNS domain boundaries");
    check(!parse_manifest(replace(manifest(), "bytes=1048576", "bytes=1048577")), "size limit");
    check(!parse_manifest(replace(manifest(), "bytes=1048576", "bytes=001")), "canonical size");
    check(!parse_manifest(replace(manifest(), "sha256=a", "sha256=A")), "lowercase digest");
    check(!parse_manifest(manifest() + "\n"), "trailing data");
    check(!parse_manifest(replace(manifest(), "wasm=0", "wasm=0\nwasm=1")), "duplicate field");

    const auto prepare = std::string("H2 PREPARE ") + run + " " + socket;
    check(decode(prepare, Sender::native, *package).has_value(), "production prepare");
    check(!wire::decode(prepare, Sender::native), "fixture parser refuses public WSS");
    check(!decode(std::string("H2 PREPARE ") + run + " wss://127.0.0.1:9443", Sender::native, *package), "production refuses fixture");
    check(!decode(prepare + ":443", Sender::native, *package), "exact socket pin");
    const auto begin = std::string("H2 BEGIN ") + run + " HOST " + attempt + " " + sid + " " + key1 + " " + key2 +
        " 1000000 " + viewer + " " + socket + " " + key1 + " " + key3;
    check(decode(begin, Sender::native, *package).has_value(), "both pinned begin origins");
    check(!decode(replace(begin, viewer, "https://viewer.frontera-offline-qualification.com"), Sender::native, *package), "exact viewer port");
    check(!decode(begin, Sender::web, *package), "native commands rejected on ingress");
    check(decode(std::string("H2 INPUT ") + run + " 1 release", Sender::web, *package).has_value(),
          "valid lowercase release input accepted");
    check(!decode(std::string("H2 INPUT ") + run + " 1 RELEASE", Sender::web, *package),
          "invalid uppercase RELEASE input rejected");

    const Package doc{*package, {}, "sha256-fixture-digest"};
    const auto html = host_html(doc);
    check(html.find("name=\"frontera-viewer-origin\"") != html.npos && html.find("name=\"frontera-host-socket\"") != html.npos &&
        html.find("integrity=\"sha256-fixture-digest\"") != html.npos, "origin metadata and script integrity");
    const auto headers = host_headers(doc);
    const auto socket_wide = std::wstring(socket, socket + std::strlen(socket));
    check(headers.find(L"connect-src " + socket_wide + L"/frontera/v2/control " + socket_wide + L"/frontera/v2/media;") != headers.npos &&
          headers.find(L"wasm-unsafe-eval") == headers.npos && headers.find(L"default-src 'none'") != headers.npos &&
          headers.find(L"worker-src 'none'") != headers.npos && headers.find(L"wss://*") == headers.npos, "default CSP exact socket paths");
    check(host_headers(Package{*parsed_wasm, {}, "sha256-fixture-digest"}).find(L"'wasm-unsafe-eval'") != headers.npos,
          "WebAssembly CSP appears only when explicitly requested");
}

void proof() {
    const auto evidence_wire = [](std::string_view run_id, std::string_view subtype, std::string_view payload) {
        return "H2 EVIDENCE " + std::string(run_id) + " " + std::string(subtype) + " " + std::string(payload);
    };
    const auto painted_wire = [](std::string_view run_id, std::string_view grant, std::string_view frame, std::string_view seq) {
        return "H2 PAINTED " + std::string(run_id) + " " + std::string(grant) + " " + std::string(frame) + " " + std::string(seq);
    };
    const auto expect_evidence = [&](std::string_view run_id, std::string_view subtype, std::string_view payload,
                                     ProofKind expected_kind, const char* label) {
        const auto text = evidence_wire(run_id, subtype, payload);
        const auto parsed = decode_proof(text);
        const auto expected_run_pos = std::size_t{12};
        const auto expected_encoded_pos = expected_run_pos + run_id.size() + 1 + subtype.size() + 1;
        check(parsed && parsed->kind == expected_kind && parsed->run == run_id && parsed->encoded == payload &&
              parsed->run.data() == text.data() + expected_run_pos &&
              parsed->encoded.data() == text.data() + expected_encoded_pos &&
              parsed->capture_grant == 0 && parsed->native_frame == 0 && parsed->wire_frame_sequence == 0, label);
    };
    const auto expect_painted = [&](std::string_view run_id, std::string_view grant, std::string_view frame,
                                    std::string_view seq, Time expected_grant, Time expected_frame, Time expected_seq,
                                    const char* label) {
        const auto text = painted_wire(run_id, grant, frame, seq);
        const auto parsed = decode_proof(text);
        check(parsed && parsed->kind == ProofKind::painted && parsed->run == run_id &&
              parsed->run.data() == text.data() + 11 && parsed->encoded.empty() &&
              parsed->capture_grant == expected_grant && parsed->native_frame == expected_frame &&
              parsed->wire_frame_sequence == expected_seq, label);
    };

    const std::string_view ready_text = "H2 READY PROOF1";
    const auto ready_parsed = decode_proof(ready_text);
    check(ready_parsed && ready_parsed->kind == ProofKind::ready && ready_parsed->run.empty() &&
          ready_parsed->encoded.empty() && ready_parsed->capture_grant == 0 &&
          ready_parsed->native_frame == 0 && ready_parsed->wire_frame_sequence == 0, "canonical proof ready");

    expect_evidence(run, "MANIFEST", "AA", ProofKind::manifest, "1-byte all-zero opaque manifest envelope");
    expect_evidence(run, "MANIFEST", "AQ", ProofKind::manifest, "1-byte manifest envelope sextet Q");
    expect_evidence(run, "MANIFEST", "Ag", ProofKind::manifest, "1-byte manifest envelope sextet g");
    expect_evidence(run, "MANIFEST", "_w", ProofKind::manifest, "1-byte manifest envelope sextet w");
    expect_evidence(run, "STOP", "AAA", ProofKind::stop, "2-byte all-zero stop envelope");
    expect_evidence(run, "STOP", "AAE", ProofKind::stop, "2-byte stop envelope sextet E");
    expect_evidence(run, "STOP", "-_8", ProofKind::stop, "2-byte stop envelope base64url symbols");
    expect_evidence(run, "ENDED", "AAAA", ProofKind::ended, "3-byte all-zero ended envelope");
    expect_evidence(run, "ENDED", "a-_9", ProofKind::ended, "3-byte ended envelope full alphabet");
    expect_evidence(run, "ENDED", "Az0_", ProofKind::ended, "3-byte ended envelope trailing underscore");
    expect_evidence(run, "ENDED", "Az0-", ProofKind::ended, "3-byte ended envelope trailing hyphen");
    expect_evidence("00000000000000000000000000000001", "MANIFEST", "AQ", ProofKind::manifest, "lowest nonzero run");
    expect_evidence("0123456789abcdef0123456789abcdef", "STOP", "AAE", ProofKind::stop, "all lowercase hex digits run");
    expect_evidence("ffffffffffffffffffffffffffffffff", "ENDED", "a-_9", ProofKind::ended, "highest lowercase hex run");

    const auto max_2046 = std::string(2727, 'A') + "_";
    const auto max_2047 = std::string(2729, 'a') + "w";
    const auto max_2048 = std::string(2730, 'A') + "8";
    expect_evidence(run, "MANIFEST", max_2046, ProofKind::manifest, "2046-byte envelope");
    expect_evidence(run, "STOP", max_2047, ProofKind::stop, "2047-byte envelope");
    expect_evidence(run, "ENDED", max_2048, ProofKind::ended, "exact 2048-byte max envelope");

    expect_painted(run, "1", "1", "1", 1, 1, 1, "minimum positive painted fields");
    expect_painted(run, "7", "42", "19", 7, 42, 19, "distinct painted field order");
    expect_painted(run, "9007199254740991", "9007199254740991", "9007199254740991",
                   wire::maximum_wire_integer, wire::maximum_wire_integer, wire::maximum_wire_integer,
                   "maximum JS-safe painted integers");
    expect_painted("0123456789abcdef0123456789abcdef", "1", "9007199254740991", "2",
                   1, wire::maximum_wire_integer, 2, "mixed painted bounds");

    check(!decode_proof(""), "empty wire rejected");
    const auto wire_4096 = evidence_wire(run, "MANIFEST", std::string(4042, 'A'));
    const auto wire_4097 = evidence_wire(run, "MANIFEST", std::string(4043, 'A'));
    const auto ready_4097 = std::string("H2 READY PROOF1 ") + std::string(4081, 'A');
    check(wire_4096.size() == wire::maximum_message && !decode_proof(wire_4096), "4096-byte wire oversized envelope rejected");
    check(wire_4097.size() == wire::maximum_message + 1 && !decode_proof(wire_4097), "4097-byte wire rejected");
    check(ready_4097.size() == wire::maximum_message + 1 && !decode_proof(ready_4097), "4097-byte ready wire rejected");

    const std::string bad_envelopes[] = {
        "A", "AAAAA", std::string(2729, 'A'),
        std::string(2732, 'A'), std::string(2734, 'A'),
        "AB", "AC", "AE", "AI", "AP", "AR", "A-", "A_",
        "AAB", "AAC", "AAD", "AA9", "AA-", "AA_",
        std::string(2729, 'A') + "B", std::string(2729, 'A') + "x",
        std::string(2730, 'A') + "B", std::string(2730, 'A') + "C", std::string(2730, 'A') + "9", std::string(2730, 'A') + "_",
        "=", "A=", "AA=", "AA==", "AAA=", "AAAA=", "====",
        std::string(2730, 'A') + "=", std::string(2731, 'A') + "=",
        "AA+A", "AA/A", "+AAA", "/AAA", "AAA+", "AAA/",
        "{}", "AA.A", "AA:A", "AA%A", "AA~A",
    };
    for (const auto& bad_envelope : bad_envelopes) {
        const auto text = evidence_wire(run, "MANIFEST", bad_envelope);
        check(!decode_proof(text), "invalid evidence envelope rejected");
    }
    const auto stop_over = evidence_wire(run, "STOP", std::string(2732, 'A'));
    const auto ended_over = evidence_wire(run, "ENDED", std::string(2732, 'A'));
    check(!decode_proof(stop_over) && !decode_proof(ended_over), "2049-byte envelope rejected for STOP and ENDED");

    const std::string_view bad_numbers[] = {
        "0", "01", "00", "0007", "-1", "-0", "+1",
        "9007199254740992", "9223372036854775807", "9223372036854775808", "999999999999999999999999999",
        "1.0", "1e1", "0x1", "1a", "a", "1_0",
    };
    for (const auto bad_number : bad_numbers) {
        const auto bad_grant = painted_wire(run, bad_number, "1", "1");
        const auto bad_frame = painted_wire(run, "1", bad_number, "1");
        const auto bad_seq = painted_wire(run, "1", "1", bad_number);
        check(!decode_proof(bad_grant) && !decode_proof(bad_frame) && !decode_proof(bad_seq),
              "invalid painted integer rejected in all three positions");
    }

    const std::string_view bad_runs[] = {
        "00000000000000000000000000000000",
        "1111111111111111111111111111111",
        "111111111111111111111111111111111",
        "1111111111111111111111111111111A",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "1111111111111111111111111111111g",
        "11111111-1111-1111-1111-11111111",
    };
    for (const auto bad_run : bad_runs) {
        const auto bad_ev = evidence_wire(bad_run, "MANIFEST", "AA");
        const auto bad_pt = painted_wire(bad_run, "1", "2", "3");
        check(!decode_proof(bad_ev) && !decode_proof(bad_pt), "invalid run rejected");
    }

    const std::string bad_messages[] = {
        "H1 READY PROOF1", "H3 READY PROOF1", "h2 READY PROOF1", "H20 READY PROOF1", "FRONTERA-TUNNEL-2 READY PROOF1",
        "H2 READY PROOF0", "H2 READY PROOF2", "H2 READY PROOF10", "H2 READY proof1", "H2 READY PROOF", "H2 READY 1",
        "H1 EVIDENCE " + std::string(run) + " MANIFEST AA",
        "H3 PAINTED " + std::string(run) + " 1 2 3",
        "H2 READY " + std::string(run) + " PROOF1",
        "H2 READY PROOF1 " + std::string(run),
        "H2 READY PROOF1 extra",
        "H2 ready PROOF1",
        "H2 evidence " + std::string(run) + " MANIFEST AA",
        "H2 painted " + std::string(run) + " 1 2 3",
        "H2 EVIDENCE " + std::string(run) + " MANIFEST",
        "H2 EVIDENCE " + std::string(run) + " MANIFEST AA extra",
        "H2 EVIDENCE MANIFEST AA",
        "H2 EVIDENCE " + std::string(run) + " manifest AA",
        "H2 EVIDENCE " + std::string(run) + " stop AA",
        "H2 EVIDENCE " + std::string(run) + " ended AA",
        "H2 EVIDENCE " + std::string(run) + " READY AA",
        "H2 EVIDENCE " + std::string(run) + " PAINTED AA",
        "H2 EVIDENCE " + std::string(run) + " BEGIN AA",
        "H2 EVIDENCE " + std::string(run) + " UNKNOWN AA",
        "H2 PAINTED " + std::string(run) + " 1 2",
        "H2 PAINTED " + std::string(run) + " 1 2 3 4",
        "H2 PAINTED " + std::string(run) + " 1 2 3 extra",
        "H2 PAINTED 1 2 3",
        "H2 UNKNOWN " + std::string(run) + " AA",
        "H2 READY",
        "H2 PREPARED " + std::string(run) + " " + key1 + " " + key2,
        "H2 GRANT " + std::string(run) + " 1 0 1000000 3000",
        "H2 FRAME " + std::string(run) + " 1 1",
        "H2 RELEASED " + std::string(run) + " 1",
        "H2 INPUT " + std::string(run) + " 1 RELEASE",
        "H2 INPUT " + std::string(run) + " 1 release",
        "H2 DRAIN " + std::string(run) + " " + attempt,
        "H2 ENDED " + std::string(run) + " 1",
        "H2 PREPARE " + std::string(run) + " " + socket,
        "H2 BEGIN " + std::string(run) + " HOST " + attempt + " " + sid + " " + key1 + " " + key2 +
            " 1000000 " + viewer + " " + socket + " " + key1 + " " + key3,
        "H2 PIXELS " + std::string(run) + " 1 1 640 480 1000000",
        "H2 STOP " + std::string(run),
        "H2 DRAINED " + std::string(run) + " " + attempt,
        "FRONTERA-TUNNEL-2 HELLO " + std::string(run) + "\n",
        " H2 READY PROOF1", "H2 READY PROOF1 ", "H2  READY PROOF1", "H2 READY  PROOF1",
        " H2 EVIDENCE " + std::string(run) + " MANIFEST AA",
        "H2 EVIDENCE " + std::string(run) + " MANIFEST AA ",
        "H2 EVIDENCE  " + std::string(run) + " MANIFEST AA",
        "H2 EVIDENCE " + std::string(run) + "  MANIFEST AA",
        "H2 EVIDENCE " + std::string(run) + " MANIFEST  AA",
        "H2 EVIDENCE " + std::string(run) + " MANIFEST ",
        " H2 PAINTED " + std::string(run) + " 1 2 3",
        "H2 PAINTED " + std::string(run) + " 1 2 3 ",
        "H2 PAINTED  " + std::string(run) + " 1 2 3",
        "H2 PAINTED " + std::string(run) + " 1  2 3",
        "H2 PAINTED " + std::string(run) + " 1 2  3",
        "H2\tREADY PROOF1", "H2 READY\tPROOF1", "H2\vREADY PROOF1", "H2\fREADY PROOF1",
        "H2\nREADY PROOF1", "H2\rREADY PROOF1", "H2 READY PROOF1\n", "H2 READY PROOF1\r", "H2 READY PROOF1\r\n",
        "H2 EVIDENCE\t" + std::string(run) + " MANIFEST AA",
        "H2 EVIDENCE " + std::string(run) + " MANIFEST AA\n",
        "H2 EVIDENCE " + std::string(run) + " MANIFEST AA\r\n",
        "H2 PAINTED " + std::string(run) + " 1\t2 3",
        "H2 PAINTED " + std::string(run) + " 1 2 3\n",
        "H2 PAINTED " + std::string(run) + " 1 2 3\r\n",
        "H2\xc2\xa0" "READY PROOF1", "H2 READY PROOF1\x7f", "H2 READY PROOF1\x1f",
        evidence_wire(run, "MANIFEST", "AA") + "\xc2\xa0",
    };
    for (const auto& bad_message : bad_messages) {
        check(!decode_proof(bad_message), "wrong version, field, direction, legacy verb, or whitespace rejected");
    }

    auto nul_ready = std::string("H2 READY PROOF1");
    nul_ready.push_back('\0');
    auto nul_evidence = evidence_wire(run, "MANIFEST", "AA");
    nul_evidence.push_back('\0');
    auto nul_painted = painted_wire(run, "1", "2", "3");
    nul_painted.push_back('\0');
    auto embedded_nul = std::string("H2 READY");
    embedded_nul.push_back('\0');
    embedded_nul.append("PROOF1");
    check(!decode_proof(nul_ready) && !decode_proof(nul_evidence) &&
          !decode_proof(nul_painted) && !decode_proof(embedded_nul), "NUL terminators and embedded NUL rejected");

    const auto package = parse_manifest(manifest());
    const auto manifest_sample = evidence_wire(run, "MANIFEST", "AA");
    const auto painted_sample = painted_wire(run, "1", "2", "3");
    check(package && decode("H2 READY", Sender::web, *package).has_value() &&
          !decode(ready_text, Sender::web, *package) && !decode(ready_text, Sender::native, *package) &&
          !decode(manifest_sample, Sender::web, *package) && !decode(manifest_sample, Sender::native, *package) &&
          !decode(painted_sample, Sender::web, *package) && !decode(painted_sample, Sender::native, *package) &&
          !wire::decode(ready_text, Sender::web), "existing bridge decode remains unchanged and disjoint from proof messages");
}

void identity() {
    const auto object = Microsoft::WRL::Make<IdentityProbe>();
    const auto other = Microsoft::WRL::Make<IdentityProbe>();
    Microsoft::WRL::ComPtr<IPersist> persist;
    Microsoft::WRL::ComPtr<ISequentialStream> stream, other_stream;
    check(object && other && SUCCEEDED(object.As(&persist)) && SUCCEEDED(object.As(&stream)) &&
          SUCCEEDED(other.As(&other_stream)), "distinct COM projections obtained");
    check(static_cast<IUnknown*>(persist.Get()) != static_cast<IUnknown*>(stream.Get()) &&
          same_com_identity(persist.Get(), stream.Get()), "distinct projections have the same canonical COM identity");
    check(!same_com_identity(persist.Get(), other_stream.Get()) && !same_com_identity(nullptr, stream.Get()),
          "different COM objects and unknown senders rejected");
}

void buffers() {
    check(rgba_bytes(1920, 1080) == 8'294'400 && rgba_bytes(23, 17) == 1'564 && rgba_bytes(1, 1) == 4, "variable exact RGBA sizes");
    check(!rgba_bytes(1921, 1080) && !rgba_bytes(1920, 1081) && !rgba_bytes(0, 2) && !rgba_bytes(12, -2), "size limits");
    FrameSlot slot;
    check(slot.drained() && slot.stage(1) && !slot.drained(), "single staged frame");
    check(!slot.stage(2) && !slot.release(1), "cannot replace staged frame or release before post");
    check(slot.issue() && !slot.release(2) && !slot.close_released(), "match issued frame");
    check(slot.release(1) && !slot.close_released(), "reentrant release waits for COM return");
    slot.returned(true);
    check(slot.close_released() && slot.drained(), "explicit release and drain");
    check(!slot.release(1) && !slot.stage(1) && slot.stage(2), "duplicates and stale frames rejected");
    slot.abort_stage();
    check(slot.drained() && slot.stage(3) && slot.issue(), "unposted buffer can abort");
    slot.returned(false);
    check(!slot.drained() && !slot.stage(4), "unknown post holds slot and forbids drain");
    check(slot.release(3) && slot.close_released() && !slot.drained() && !slot.stage(4), "uncertain post remains terminal after late release");

    {
        FrameSlot failed_stage;
        check(failed_stage.stage(1) && !failed_stage.drained(), "stage before failed unposted close");
        failed_stage.fail_stage();
        check(!failed_stage.drained() && !failed_stage.stage(2), "failed unposted close leaves slot uncertain and blocks future stages");
    }

    NonPumpingSlotProbe probe;
    Microsoft::WRL::ComPtr<IUnknown> buffer;
    buffer.Attach(&probe);
    Microsoft::WRL::ComPtr<IUnknown> retained = buffer;
    Microsoft::WRL::ComPtr<IUnknown> shared;
    const auto add_refs_before_swap = probe.add_refs;
    const auto releases_before_swap = probe.releases;
    shared.Swap(retained);
    check(probe.add_refs == add_refs_before_swap && probe.releases == releases_before_swap &&
          shared.Get() == &probe && !retained && buffer.Get() == &probe && probe.refs == 2,
          "empty-slot ComPtr swap transfers pre-acquired retained reference without COM AddRef or Release");
    shared.Reset();
    buffer.Reset();
    check(probe.refs == 0 && probe.add_refs == 1 && probe.releases == 2,
          "pre-acquired retained slot releases cleanly without leaking COM references");
}

void embedded(const wchar_t* binary, bool present) {
    const auto module = LoadLibraryExW(binary, nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    check(module != nullptr, "PE mapped as data only");
    const auto package = read_package(module);
    check(package.has_value() == present, "expected package resources");
    if (present) {
        check(package->javascript.size() == package->manifest.bytes && package->integrity.starts_with("sha256-"), "exact verified PE bundle");
    } else {
        check(!FindResourceW(module, MAKEINTRESOURCEW(manifest_resource), RT_RCDATA) &&
              !FindResourceW(module, MAKEINTRESOURCEW(script_resource), RT_RCDATA), "unpinned PE has neither host resource");
    }
    FreeLibrary(module);
}

void profile() {
    PrivateProfile profile;
    check(profile.create(), "private profile created for current user");
    const auto parent = profile.path();
    const auto child = parent / L"Default";
    const bool made_child = CreateDirectoryW(child.c_str(), nullptr) != FALSE;
    const bool recognized = profile.contains(child) && !profile.contains(parent) && !profile.contains(parent.parent_path());
    const auto file = child / L"profile-test";
    const auto opened = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool made_file = opened != INVALID_HANDLE_VALUE && CloseHandle(opened);
    const bool removed = profile.remove();
    check(made_child && recognized && made_file && removed && GetFileAttributesW(parent.c_str()) == INVALID_FILE_ATTRIBUTES,
          "only the guarded owned directory and browser descendants were removed");
}

struct ProofHarness {
    Manifest pkg;
    ProofState state;
    std::uint64_t generation = 1;
    Time now = 100'000;
    bool page_completed = true;
    bool viewport_ok = true;
    bool closing = false;
    std::function<bool(Action, std::string_view)> authorize;
    std::function<void(std::string_view)> on_message;
    std::function<void(const BufferClosed&)> on_buffer_closed;
    std::function<void(std::string_view, bool)> on_pre_prepare_current;
    std::function<void(std::string_view)> on_post_authorize_current;
    std::function<void(Action, std::string_view)> on_pre_post_current;
    std::function<void(Kind)> on_after_finish_post;
    std::vector<std::pair<Action, std::string>> authorized;
    std::vector<std::string> delivered;
    std::vector<BufferClosed> buffer_closes;
    std::vector<std::string> events;

    explicit ProofHarness(const Manifest& m, std::uint64_t gen = 1)
        : pkg(m), state(m, attempt), generation(gen),
          authorize([](Action, std::string_view) { return true; }) {}

    bool open() const { return !closing && !state.failed() && viewport_ok; }

    void flush_buffer_closed() {
        while (auto notice = state.take_buffer_close_notice()) {
            BufferClosed event{
                Page{generation, state.loaded()},
                std::move(notice->run),
                notice->capture_grant,
                notice->frame_id,
                notice->disposition,
            };
            const char* tag = event.disposition == BufferCloseDisposition::released_and_closed ? "released"
                : event.disposition == BufferCloseDisposition::unissued_discarded ? "discarded"
                : "uncertain";
            events.push_back(std::string("close:") + tag + ":" + std::to_string(event.capture_grant) + ":" +
                             std::to_string(event.frame_id));
            buffer_closes.push_back(event);
            if (on_buffer_closed) on_buffer_closed(event);
        }
    }

    void close() {
        if (closing) return;
        state.on_close();
        closing = true;
        flush_buffer_closed();
    }

    void fail_surface(const char* reason) {
        state.mark_failed(reason);
        if (!closing) close();
        else flush_buffer_closed();
    }

    bool allow(Action action, std::string_view wire) {
        authorized.emplace_back(action, std::string(wire));
        return authorize(action, wire);
    }

    Decision early(std::string_view wire) { return state.on_early_message(wire); }

    void complete_navigation() {
        if (state.on_navigation_completed()) receive("H2 READY PROOF1");
    }

    bool allow_socket(Action action, std::string_view target, std::function<void()> com_hook = {}) {
        if (!open() || !state.sockets_allowed(now) || !state.loaded()) return false;
        if (com_hook) com_hook();
        if (!open() || !page_completed || !state.sockets_allowed(now) || !allow(action, target) ||
            !open() || !state.sockets_allowed(now)) return false;
        return true;
    }

    void replay_deferred() {
        while (open() && page_completed) {
            auto reply = state.take_deferred_reply();
            if (!reply) break;
            receive_impl(reply->wire, true, std::move(reply->order_lease), true);
        }
        if (!open() || !page_completed) state.clear_deferred_replies();
    }

    Decision receive(std::string_view wire, bool close_ok = true) {
        return receive_impl(wire, close_ok, {}, false);
    }

    Decision receive_impl(std::string_view wire, bool close_ok, ProofState::OrderLease order_lease, bool from_replay) {
        if (!from_replay && !order_lease) {
            auto start = state.begin_incoming(wire, now);
            if (start.decision == Decision::fail) {
                flush_buffer_closed();
                return Decision::fail;
            }
            if (start.decision != Decision::accept) return start.decision;
            order_lease = std::move(start.lease);
        }
        bool had_order_lease = static_cast<bool>(order_lease);
        struct ScopeCleanup {
            ProofState::OrderLease& lease;
            ~ScopeCleanup() { lease.release(); }
        } cleanup{order_lease};
        const auto finish_order = [&] {
            order_lease.release();
            if (had_order_lease && !from_replay) {
                if (open() && page_completed) replay_deferred();
                else state.clear_deferred_replies();
            }
        };
        if (on_pre_prepare_current) on_pre_prepare_current(wire, from_replay);
        if (!open() || !page_completed) {
            finish_order();
            return Decision::reject;
        }
        const auto plan = state.prepare_incoming(wire, now, order_lease.token());
        if (plan.order_token) {
            order_lease.adopt(state, plan.order_token);
            had_order_lease = true;
        }
        if (plan.decision != Decision::accept) {
            if (plan.decision == Decision::fail) {
                order_lease.release();
                flush_buffer_closed();
            } else {
                finish_order();
            }
            return plan.decision;
        }
        if (!allow(plan.action, wire) || !open() || !page_completed) {
            finish_order();
            return Decision::reject;
        }
        if (on_post_authorize_current) on_post_authorize_current(wire);
        if (!open() || !page_completed) {
            finish_order();
            return Decision::reject;
        }
        const auto committed = state.commit_incoming(plan, now);
        if (committed != Decision::accept) {
            if (committed == Decision::fail) {
                order_lease.release();
                flush_buffer_closed();
            } else {
                finish_order();
            }
            return committed;
        }
        order_lease.release();
        delivered.emplace_back(wire);
        events.push_back("msg:" + std::string(wire));
        if (on_message) on_message(wire);
        if (plan.message.bridge && plan.message.bridge->kind == Kind::released) {
            if (!open()) {
                if (!closing && !state.failed()) fail_surface("borrowed viewport invalid");
                else flush_buffer_closed();
            } else if (state.try_close_released_buffer()) {
                const bool ok = state.complete_buffer_close(close_ok, now);
                flush_buffer_closed();
                if (!ok) return Decision::fail;
            }
        }
        if (had_order_lease && !from_replay) {
            if (open() && page_completed) replay_deferred();
            else state.clear_deferred_replies();
        }
        return Decision::accept;
    }

    bool post(std::string_view wire, std::function<void()> com_hook = {}, bool com_ok = true,
              std::function<void()> pre_auth_current_hook = {}) {
        const auto cmd = decode_outgoing(wire, pkg);
        if (!cmd) return false;
        if (cmd->is_stop()) state.revoke();
        if (cmd->is_idle() && !state.observe_time(now)) return false;
        const auto action = state.outgoing_action(*cmd, now);
        if (!action) return false;
        if (pre_auth_current_hook) pre_auth_current_hook();
        if (on_pre_post_current) on_pre_post_current(*action, wire);
        if (!open() || !page_completed) return false;
        if ((cmd->is_idle() && !state.observe_time(now)) || state.outgoing_action(*cmd, now) != action) return false;
        if (!allow(*action, wire)) return false;
        if (!open() || !state.begin_outgoing_post(*cmd, now)) return false;
        if (com_hook) com_hook();
        const bool post_ok = com_ok && open() && page_completed;
        state.finish_outgoing_post(*cmd, post_ok, now);
        if (!post_ok) {
            flush_buffer_closed();
            return false;
        }
        if (on_after_finish_post && cmd->bridge) on_after_finish_post(cmd->bridge->kind);
        replay_deferred();
        return open() && state.outgoing_result(cmd->kind);
    }

    wire::PixelPost post_pixels(std::string_view wire, std::size_t rgba_size,
                                std::function<void()> post_hook = {}, bool post_ok = true, bool close_ok = true,
                                std::function<void()> pre_auth_hook = {},
                                bool alloc_ok = true, bool abort_close_ok = true, bool fail_on_unknown_post = false) {
        if (state.post_busy() || !open() || !page_completed) return wire::PixelPost::not_posted;
        const auto bytes = state.stage_pixels(wire, rgba_size, now);
        if (!bytes) return wire::PixelPost::not_posted;
        if (!alloc_ok) {
            state.abort_staged_pixels(abort_close_ok);
            if (abort_close_ok) fail_surface("shared RGBA allocation");
            else fail_surface("unposted buffer close");
            return wire::PixelPost::not_posted;
        }
        if (pre_auth_hook) pre_auth_hook();
        if (!open() || !page_completed || !state.staged_pixels_live(now) || !allow(Action::pixels, wire) ||
            !open() || !state.issue_staged_pixels(now)) {
            state.abort_staged_pixels(abort_close_ok);
            if (!abort_close_ok) fail_surface("unposted buffer close");
            else flush_buffer_closed();
            return wire::PixelPost::not_posted;
        }
        if (post_hook) post_hook();
        state.finish_pixels_post(post_ok, now);
        if (!post_ok) {
            if (state.try_close_released_buffer()) {
                state.complete_buffer_close(close_ok, now);
            }
            if (fail_on_unknown_post) fail_surface("uncertain shared-buffer post");
            else flush_buffer_closed();
            return wire::PixelPost::unknown;
        }
        if (!open()) {
            if (!closing && !state.failed()) fail_surface("borrowed viewport invalid");
            else flush_buffer_closed();
            return wire::PixelPost::posted;
        }
        if (state.try_close_released_buffer()) {
            const bool ok = state.complete_buffer_close(close_ok, now);
            if (!ok) fail_surface("released buffer close");
            else flush_buffer_closed();
            return wire::PixelPost::posted;
        }
        flush_buffer_closed();
        return wire::PixelPost::posted;
    }
};

std::string prepare_wire(std::string_view run_id = run) {
    return "H2 PREPARE " + std::string(run_id) + " " + socket;
}

std::string prepared_wire(std::string_view run_id = run) {
    return "H2 PREPARED " + std::string(run_id) + " " + key1 + " " + key2;
}

std::string begin_wire(std::string_view run_id = run, Time expires_unix_ms = 1'000'000) {
    return "H2 BEGIN " + std::string(run_id) + " HOST " + attempt + " " + sid + " " + key1 + " " + key2 + " " +
        std::to_string(expires_unix_ms) + " " + viewer + " " + socket + " " + key1 + " " + key3;
}

std::string make_evidence_wire(std::string_view run_id, std::string_view subtype, std::string_view payload = "AQ") {
    return "H2 EVIDENCE " + std::string(run_id) + " " + std::string(subtype) + " " + std::string(payload);
}

std::string grant_wire(Time seq = 1, Time until_unix_ms = 103'000, std::string_view run_id = run,
                       Time elapsed = 10, Time ttl = 3000) {
    return "H2 GRANT " + std::string(run_id) + " " + std::to_string(seq) + " " + std::to_string(elapsed) + " " +
        std::to_string(until_unix_ms) + " " + std::to_string(ttl);
}

std::string frame_wire(Time grant_seq = 1, Time frame_id = 1, std::string_view run_id = run) {
    return "H2 FRAME " + std::string(run_id) + " " + std::to_string(grant_seq) + " " + std::to_string(frame_id);
}

std::string idle_wire(Time grant_seq, Time frame_id, std::string_view run_id = run) {
    return "H2 IDLE " + std::string(run_id) + " " + std::to_string(grant_seq) + " " + std::to_string(frame_id);
}

std::string pixels_wire(Time grant_seq, Time frame_id, Time not_after_unix_ms, std::string_view run_id = run) {
    return "H2 PIXELS " + std::string(run_id) + " " + std::to_string(grant_seq) + " " + std::to_string(frame_id) +
        " 1 1 " + std::to_string(not_after_unix_ms);
}

std::string released_wire(Time frame_id, std::string_view run_id = run) {
    return "H2 RELEASED " + std::string(run_id) + " " + std::to_string(frame_id);
}

std::string make_painted_wire(Time grant_seq, Time frame_id, Time wire_seq, std::string_view run_id = run) {
    return "H2 PAINTED " + std::string(run_id) + " " + std::to_string(grant_seq) + " " + std::to_string(frame_id) +
        " " + std::to_string(wire_seq);
}

std::string input_wire(Time grant_seq = 1, std::string_view run_id = run) {
    return "H2 INPUT " + std::string(run_id) + " " + std::to_string(grant_seq) + " release";
}

std::string stop_wire(std::string_view run_id = run) {
    return "H2 STOP " + std::string(run_id);
}

std::string drain_wire(std::string_view nonce = drain_nonce_a, std::string_view run_id = run) {
    return "H2 DRAIN " + std::string(run_id) + " " + std::string(nonce);
}

std::string drained_wire(std::string_view nonce = drain_nonce_a, std::string_view run_id = run) {
    return "H2 DRAINED " + std::string(run_id) + " " + std::string(nonce);
}

std::string ended_wire(bool clean, std::string_view run_id = run) {
    return "H2 ENDED " + std::string(run_id) + (clean ? " 1" : " 0");
}

void bring_to_active(ProofHarness& h, bool with_manifest = true) {
    h.complete_navigation();
    check(h.receive("H2 READY PROOF1") == Decision::accept, "ready proof1 accepted");
    check(h.post(prepare_wire()), "prepare posted");
    check(h.receive(prepared_wire()) == Decision::accept, "prepared accepted");
    check(h.post(begin_wire()), "begin posted");
    if (with_manifest) {
        check(h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::accept, "manifest accepted");
    }
}

void post_and_release_frame(ProofHarness& h, Time grant_seq, Time frame_id, Time not_after_unix_ms) {
    check(h.receive(frame_wire(grant_seq, frame_id)) == Decision::accept, "matching frame demand accepted");
    check(h.post_pixels(pixels_wire(grant_seq, frame_id, not_after_unix_ms), 4) == wire::PixelPost::posted, "pixels posted");
    check(h.receive(released_wire(frame_id)) == Decision::accept, "frame released and closed");
}

void pulse_timing() {
    const auto pkg = parse_manifest(manifest());
    check(pkg.has_value(), "pulse test manifest");
    ProofHarness h(*pkg);
    check(!h.state.pulse_allowed(h.now), "no wake before consent and navigation");
    bring_to_active(h);
    check(!h.state.pulse_allowed(h.now), "manifest alone cannot enable wake");
    check(h.receive(grant_wire()) == Decision::accept && h.state.pulse_allowed(h.now), "live grant permits wake");
    check(!h.state.pulse_allowed(103'000), "no wake at exact expiry");
    PulseTracker tracker;
    check(tracker.sample(0).age == 9999 && tracker.next(run, 0) == "H2 PULSE " + std::string(run) + " 1",
          "first wake has no sample");
    check(tracker.next(run, 99).empty() && tracker.next(run, 100) == "H2 PULSE " + std::string(run) + " 2",
          "at most one wake per 100 ms");
    const std::string prefix = "H2 SAMPLE " + std::string(run) + " ";
    const std::string fields = " 12 15 99 9999 0 3 4 50 2 3 1";
    const auto sample = prefix + "2" + fields;
    check(!tracker.record(sample, other_run, 101) && !tracker.record(prefix + "1" + fields, run, 101) &&
          !tracker.record(prefix + "4" + fields, run, 101) && !tracker.record(prefix + "02" + fields, run, 101),
          "run, cadence and sent ordinal required");
    for (const auto* bad : {"", " ", " 10000 15 99 0 0 3 4 50 2 3 1", " 0 0 0 0 0 0 0 0 3 3 1",
                            " 0 0 0 0 0 0 0 0 2 4 1", " 0 0 0 0 0 0 0 0 2 3 2", " -1 0 0 0 0 0 0 0 0 0 0"}) {
        check(!tracker.record(prefix + "2" + bad, run, 101), "malformed sample rejected");
    }
    check(!tracker.record(sample + " 0", run, 101) && tracker.sample(101).age == 9999, "no partial observations");
    check(tracker.record(sample, run, 102) && !tracker.record(sample, run, 103) &&
          tracker.sample(120).age == 18 && tracker.sample(120).fields[7] == 50, "valid sample ages once");
    check(!tracker.next(run, 200).empty() && !tracker.next(run, 300).empty() && !tracker.next(run, 400).empty() &&
          !tracker.next(run, 500).empty() && !tracker.record(prefix + "4" + fields, run, 510) &&
          tracker.sample(20'000).age == 9998, "late delivery cannot refresh stale timing");
    h.state.revoke();
    check(!h.state.pulse_allowed(h.now), "stop disables wake regardless of lease time");
}

void proof_readiness_and_manifest() {
    const auto pkg = parse_manifest(manifest());
    check(pkg.has_value(), "manifest for readiness tests");

    {
        ProofHarness h(*pkg);
        check(h.early("H2 READY") == Decision::fail && h.state.failed(), "legacy early ready rejected");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY") == Decision::fail && h.state.failed() && h.delivered.empty(),
              "legacy post-load ready rejected");
    }
    {
        ProofHarness h(*pkg);
        check(h.early("H2 READY PROOF1") == Decision::defer && !h.state.failed(), "early proof ready deferred");
        check(h.early("H2 READY PROOF1") == Decision::fail && h.state.failed(), "duplicate early proof ready rejected");
    }
    {
        ProofHarness h(*pkg);
        check(h.early("H2 READY PROOF1") == Decision::defer, "early proof ready recorded");
        h.complete_navigation();
        check(h.state.phase() == BridgePhase::waiting && h.delivered.size() == 1 && h.delivered.back() == "H2 READY PROOF1",
              "early proof ready accepted on completed navigation");
        check(h.receive("H2 READY PROOF1") == Decision::fail && h.state.failed(), "duplicate post-load proof ready rejected");
    }
    {
        ProofHarness h(*pkg);
        check(h.early("H2 READY PROOF1") == Decision::defer, "early ready before revoke");
        h.state.revoke();
        h.complete_navigation();
        check(h.state.failed() && h.state.phase() == BridgePhase::stopping && h.delivered.empty(),
              "revoked early ready cannot enter waiting");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept, "ready proof1");
        check(h.post(prepare_wire(), [&] {
            check(h.receive(prepared_wire()) == Decision::defer, "synchronous prepared deferred during prepare post");
        }), "prepare post completes and replays deferred prepared");
        check(h.state.phase() == BridgePhase::prepared && h.state.deferred_empty(), "deferred prepared transitioned to prepared");
        check(h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::fail && h.state.failed(),
              "manifest before begin rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        check(h.receive(grant_wire()) == Decision::fail && h.state.failed(), "grant before manifest rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        check(h.receive(make_evidence_wire(run, "STOP")) == Decision::fail && h.state.failed(), "stop evidence before manifest rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        check(h.receive(make_evidence_wire(run, "ENDED")) == Decision::fail && h.state.failed(), "ended evidence before manifest rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        check(h.receive(make_evidence_wire(other_run, "MANIFEST")) == Decision::fail && h.state.failed(),
              "manifest with wrong run rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        h.page_completed = false;
        check(h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::reject && !h.state.manifest_seen(),
              "uncompleted page blocks manifest");
        h.page_completed = true;
        h.state.revoke();
        check(h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::reject && !h.state.manifest_seen() && !h.state.failed(),
              "in-flight manifest after local revoke rejected without blocking cleanup");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept && h.post(drained_wire(drain_nonce_a)) &&
              h.receive(ended_wire(false)) == Decision::accept && h.state.end_uncertain(),
              "cleanup still completes after revoked in-flight manifest");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.state.manifest_seen() && h.delivered.back() == make_evidence_wire(run, "MANIFEST"),
              "manifest wire forwarded untouched");
        check(h.receive(make_evidence_wire(run, "MANIFEST", "Ag")) == Decision::fail && h.state.failed(),
              "duplicate manifest rejected");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept, "ready");
        check(h.post(prepare_wire()), "prepare");
        check(h.receive(prepared_wire()) == Decision::accept, "prepared");
        const auto m_wire = make_evidence_wire(run, "MANIFEST", "Ag");
        check(h.post(begin_wire(), [&] {
            check(h.receive(m_wire) == Decision::defer, "synchronous manifest deferred during begin post");
        }), "begin post replays deferred manifest");
        check(h.state.manifest_seen() && h.state.deferred_empty() && h.delivered.back() == m_wire,
              "deferred manifest accepted after begin COM success");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept, "ready");
        check(h.post(prepare_wire()), "prepare");
        check(h.receive(prepared_wire()) == Decision::accept, "prepared");
        check(!h.post(begin_wire(), [&] {
            check(h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::defer, "manifest deferred before begin failure");
        }, false), "failed begin post returns false");
        check(h.state.failed() && h.state.uncertain_post() && !h.state.manifest_seen() && h.state.deferred_empty(),
              "failed begin discards deferred manifest");
    }
}

void proof_paint_and_input() {
    const auto pkg = parse_manifest(manifest());
    check(pkg.has_value(), "manifest for paint tests");

    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && !h.state.first_paint_accepted(),
              "painted before manifest rejected");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
              "pixels before manifest refused");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
              "pixels before grant refused");
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant accepted after manifest");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame accepted");
        check(h.receive(input_wire(1)) == Decision::reject, "input blocked before pixels and painted");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "frame 1 posted");
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && !h.state.first_paint_accepted(),
              "painted rejected before frame release and close");
        check(h.receive(released_wire(1)) == Decision::accept && h.state.frame_metadata_count() == 1,
              "released and closed records live frame metadata");
        check(h.receive(input_wire(1)) == Decision::reject, "input still blocked after release before painted");
        check(h.receive(make_painted_wire(2, 1, 1)) == Decision::reject && h.state.frame_metadata_count() == 1,
              "painted with wrong grant rejected without consuming valid entry");
        check(h.receive(make_painted_wire(1, 99, 1)) == Decision::reject, "painted with unknown frame rejected");

        bool deny_once = true;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::message && deny_once) {
                deny_once = false;
                return false;
            }
            return true;
        };
        check(h.receive(make_painted_wire(1, 1, 7)) == Decision::reject && !h.state.first_paint_accepted(),
              "owner authorization denial rejects painted");
        check(h.receive(input_wire(1)) == Decision::reject, "input stays blocked after denied painted");

        const auto p_wire = make_painted_wire(1, 1, 7);
        check(h.receive(p_wire) == Decision::accept && h.state.first_paint_accepted() && h.delivered.back() == p_wire,
              "valid painted accepted and forwarded with exact wire");
        check(h.receive(p_wire) == Decision::reject, "duplicate painted for consumed frame rejected");
        check(h.receive(input_wire(1)) == Decision::accept && h.delivered.back() == input_wire(1),
              "input accepted after accepted painted");

        h.state.revoke();
        check(!h.state.first_paint_accepted() && h.state.frame_metadata_count() == 0,
              "revocation immediately clears paint state and metadata");
        check(h.receive(input_wire(1)) == Decision::reject, "input immediately blocked after revocation");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for expiry test");
        post_and_release_frame(h, 1, 1, 103'000);
        h.now = 103'000;
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && h.state.frame_metadata_count() == 0 &&
              !h.state.first_paint_accepted(), "expired notAfterUnixMs rejects painted and clears stale metadata");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for reentrant expiry test");
        post_and_release_frame(h, 1, 1, 103'000);
        h.authorize = [&](Action, std::string_view) {
            h.now = 103'000;
            return true;
        };
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && !h.state.first_paint_accepted() &&
              h.state.frame_metadata_count() == 0, "expiry during reentrant authorize callback rejects painted");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for reentrant revoke test");
        post_and_release_frame(h, 1, 1, 103'000);
        h.authorize = [&](Action, std::string_view) {
            h.state.revoke();
            return true;
        };
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && !h.state.first_paint_accepted(),
              "reentrant revoke during painted authorize rejects painted even if callback returns true");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for reentrant input revoke test");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "painted accepted");
        h.authorize = [&](Action, std::string_view) {
            h.state.revoke();
            return true;
        };
        check(h.receive(input_wire(1)) == Decision::reject && !h.state.first_paint_accepted(),
              "reentrant revoke during input authorize rejects input");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for run expiry test");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "painted accepted before run expiry");
        h.now = 1'000'000;
        check(h.receive(input_wire(1)) == Decision::reject && h.state.revoked() && !h.state.first_paint_accepted(),
              "run expiry clears first paint and blocks input immediately");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 200'000)) == Decision::accept, "grant for 32-entry bound test");
        for (Time i = 1; i <= 33; ++i) {
            post_and_release_frame(h, 1, i, 200'000);
        }
        check(h.state.frame_metadata_count() == max_frame_metadata, "frame metadata bounded to 32 entries");
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject, "oldest frame 1 evicted past 32-entry bound");
        check(h.receive(make_painted_wire(1, 2, 2)) == Decision::accept && h.state.frame_metadata_count() == 31,
              "frame 2 still live at 32-entry bound and consumed on paint");
        check(h.receive(make_painted_wire(1, 2, 2)) == Decision::reject, "duplicate painted for frame 2 rejected");
        check(h.receive(make_painted_wire(1, 33, 33)) == Decision::accept && h.state.frame_metadata_count() == 0,
              "newest frame 33 accepted and older entries cleared");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for early release success");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for early release success");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept, "early release accepted during pixel post");
            check(h.state.frame_metadata_count() == 0, "metadata not recorded before pixel post returns");
            check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject, "painted rejected while pixel post still in flight");
        }, true, true) == wire::PixelPost::posted, "early release with successful post completes");
        check(h.state.frame_metadata_count() == 1 && h.state.slot_drained() && !h.state.buffer_open(),
              "early release with successful post closes buffer and records metadata");
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept && h.receive(input_wire(1)) == Decision::accept,
              "painted and input succeed after early release with successful post");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for early release failed post");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for early release failed post");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept, "early release arrives during failing post");
        }, false, true) == wire::PixelPost::unknown, "failed pixel post reports unknown");
        check(h.state.uncertain_post() && !h.state.slot_drained() && h.state.frame_metadata_count() == 0 &&
              !h.state.buffer_open(), "early release with failed post records no metadata and stays uncertain");
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && h.receive(input_wire(1)) == Decision::reject,
              "painted and input forbidden after early release failed post");
        check(h.receive(drain_wire()) == Decision::accept, "drain can still be observed");
        check(!h.post(drained_wire()), "drained forbidden after uncertain failed pixel post");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for failed post late release");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for failed post late release");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, {}, false, true) == wire::PixelPost::unknown,
              "failed pixel post without early release");
        check(h.receive(released_wire(1)) == Decision::accept, "late release closes leaked handle");
        check(h.state.frame_metadata_count() == 0 && !h.state.slot_drained() && h.state.uncertain_post(),
              "late release after failed post never records metadata and never drains");
        check(h.receive(drain_wire()) == Decision::accept && !h.post(drained_wire()),
              "drained forbidden after failed pixel post with late release");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for buffer close failure");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "frame 1 painted");
        check(h.receive(frame_wire(1, 2)) == Decision::accept, "frame 2 demand for buffer close failure");
        check(h.post_pixels(pixels_wire(1, 2, 103'000), 4) == wire::PixelPost::posted, "frame 2 posted");
        check(h.receive(released_wire(2), false) == Decision::fail && h.state.failed(),
              "buffer close failure fails surface");
        check(!h.state.first_paint_accepted() && h.state.frame_metadata_count() == 0,
              "buffer close failure clears paint and metadata immediately");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for wrong run painted");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1, other_run)) == Decision::fail && h.state.failed(),
              "painted with wrong run fails surface");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for uppercase input negative");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "painted for uppercase input negative");
        check(h.receive("H2 INPUT " + std::string(run) + " 1 RELEASE") == Decision::fail && h.state.failed(),
              "invalid uppercase RELEASE input fails surface even after painted");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && !h.state.sockets_allowed(h.now),
              "sockets refused before begin");
        check(h.post(prepare_wire()) && h.receive(prepared_wire()) == Decision::accept && !h.state.sockets_allowed(h.now),
              "sockets refused while prepared");
        check(h.post(begin_wire()) && h.state.sockets_allowed(h.now), "sockets allowed after begin");
        const auto control_pin = std::string(socket) + std::string(control_path);
        const auto media_pin = std::string(socket) + std::string(media_path);
        check(h.allow_socket(Action::control_socket, control_pin), "control socket authorized when active");
        bool media_auth_called = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::media_socket) media_auth_called = true;
            return true;
        };
        check(!h.allow_socket(Action::media_socket, media_pin, [&] { h.now = 1'000'000; }),
              "socket recheck after final current() blocks expired run before owner authorization");
        check(!media_auth_called && h.state.revoked() && !h.state.sockets_allowed(h.now),
              "expired socket check revokes without calling owner authorize");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto media_pin = std::string(socket) + std::string(media_path);
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::media_socket) h.state.revoke();
            return true;
        };
        check(!h.allow_socket(Action::media_socket, media_pin) && h.state.revoked(),
              "reentrant revoke during final socket owner authorize blocks network");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(!h.state.grant_seen(), "grant not yet seen after manifest");
        check(h.receive(frame_wire(1, 1)) == Decision::reject, "frame rejected before grant");
        check(!h.state.stage_pixels(pixels_wire(1, 1, 103'000), 4, h.now).has_value(),
              "stage_pixels requires grant_seen_");
        check(!h.state.issue_staged_pixels(h.now), "issue_staged_pixels requires grant_seen_ and staged frame");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted &&
              h.state.slot_drained() && !h.state.buffer_open(),
              "post_pixels before grant refused cleanly");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 106'000)) == Decision::accept && h.state.grant_seen(),
              "grant accepted for pixel expiry tests");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame 1 demand for pixel expiry tests");
        h.now = 103'000;
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted &&
              h.state.slot_drained() && !h.state.buffer_open() && !h.state.revoked(),
              "expired frame refused at stage_pixels");
        bool pixel_auth_called = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels) pixel_auth_called = true;
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 1, 104'000), 4, {}, true, true, [&] {
                  h.now = 104'000;
              }) == wire::PixelPost::not_posted &&
              !pixel_auth_called && h.state.slot_drained() && !h.state.buffer_open() &&
              h.state.frame_metadata_count() == 0,
              "frame expiry during post_auth current() aborts before owner authorize");
        check(h.post(idle_wire(1, 1)), "idle consumes unissued frame 1 demand");
        check(h.receive(frame_wire(1, 2)) == Decision::accept, "frame 2 demand for final pixel authorize expiry");
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels) h.now = 105'000;
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 2, 105'000), 4) == wire::PixelPost::not_posted &&
              h.state.slot_drained() && !h.state.buffer_open() && !h.state.revoked(),
              "frame expiry during final pixel authorize fails issue_staged_pixels");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for pixel run expiry at stage");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for pixel run expiry at stage");
        h.now = 1'000'000;
        check(h.post_pixels(pixels_wire(1, 1, 2'000'000), 4) == wire::PixelPost::not_posted &&
              h.state.revoked() && h.state.slot_drained() && !h.state.sockets_allowed(h.now),
              "run expiry at stage_pixels revokes and refuses pixels");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for pixel run expiry during authorize");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for pixel run expiry during authorize");
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels) h.now = 1'000'000;
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 1, 2'000'000), 4) == wire::PixelPost::not_posted &&
              h.state.revoked() && h.state.slot_drained() && !h.state.buffer_open() &&
              !h.state.sockets_allowed(h.now),
              "run expiry during final pixel authorize revokes and refuses pixels");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for pixel owner denial");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame 1 for pixel owner denial");
        bool deny_once = true;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels && deny_once) {
                deny_once = false;
                return false;
            }
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted &&
              h.state.slot_drained() && !h.state.buffer_open() && !h.state.revoked(),
              "owner denial of Action::pixels aborts staged frame without revoking");
        check(h.post(idle_wire(1, 1)), "idle consumes denied frame 1 demand");
        check(h.receive(frame_wire(1, 2)) == Decision::accept, "frame 2 after transient pixel denial");
        check(h.post_pixels(pixels_wire(1, 2, 103'000), 4) == wire::PixelPost::posted,
              "subsequent frame can post after transient pixel denial");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for pixel owner revocation");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for pixel owner revocation");
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels) h.state.revoke();
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted &&
              h.state.revoked() && h.state.slot_drained() && !h.state.buffer_open() &&
              !h.state.sockets_allowed(h.now),
              "owner revocation during final pixel authorize aborts staged buffer");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for reentrant Stop before pixel authorize");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for reentrant Stop before pixel authorize");
        bool pixel_auth_called = false;
        bool stop_busy = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels) pixel_auth_called = true;
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, {}, true, true, [&] {
                  stop_busy = !h.post(stop_wire());
                  check(h.state.revoked() && h.state.phase() == BridgePhase::stopping,
                        "reentrant local Stop during post_auth revokes immediately while pixel post busy");
              }) == wire::PixelPost::not_posted,
              "reentrant Stop during post_auth current() aborts pixel post");
        check(stop_busy && !pixel_auth_called && h.state.revoked() && h.state.slot_drained() &&
              !h.state.buffer_open() && !h.state.stop_written(),
              "pixel post aborted without calling owner authorize and slot drained");
        check(h.post(stop_wire()) && h.state.stop_written(),
              "local Stop posts once aborted pixel post clears busy state");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant for reentrant Stop during pixel authorize");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame for reentrant Stop during pixel authorize");
        bool stop_busy = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels) {
                stop_busy = !h.post(stop_wire());
                check(h.state.revoked() && h.state.phase() == BridgePhase::stopping,
                      "reentrant local Stop during pixel authorize revokes immediately while pixel post busy");
            }
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted &&
              stop_busy && h.state.revoked() && h.state.slot_drained() && !h.state.buffer_open() &&
              !h.state.stop_written(),
              "reentrant Stop during final pixel authorize fails issue_staged_pixels even if callback returns true");
        check(h.post(stop_wire()) && h.state.stop_written() &&
              h.receive(drain_wire(drain_nonce_a)) == Decision::accept &&
              h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::accept &&
              h.post(drained_wire(drain_nonce_a)) &&
              h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept &&
              h.receive(ended_wire(true)) == Decision::accept && !h.state.stop_evidence_lost(),
              "shutdown completes cleanly after reentrant Stop aborts staged pixel post");
    }
}

void proof_evidence_and_shutdown_directions() {
    const auto pkg = parse_manifest(manifest());
    check(pkg.has_value(), "manifest for shutdown tests");

    // 1. Local-initiated Stop -> EVIDENCE STOP -> DRAIN -> DRAINED -> EVIDENCE ENDED -> H2 ENDED 1
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "local stop: grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "local stop: painted");
        check(h.post(stop_wire()), "local stop posted");
        check(h.state.revoked() && !h.state.first_paint_accepted() && h.state.stop_written(),
              "local stop revokes immediately and records stop written");
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        check(h.receive(stop_ev) == Decision::accept && h.authorized.back().first == Action::cleanup &&
              h.delivered.back() == stop_ev, "stop evidence authorized as cleanup and forwarded");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "drain accepted after local stop");
        check(!h.post(drained_wire(drain_nonce_b)), "drained with wrong nonce rejected");
        bool settled = false;
        h.authorize = [&](Action action, std::string_view) {
            return action != Action::drained || settled;
        };
        check(!h.post(drained_wire(drain_nonce_a)), "drained refused while owner reports unsettled work");
        settled = true;
        check(h.post(drained_wire(drain_nonce_a)) && h.state.phase() == BridgePhase::drained,
              "drained posted once work settled");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        check(h.receive(ended_ev) == Decision::accept && h.authorized.back().first == Action::cleanup &&
              h.delivered.back() == ended_ev, "ended evidence authorized as cleanup and forwarded");
        check(h.receive(ended_wire(true)) == Decision::accept && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && !h.state.end_uncertain() && !h.state.stop_evidence_lost(),
              "H2 ENDED 1 completes local stop lifecycle");
        check(h.receive(ended_wire(true)) == Decision::fail && h.state.failed(), "duplicate H2 ENDED rejected");
    }

    // 2. Peer-initiated DRAIN after BEGIN substitutes for successful STOP before DRAINED
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "peer drain accepted after begin");
        check(h.state.revoked() && h.state.peer_drain_accepted() && !h.state.stop_written(),
              "peer drain revokes immediately and substitutes for local stop");
        check(!h.post(stop_wire()) && !h.state.failed(), "redundant local stop after peer drain refused without failing");
        check(h.post(drained_wire(drain_nonce_a)) && h.state.phase() == BridgePhase::drained,
              "drained succeeds without local stop after peer drain");
        check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept && h.state.stop_evidence_lost(),
              "MANIFEST->ENDED allowed when STOP lost");
        check(h.receive(ended_wire(false)) == Decision::accept && h.state.end_uncertain() &&
              h.state.phase() == BridgePhase::ended, "H2 ENDED 0 reports uncertainty");
    }

    // 3. Peer-initiated remote EVIDENCE STOP while active -> immediate revoke -> DRAIN -> DRAINED
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "remote stop: grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "remote stop: painted");
        check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::accept, "remote stop evidence accepted");
        check(h.state.revoked() && !h.state.first_paint_accepted() && h.authorized.back().first == Action::cleanup,
              "remote stop immediately revokes and authorizes as cleanup");
        check(h.receive(input_wire(1)) == Decision::reject, "input blocked after remote stop");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "peer drain after remote stop");
        check(h.post(drained_wire(drain_nonce_a)), "drained posted after remote stop and peer drain");
        check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept, "ended evidence accepted");
        check(h.receive(ended_wire(true)) == Decision::accept && !h.state.stop_evidence_lost(), "remote stop completes");
    }

    // 4. Remote Stop reaching already revoked surface must not block cleanup
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.state.revoke();
        check(h.state.revoked() && h.state.phase() == BridgePhase::stopping, "locally revoked surface");
        check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::accept && !h.state.failed(),
              "remote stop on already revoked surface accepted without blocking cleanup");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "drain accepted on already revoked surface");
        check(h.post(drained_wire(drain_nonce_a)), "drained succeeds on already revoked surface");
        check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept, "ended evidence succeeds");
        check(h.receive(ended_wire(true)) == Decision::accept, "cleanup completes cleanly");
    }

    // 5. Missed Stop directly while active (MANIFEST -> EVIDENCE ENDED), late STOP rejected
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept, "direct MANIFEST->ENDED accepted");
        check(h.state.revoked() && h.state.stop_evidence_lost() && h.state.phase() == BridgePhase::stopping,
              "direct MANIFEST->ENDED revokes immediately, marks lost stop, does not complete bridge");
        check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::fail && h.state.failed(),
              "reordered STOP evidence after ENDED evidence rejected");
    }

    // 6. Missed Stop continues through DRAIN -> DRAINED -> H2 ENDED 1 without implying confirmation
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept && h.state.stop_evidence_lost(),
              "lost stop recorded");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "drain after MANIFEST->ENDED");
        check(h.post(drained_wire(drain_nonce_a)), "drained after MANIFEST->ENDED");
        check(h.receive(ended_wire(true)) == Decision::accept && h.state.stop_evidence_lost(),
              "H2 ENDED 1 never clears lost-stop uncertainty or implies confirmation");
    }

    // 7. Reentrant DRAIN (and EVIDENCE STOP) deferred during local Stop post until COM success
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto drain_w = drain_wire(drain_nonce_a);
        check(h.post(stop_wire(), [&] {
            check(h.receive(stop_ev) == Decision::defer, "reentrant STOP evidence deferred during Stop post");
            check(h.receive(drain_w) == Decision::defer, "reentrant DRAIN deferred during Stop post");
            check(h.state.drain_nonce().empty() && h.state.evidence() == EvidencePhase::manifest,
                  "deferred replies do not mutate state before COM Stop returns");
        }, true), "local stop post succeeds and replays deferred STOP evidence and DRAIN");
        check(h.state.stop_written() && h.state.evidence() == EvidencePhase::stop &&
              h.state.drain_nonce() == drain_nonce_a && h.state.deferred_empty(),
              "replayed STOP evidence and DRAIN accepted in order");
        check(h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::defer,
                  "reentrant ENDED evidence deferred during DRAINED post");
            check(h.receive(ended_wire(true)) == Decision::defer,
                  "reentrant H2 ENDED deferred during DRAINED post");
        }, true), "DRAINED post succeeds and replays deferred ENDED evidence and H2 ENDED");
        check(h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::ended &&
              h.state.deferred_empty(), "deferred DRAINED replies applied in order");
    }

    // 8. Failed local Stop COM post discards deferred DRAIN and forbids DRAINED
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(!h.post(stop_wire(), [&] {
            check(h.receive(drain_wire(drain_nonce_a)) == Decision::defer, "reentrant DRAIN deferred before Stop failure");
        }, false), "failed local Stop COM post returns false");
        check(h.state.failed() && h.state.uncertain_post() && !h.state.stop_written() &&
              h.state.drain_nonce().empty() && h.state.deferred_empty(),
              "failed Stop COM post discards deferred DRAIN and clears raw buffers");
        check(!h.post(drained_wire(drain_nonce_a)), "DRAINED forbidden after failed Stop COM post");
    }

    // 9. Duplicate reentrant DRAIN during local Stop post fails safely
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(!h.post(stop_wire(), [&] {
            check(h.receive(drain_wire(drain_nonce_a)) == Decision::defer, "first reentrant DRAIN deferred");
            check(h.receive(drain_wire(drain_nonce_b)) == Decision::fail, "duplicate reentrant DRAIN fails");
        }, true), "duplicate deferred DRAIN fails Stop post");
        check(h.state.failed() && h.state.deferred_empty(), "failed post clears deferred queue");
    }

    // 10. Failed DRAINED COM post discards deferred EVIDENCE ENDED and H2 ENDED
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "peer drain");
        check(!h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::defer, "ENDED evidence deferred");
            check(h.receive(ended_wire(true)) == Decision::defer, "H2 ENDED deferred");
        }, false), "failed DRAINED COM post returns false");
        check(h.state.failed() && h.state.uncertain_post() && h.state.evidence() == EvidencePhase::manifest &&
              !h.state.bridge_ended() && h.state.deferred_empty(),
              "failed DRAINED post discards deferred ENDED messages");
    }

    // 11. Peer DRAIN before BEGIN rejected; local Stop before BEGIN still allows DRAIN -> DRAINED
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::fail && h.state.failed(),
              "peer-initiated DRAIN before BEGIN rejected");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for local stop");
        check(h.post(stop_wire()) && h.receive(drain_wire(drain_nonce_a)) == Decision::accept &&
              h.post(drained_wire(drain_nonce_a)) && h.receive(ended_wire(false)) == Decision::accept &&
              h.state.end_uncertain(), "local Stop before BEGIN still completes drain and reports uncertainty");
    }

    // 12. Non-fresh DRAIN nonces, duplicate DRAIN, open buffer blocks DRAINED, premature H2 ENDED, duplicates/wrong run
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(drain_wire(run)) == Decision::fail && h.state.failed(), "DRAIN reusing run nonce rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(drain_wire(attempt)) == Decision::fail && h.state.failed(), "DRAIN reusing attempt nonce rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "first drain");
        check(h.receive(drain_wire(drain_nonce_b)) == Decision::fail && h.state.failed(), "duplicate drain rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame demand for open buffer drain");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "open buffer");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "drain while buffer open");
        check(!h.post(drained_wire(drain_nonce_a)), "DRAINED blocked while shared buffer still open");
        check(h.receive(released_wire(1)) == Decision::accept, "buffer released and closed during stopping");
        check(h.state.frame_metadata_count() == 0, "released buffer during stopping records no paint metadata");
        check(h.post(drained_wire(drain_nonce_a)), "DRAINED succeeds once buffer closed");
        check(h.receive(ended_wire(true)) == Decision::accept && h.state.evidence() == EvidencePhase::manifest,
              "H2 ENDED 1 without ENDED evidence does not advance evidence phase or imply proof");
        check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::fail && h.state.failed(),
              "evidence after H2 ENDED rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(ended_wire(true)) == Decision::fail && h.state.failed(), "H2 ENDED 1 before DRAINED rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(ended_wire(false)) == Decision::fail && h.state.failed(), "H2 ENDED 0 before DRAINED rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::accept, "first STOP evidence");
        check(h.receive(make_evidence_wire(run, "STOP", "AAA")) == Decision::fail && h.state.failed(),
              "duplicate STOP evidence rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::accept, "STOP evidence");
        check(h.receive(make_evidence_wire(run, "MANIFEST", "AA")) == Decision::fail && h.state.failed(),
              "reordered MANIFEST after STOP evidence rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::accept, "STOP evidence");
        check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept, "first ENDED evidence");
        check(h.receive(make_evidence_wire(run, "ENDED", "Az0_")) == Decision::fail && h.state.failed(),
              "duplicate ENDED evidence rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(make_evidence_wire(other_run, "STOP", "AAE")) == Decision::fail && h.state.failed(),
              "STOP evidence with wrong run rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(make_evidence_wire(other_run, "ENDED", "AAAA")) == Decision::fail && h.state.failed(),
              "ENDED evidence with wrong run rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(drain_wire(drain_nonce_a, other_run)) == Decision::fail && h.state.failed(),
              "DRAIN with wrong run rejected");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(!h.post(stop_wire(), [&] {
            check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::defer && !h.state.deferred_empty(),
                  "deferred raw evidence held only during synchronous COM post");
            h.state.on_close();
            check(h.state.deferred_empty(), "on_close immediately clears any deferred raw evidence");
        }, false), "close during stop post drops deferred evidence");
    }

    // 13. Production local Stop order: STOP -> H2 DRAIN -> EVIDENCE STOP -> DRAINED -> EVIDENCE ENDED -> H2 ENDED 1
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "prod local stop: grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "prod local stop: painted");
        check(h.post(stop_wire()) && h.state.revoked() && h.state.stop_written() && !h.state.first_paint_accepted(),
              "prod local stop: H2 STOP written and revoked");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept &&
              h.state.drain_nonce() == drain_nonce_a && !h.state.peer_drain_accepted(),
              "prod local stop: H2 DRAIN accepted before signed STOP evidence");
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        check(h.receive(stop_ev) == Decision::accept && h.state.evidence() == EvidencePhase::stop &&
              h.authorized.back().first == Action::cleanup && h.delivered.back() == stop_ev,
              "prod local stop: signed STOP evidence accepted after DRAIN");
        check(h.post(drained_wire(drain_nonce_a)) && h.state.phase() == BridgePhase::drained,
              "prod local stop: H2 DRAINED posted after DRAIN and STOP evidence");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        check(h.receive(ended_ev) == Decision::accept && h.state.evidence() == EvidencePhase::ended &&
              !h.state.stop_evidence_lost() && h.delivered.back() == ended_ev,
              "prod local stop: signed ENDED evidence accepted cleanly");
        check(h.receive(ended_wire(true)) == Decision::accept && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && !h.state.end_uncertain() && !h.state.stop_evidence_lost(),
              "prod local stop: H2 ENDED 1 completes cleanly");
    }

    // 14. Reentrant local Stop: DRAIN then STOP evidence deferred; synchronous DRAIN callback posting DRAINED is
    // blocked while STOP evidence remains queued in ProofState, then owner retry after STOP processes succeeds.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        bool drain_seen = false;
        bool drain_blocked = false;
        bool stop_seen = false;
        bool drained_retried = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == drain_w) {
                drain_seen = true;
                check(h.state.has_pending_stop_evidence() && !h.state.deferred_empty(),
                      "STOP evidence stays queued in ProofState while DRAIN callback runs");
                drain_blocked = !h.post(drained_wire(drain_nonce_a));
                check(drain_blocked && !h.state.failed() && h.state.phase() == BridgePhase::stopping &&
                      h.state.evidence() == EvidencePhase::manifest && h.state.has_pending_stop_evidence(),
                      "synchronous DRAINED blocked without failing or losing queued STOP evidence");
            } else if (msg == stop_ev) {
                stop_seen = true;
                check(h.state.evidence() == EvidencePhase::stop && !h.state.has_pending_stop_evidence() &&
                      h.state.deferred_empty(),
                      "STOP evidence processed and cleared from deferred deque before retry");
                drained_retried = h.post(drained_wire(drain_nonce_a), [&] {
                    check(h.receive(ended_ev) == Decision::defer, "reentrant ENDED evidence deferred during retried DRAINED");
                    check(h.receive(ended_w) == Decision::defer, "reentrant H2 ENDED deferred during retried DRAINED");
                }, true);
            }
        };
        check(h.post(stop_wire(), [&] {
            check(h.receive(drain_w) == Decision::defer, "reentrant DRAIN deferred first during local Stop");
            check(h.receive(stop_ev) == Decision::defer, "reentrant STOP evidence deferred second during local Stop");
            check(h.state.has_pending_stop_evidence() && !h.state.deferred_empty(),
                  "queued STOP evidence tracked while local Stop post active");
        }, true), "reentrant local Stop completes cleanly");
        check(drain_seen && drain_blocked && stop_seen && drained_retried,
              "DRAIN blocked DRAINED while STOP pending, then owner retry succeeded after STOP processed");
        check(h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::ended &&
              h.state.bridge_ended() && !h.state.end_uncertain() && !h.state.stop_evidence_lost() &&
              !h.state.failed() && h.state.deferred_empty(),
              "reentrant DRAIN->STOP->DRAINED->ENDED->H2 ENDED preserves STOP evidence without loss");
        check(h.delivered.size() >= 4 &&
              h.delivered[h.delivered.size() - 4] == drain_w &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved: DRAIN, STOP evidence, ENDED evidence, H2 ENDED");
    }

    // 15. Reentrant local Stop: ENDED evidence arriving during DRAIN callback defers behind pending STOP evidence,
    // and owner retries DRAINED after post(STOP) finishes draining deferred replies.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        bool drain_blocked = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == drain_w) {
                drain_blocked = !h.post(drained_wire(drain_nonce_a));
                check(h.receive(ended_ev) == Decision::defer,
                      "ENDED evidence during DRAIN callback defers behind queued STOP evidence");
                check(h.state.evidence() == EvidencePhase::manifest && h.state.has_pending_stop_evidence(),
                      "ENDED evidence does not overtake queued STOP evidence");
            }
        };
        check(h.post(stop_wire(), [&] {
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred during local Stop");
            check(h.receive(stop_ev) == Decision::defer, "STOP evidence deferred during local Stop");
        }, true), "local Stop replays DRAIN, STOP evidence, then ENDED evidence in order");
        check(drain_blocked && h.state.stop_written() && h.state.drain_nonce() == drain_nonce_a &&
              h.state.evidence() == EvidencePhase::ended && !h.state.stop_evidence_lost() &&
              !h.state.has_pending_stop_evidence() && h.state.deferred_empty() && !h.state.failed(),
              "queued STOP evidence processed before ENDED evidence without marking STOP lost");
        check(h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(ended_w) == Decision::defer, "H2 ENDED deferred during retried DRAINED");
        }, true), "owner retry of DRAINED after STOP processed succeeds");
        check(h.state.phase() == BridgePhase::ended && h.state.bridge_ended() && !h.state.end_uncertain() &&
              !h.state.stop_evidence_lost() && h.state.deferred_empty(),
              "post-replay DRAINED retry completes cleanly");
        check(h.delivered.size() >= 4 &&
              h.delivered[h.delivered.size() - 4] == drain_w &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved when ENDED arrives during DRAIN callback");
    }

    // 16. Missing-STOP fallback preserved when reentrant DRAIN callback posts DRAINED with no STOP evidence pending
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        bool drained_posted = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == drain_w) {
                check(!h.state.has_pending_stop_evidence() && h.state.deferred_empty(),
                      "no pending STOP evidence when only DRAIN was deferred");
                drained_posted = h.post(drained_wire(drain_nonce_a), [&] {
                    check(h.receive(ended_ev) == Decision::defer, "ENDED evidence deferred during synchronous DRAINED");
                    check(h.receive(ended_w) == Decision::defer, "H2 ENDED deferred during synchronous DRAINED");
                }, true);
            }
        };
        check(h.post(stop_wire(), [&] {
            check(h.receive(drain_w) == Decision::defer, "reentrant DRAIN without STOP evidence deferred");
        }, true), "reentrant Stop without STOP evidence still completes synchronously");
        check(drained_posted && h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::ended &&
              h.state.stop_evidence_lost() && h.state.bridge_ended() && !h.state.failed() && h.state.deferred_empty(),
              "missing-STOP fallback preserved when no STOP evidence was received");
    }

    // 17. Immediate irreversible local Stop when outgoing BEGIN post is busy
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for busy-post reentrant Stop");
        bool stop_busy = false;
        check(!h.post(begin_wire(), [&] {
            check(h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::defer, "manifest deferred during busy BEGIN");
            stop_busy = !h.post(stop_wire());
            check(h.state.revoked() && h.state.phase() == BridgePhase::stopping && !h.state.stop_written(),
                  "reentrant local Stop revokes immediately and irreversibly while BEGIN post busy");
        }, true), "BEGIN post returns false after reentrant local Stop");
        check(stop_busy && h.state.begin_written() && h.state.revoked() &&
              h.state.phase() == BridgePhase::stopping && !h.state.manifest_seen() &&
              !h.state.failed() && !h.state.sockets_allowed(h.now) && h.state.deferred_empty(),
              "revoked BEGIN drops in-flight manifest without failing and blocks sockets");
        check(h.post(stop_wire()) && h.state.stop_written() &&
              h.receive(drain_wire(drain_nonce_a)) == Decision::accept &&
              h.post(drained_wire(drain_nonce_a)) &&
              h.receive(ended_wire(false)) == Decision::accept && h.state.end_uncertain(),
              "local Stop posts after busy BEGIN returns and completes drain");
    }

    // 18. Reentrant local Stop: DRAINED reentered from h.authorize(Action::cleanup, stop_ev) after STOP dequeue
    // stays blocked while STOP is in-flight, preventing nested ENDED from setting stop_evidence_lost_.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        bool stop_auth_reentered = false;
        bool drained_blocked = false;
        bool nested_hook_ran = false;
        bool drained_retried = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !stop_auth_reentered) {
                stop_auth_reentered = true;
                check(h.state.has_pending_stop_evidence() && h.state.deferred_empty(),
                      "dequeued replayed STOP remains tracked in-flight during owner authorize");
                drained_blocked = !h.post(drained_wire(drain_nonce_a), [&] {
                    nested_hook_ran = true;
                    check(h.receive(ended_ev) == Decision::defer, "nested ENDED proof");
                    check(h.receive(ended_w) == Decision::defer, "nested H2 ENDED");
                }, true);
                check(drained_blocked && !nested_hook_ran && !h.state.failed() && !h.state.stop_evidence_lost() &&
                      h.state.phase() == BridgePhase::stopping && h.state.evidence() == EvidencePhase::manifest &&
                      h.state.has_pending_stop_evidence(),
                      "DRAINED from STOP authorize is blocked without failing or losing in-flight STOP");
            }
            return true;
        };
        h.on_message = [&](std::string_view msg) {
            if (msg == stop_ev) {
                check(h.state.evidence() == EvidencePhase::stop && !h.state.has_pending_stop_evidence() &&
                      h.state.deferred_empty(),
                      "in-flight STOP clears on commit before delivery callback");
                drained_retried = h.post(drained_wire(drain_nonce_a), [&] {
                    check(h.receive(ended_ev) == Decision::defer, "ENDED proof deferred during retried DRAINED");
                    check(h.receive(ended_w) == Decision::defer, "H2 ENDED deferred during retried DRAINED");
                }, true);
            }
        };
        check(h.post(stop_wire(), [&] {
            check(h.receive(drain_w) == Decision::defer, "reentrant DRAIN deferred during Stop");
            check(h.receive(stop_ev) == Decision::defer, "reentrant STOP deferred during Stop");
        }, true), "reentrant Stop completes cleanly after blocking DRAINED in STOP authorize");
        check(stop_auth_reentered && drained_blocked && !nested_hook_ran && drained_retried,
              "DRAINED blocked during STOP authorize and retried cleanly after STOP commit");
        check(h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::ended &&
              h.state.bridge_ended() && !h.state.end_uncertain() && !h.state.stop_evidence_lost() &&
              !h.state.has_pending_stop_evidence() && !h.state.failed() && h.state.deferred_empty(),
              "in-flight STOP preserved through authorize reentrancy without setting stop_evidence_lost_");
        check(h.delivered.size() >= 4 &&
              h.delivered[h.delivered.size() - 4] == drain_w &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "ordered delivery preserved: DRAIN, STOP, ENDED proof, H2 ENDED");
    }

    // 19. Replayed STOP keeps in-flight tracking across both current() pumps (pre-prepare and post-authorize),
    // deferring ENDED proof and blocking DRAINED until STOP commits.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        bool pre_prepare_checked = false;
        bool post_auth_checked = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (from_replay && wire_msg == stop_ev && !pre_prepare_checked) {
                pre_prepare_checked = true;
                check(h.state.has_pending_stop_evidence() && !h.post(drained_wire(drain_nonce_a)),
                      "pre-prepare current() after STOP dequeue tracks STOP in-flight and blocks DRAINED");
                check(h.receive(ended_ev) == Decision::defer && h.state.evidence() == EvidencePhase::manifest &&
                      !h.state.stop_evidence_lost(),
                      "ENDED arriving during pre-prepare current() defers behind dequeued in-flight STOP");
            }
        };
        h.on_post_authorize_current = [&](std::string_view wire_msg) {
            if (wire_msg == stop_ev && !post_auth_checked) {
                post_auth_checked = true;
                check(h.state.has_pending_stop_evidence() && !h.post(drained_wire(drain_nonce_a)),
                      "post-authorize current() still tracks STOP in-flight and blocks DRAINED");
            }
        };
        check(h.post(stop_wire(), [&] {
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred");
            check(h.receive(stop_ev) == Decision::defer, "STOP deferred");
        }, true), "Stop replay preserves STOP before ENDED across both current() pumps");
        check(pre_prepare_checked && post_auth_checked && h.state.evidence() == EvidencePhase::ended &&
              !h.state.stop_evidence_lost() && !h.state.has_pending_stop_evidence() &&
              h.state.deferred_empty() && !h.state.failed(),
              "ENDED deferred during pre-prepare current() replays cleanly after STOP commit");
        check(h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(ended_w) == Decision::defer, "H2 ENDED deferred during DRAINED");
        }, true) && h.state.phase() == BridgePhase::ended && !h.state.stop_evidence_lost(),
              "DRAINED succeeds after replayed STOP and ENDED");
        check(h.delivered.size() >= 4 &&
              h.delivered[h.delivered.size() - 4] == drain_w &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved across current() pumps");
    }

    // 20. Direct receipt of EVIDENCE STOP tracks in-flight STOP across pre-prepare current(), authorize, and
    // post-authorize current(), replays deferred ENDED/H2 ENDED after commit, and handles nested post(STOP).
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept, "direct STOP setup with DRAIN");
        bool pre_checked = false;
        bool auth_checked = false;
        bool post_checked = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == stop_ev && !pre_checked) {
                pre_checked = true;
                check(h.state.has_pending_stop_evidence() && !h.post(drained_wire(drain_nonce_a)) &&
                      !h.state.sockets_allowed(h.now),
                      "direct STOP tracks in-flight before pre-prepare current()");
            }
        };
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !auth_checked) {
                auth_checked = true;
                check(h.state.has_pending_stop_evidence() && !h.post(drained_wire(drain_nonce_a)),
                      "direct STOP blocks DRAINED during authorize");
                check(h.receive(ended_ev) == Decision::defer && h.state.evidence() == EvidencePhase::manifest &&
                      !h.state.stop_evidence_lost(),
                      "ENDED arriving during direct STOP authorize defers behind in-flight STOP");
            }
            return true;
        };
        h.on_post_authorize_current = [&](std::string_view wire_msg) {
            if (wire_msg == stop_ev && !post_checked) {
                post_checked = true;
                check(h.state.has_pending_stop_evidence() && !h.post(drained_wire(drain_nonce_a)),
                      "direct STOP still blocks DRAINED during post-authorize current()");
            }
        };
        check(h.receive(stop_ev) == Decision::accept, "direct STOP accepted");
        check(pre_checked && auth_checked && post_checked && h.state.evidence() == EvidencePhase::ended &&
              !h.state.stop_evidence_lost() && !h.state.has_pending_stop_evidence() &&
              h.state.deferred_empty() && !h.state.failed(),
              "direct STOP automatically replays deferred ENDED after commit without losing STOP");
        check(h.post(drained_wire(drain_nonce_a)) && h.receive(ended_w) == Decision::accept &&
              h.state.phase() == BridgePhase::ended && !h.state.stop_evidence_lost(),
              "DRAINED and H2 ENDED complete cleanly after direct STOP");
        check(h.delivered.size() >= 4 &&
              h.delivered[h.delivered.size() - 4] == drain_w &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "direct STOP delivery order preserved: DRAIN, STOP, ENDED, H2 ENDED");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.receive(drain_w) == Decision::accept && h.post(drained_wire(drain_nonce_a)) &&
              h.state.phase() == BridgePhase::drained, "drained before late direct STOP");
        bool nested_deferred = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !nested_deferred) {
                nested_deferred = true;
                check(h.receive(ended_ev) == Decision::defer,
                      "ENDED proof defers behind late direct STOP while drained");
                check(h.receive(ended_w) == Decision::defer && h.state.phase() == BridgePhase::drained,
                      "H2 ENDED defers behind late direct STOP while drained");
            }
            return true;
        };
        check(h.receive(stop_ev) == Decision::accept, "late direct STOP commits before deferred ENDED and H2 ENDED");
        check(nested_deferred && h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::ended &&
              h.state.bridge_ended() && !h.state.stop_evidence_lost() && !h.state.has_pending_stop_evidence() &&
              h.state.deferred_empty() && !h.state.failed(),
              "late direct STOP replays ENDED proof then H2 ENDED without rejection or STOP loss");
        check(h.delivered.size() >= 3 &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "late direct STOP order preserved: STOP, ENDED proof, H2 ENDED");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        bool nested_stop_posted = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !nested_stop_posted) {
                nested_stop_posted = true;
                check(h.post(stop_wire(), [&] {
                    check(h.receive(drain_w) == Decision::defer, "DRAIN deferred during nested local Stop");
                    check(h.receive(ended_ev) == Decision::defer, "ENDED deferred during nested local Stop");
                }, true), "nested local Stop succeeds without replaying behind outer in-flight STOP");
                check(h.state.stop_written() && h.state.has_pending_stop_evidence() &&
                      h.state.evidence() == EvidencePhase::manifest && !h.state.deferred_empty(),
                      "deferred DRAIN and ENDED wait for outer in-flight STOP commit");
            }
            return true;
        };
        check(h.receive(stop_ev) == Decision::accept, "outer direct remote STOP commits cleanly");
        check(nested_stop_posted && h.state.evidence() == EvidencePhase::ended && !h.state.stop_evidence_lost() &&
              h.state.drain_nonce() == drain_nonce_a && !h.state.has_pending_stop_evidence() &&
              h.state.deferred_empty() && !h.state.failed(),
              "outer remote STOP replays deferred DRAIN and ENDED in order without infinite loop");
        check(h.delivered.size() >= 3 &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == drain_w &&
              h.delivered[h.delivered.size() - 1] == ended_ev,
              "nested post(STOP) delivery order preserved: STOP, DRAIN, ENDED");
    }

    // 21. In-flight STOP failure, denial, abort, and duplicate cleanup preserve missed-STOP fallback without wedging
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept, "direct denied STOP setup");
        bool denied_once = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !denied_once) {
                denied_once = true;
                check(!h.post(drained_wire(drain_nonce_a)), "DRAINED blocked while direct STOP in authorize");
                check(h.receive(ended_ev) == Decision::defer, "ENDED deferred while direct STOP in authorize");
                return false;
            }
            return true;
        };
        check(h.receive(stop_ev) == Decision::reject, "owner denial rejects direct STOP");
        check(denied_once && !h.state.has_pending_stop_evidence() && h.state.deferred_empty() &&
              h.state.evidence() == EvidencePhase::ended && h.state.stop_evidence_lost() && !h.state.failed(),
              "denied direct STOP releases in-flight state and replays deferred ENDED as missed-STOP fallback");
        check(h.post(drained_wire(drain_nonce_a)) && h.receive(ended_wire(true)) == Decision::accept &&
              h.state.phase() == BridgePhase::ended && h.state.stop_evidence_lost(),
              "DRAINED is not wedged after denied direct STOP");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        bool denied_once = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !denied_once) {
                denied_once = true;
                check(!h.post(drained_wire(drain_nonce_a)), "DRAINED blocked while replayed STOP in authorize");
                check(h.receive(ended_ev) == Decision::defer, "ENDED deferred while replayed STOP in authorize");
                return false;
            }
            return true;
        };
        check(h.post(stop_wire(), [&] {
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred");
            check(h.receive(stop_ev) == Decision::defer, "STOP deferred");
        }, true), "Stop post finishes when replayed STOP is denied by owner");
        check(denied_once && !h.state.has_pending_stop_evidence() && h.state.deferred_empty() &&
              h.state.evidence() == EvidencePhase::ended && h.state.stop_evidence_lost() && !h.state.failed(),
              "denied replayed STOP cleans up in-flight tracking and allows deferred ENDED fallback");
        check(h.post(drained_wire(drain_nonce_a)) && h.receive(ended_wire(true)) == Decision::accept &&
              h.state.phase() == BridgePhase::ended && h.state.stop_evidence_lost(),
              "DRAINED succeeds after denied replayed STOP");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept, "aborted current() STOP setup");
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == stop_ev) {
                check(h.state.has_pending_stop_evidence(), "STOP in-flight before current() fails");
                h.page_completed = false;
            }
        };
        check(h.receive(stop_ev) == Decision::reject && !h.state.has_pending_stop_evidence(),
              "uncompleted page during STOP current() releases in-flight STOP cleanly");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        bool dup_injected = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !dup_injected) {
                dup_injected = true;
                check(h.receive(make_evidence_wire(run, "STOP", "AAA")) == Decision::fail,
                      "duplicate STOP during in-flight STOP authorize fails immediately");
            }
            return true;
        };
        check(h.receive(stop_ev) == Decision::reject && dup_injected && h.state.failed() &&
              !h.state.has_pending_stop_evidence() && h.state.deferred_empty(),
              "duplicate STOP during in-flight STOP fails surface and cleans up state");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(!h.post(stop_wire(), [&] {
            check(h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::defer, "ENDED deferred first");
            check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::fail,
                  "reordered STOP after queued ENDED fails immediately without reordering");
        }, true), "reordered STOP after ENDED during post(STOP) fails");
        check(h.state.failed() && !h.state.has_pending_stop_evidence() && h.state.deferred_empty(),
              "reordered STOP after ENDED clears deferred state");
    }

    // 22. MANIFEST then DRAIN deferred during BEGIN latches terminal intent before any replay,
    // denying sockets and pixels across finish_outgoing_post, manifest current(), authorize, and delivery
    // while preserving ordered MANIFEST -> DRAIN evidence.
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for MANIFEST then DRAIN during BEGIN");
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto control_pin = std::string(socket) + std::string(control_path);
        const auto media_pin = std::string(socket) + std::string(media_path);
        bool after_finish_probed = false;
        bool manifest_current_probed = false;
        bool manifest_auth_probed = false;
        bool manifest_delivery_probed = false;
        bool socket_auth_called = false;

        h.on_after_finish_post = [&](Kind kind) {
            if (kind == Kind::begin) {
                after_finish_probed = true;
                check(h.state.begin_written() && h.state.revoked() && h.state.phase() == BridgePhase::stopping &&
                      !h.state.sockets_allowed(h.now) && !h.allow_socket(Action::control_socket, control_pin) &&
                      !h.allow_socket(Action::media_socket, media_pin) &&
                      h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
                      "terminal intent latched after finish_outgoing_post(BEGIN) before any replay");
            }
        };
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (from_replay && wire_msg == manifest_w) {
                manifest_current_probed = true;
                check(h.state.begin_written() && !h.state.sockets_allowed(h.now) &&
                      !h.allow_socket(Action::control_socket, control_pin) &&
                      !h.allow_socket(Action::media_socket, media_pin),
                      "sockets denied while manifest replay pumps current()");
            }
        };
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::control_socket || action == Action::media_socket) {
                socket_auth_called = true;
            }
            if (action == Action::message && wire_msg == manifest_w) {
                manifest_auth_probed = true;
                check(!h.state.sockets_allowed(h.now) && !h.allow_socket(Action::control_socket, control_pin) &&
                      !h.allow_socket(Action::media_socket, media_pin) &&
                      h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
                      "sockets and pixels denied during manifest authorize callback");
            }
            return true;
        };
        h.on_message = [&](std::string_view wire_msg) {
            if (wire_msg == manifest_w) {
                manifest_delivery_probed = true;
                check(h.state.manifest_seen() && h.state.revoked() && h.state.phase() == BridgePhase::stopping &&
                      !h.state.sockets_allowed(h.now) && !h.allow_socket(Action::control_socket, control_pin) &&
                      !h.allow_socket(Action::media_socket, media_pin) &&
                      h.receive(grant_wire(1, 103'000)) == Decision::reject && !h.state.grant_seen() &&
                      h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
                      "sockets, grants, and pixels denied during manifest delivery callback");
            }
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(manifest_w) == Decision::defer, "MANIFEST deferred during BEGIN");
            check(h.receive(drain_w) == Decision::defer, "peer DRAIN deferred during BEGIN");
        }, true), "BEGIN suppresses activation when peer DRAIN arrived during BEGIN");
        check(after_finish_probed && manifest_current_probed && manifest_auth_probed && manifest_delivery_probed &&
              !socket_auth_called,
              "all pre-replay and manifest callbacks probed sockets and never authorized network");
        check(h.state.begin_written() && h.state.manifest_seen() && h.state.revoked() &&
              h.state.phase() == BridgePhase::stopping && h.state.peer_drain_accepted() &&
              h.state.drain_nonce() == drain_nonce_a && !h.state.sockets_allowed(h.now) &&
              !h.state.failed() && h.state.deferred_empty(),
              "MANIFEST and peer DRAIN committed cleanly with activation suppressed");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == manifest_w &&
              h.delivered[h.delivered.size() - 1] == drain_w,
              "ordered evidence preserved during suppressed BEGIN: MANIFEST then DRAIN");
        check(h.post(drained_wire(drain_nonce_a)) &&
              h.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::accept &&
              h.receive(ended_wire(true)) == Decision::accept &&
              h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::ended &&
              h.state.stop_evidence_lost() && !h.state.failed(),
              "cleanup completes cleanly after MANIFEST then DRAIN during BEGIN");
    }

    // 23. MANIFEST then DRAIN then STOP during BEGIN (and MANIFEST then ENDED during BEGIN)
    // deny sockets/pixels throughout while preserving ordered evidence and in-flight STOP protection.
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for MANIFEST, DRAIN, STOP during BEGIN");
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        const auto control_pin = std::string(socket) + std::string(control_path);
        bool manifest_probed = false;
        bool stop_auth_blocked_drained = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::message && wire_msg == manifest_w) {
                manifest_probed = true;
                check(!h.state.sockets_allowed(h.now) && !h.allow_socket(Action::control_socket, control_pin) &&
                      h.state.has_pending_stop_evidence(),
                      "sockets denied and pending STOP tracked during manifest authorize");
            } else if (action == Action::cleanup && wire_msg == stop_ev) {
                stop_auth_blocked_drained = !h.post(drained_wire(drain_nonce_a));
                check(stop_auth_blocked_drained && h.state.has_pending_stop_evidence() && !h.state.sockets_allowed(h.now),
                      "DRAINED blocked during replayed STOP authorize after BEGIN");
            }
            return true;
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(manifest_w) == Decision::defer, "MANIFEST deferred during BEGIN");
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred during BEGIN");
            check(h.receive(stop_ev) == Decision::defer, "STOP deferred during BEGIN");
        }, true), "BEGIN suppresses activation with MANIFEST, DRAIN, STOP deferred");
        check(manifest_probed && stop_auth_blocked_drained && h.state.manifest_seen() &&
              h.state.evidence() == EvidencePhase::stop && h.state.drain_nonce() == drain_nonce_a &&
              h.state.peer_drain_accepted() && h.state.revoked() && !h.state.sockets_allowed(h.now) &&
              !h.state.has_pending_stop_evidence() && !h.state.failed() && h.state.deferred_empty(),
              "MANIFEST, DRAIN, and STOP preserved in order with sockets denied throughout");
        check(h.delivered.size() >= 3 &&
              h.delivered[h.delivered.size() - 3] == manifest_w &&
              h.delivered[h.delivered.size() - 2] == drain_w &&
              h.delivered[h.delivered.size() - 1] == stop_ev,
              "delivery order preserved: MANIFEST, DRAIN, STOP");
        check(h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(ended_ev) == Decision::defer, "ENDED proof deferred");
            check(h.receive(ended_w) == Decision::defer, "H2 ENDED deferred");
        }, true) && h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::ended &&
              !h.state.stop_evidence_lost() && !h.state.end_uncertain() && !h.state.failed(),
              "post-BEGIN drain completes without losing STOP evidence");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for MANIFEST then ENDED during BEGIN");
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        bool delivery_probed = false;
        h.on_message = [&](std::string_view wire_msg) {
            if (wire_msg == manifest_w) {
                delivery_probed = true;
                check(!h.state.sockets_allowed(h.now) && h.state.revoked(),
                      "sockets denied during manifest delivery before deferred ENDED");
            }
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(manifest_w) == Decision::defer, "MANIFEST deferred during BEGIN");
            check(h.receive(ended_ev) == Decision::defer, "ENDED deferred during BEGIN");
        }, true), "BEGIN suppresses activation when ENDED deferred during BEGIN");
        check(delivery_probed && h.state.evidence() == EvidencePhase::ended && h.state.stop_evidence_lost() &&
              h.state.revoked() && !h.state.sockets_allowed(h.now) && !h.state.failed() && h.state.deferred_empty(),
              "MANIFEST then ENDED during BEGIN preserves ordered evidence and missed-STOP flag");
        check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept && h.post(drained_wire(drain_nonce_a)) &&
              h.receive(ended_wire(true)) == Decision::accept && h.state.phase() == BridgePhase::ended &&
              h.state.stop_evidence_lost(), "drain completes cleanly after MANIFEST then ENDED during BEGIN");
    }

    // 24. BEGIN terminal-intent ordering edge cases: DRAIN before MANIFEST, DRAIN alone, and local revoke in MANIFEST authorize
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for DRAIN then MANIFEST during BEGIN");
        check(!h.post(begin_wire(), [&] {
            check(h.receive(drain_wire(drain_nonce_a)) == Decision::defer, "DRAIN deferred first");
            check(h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::defer, "MANIFEST deferred second");
        }, true), "BEGIN suppresses activation when DRAIN precedes MANIFEST");
        check(h.state.begin_written() && !h.state.manifest_seen() && h.state.peer_drain_accepted() &&
              h.state.drain_nonce() == drain_nonce_a && h.state.revoked() && !h.state.sockets_allowed(h.now) &&
              !h.state.failed() && h.state.deferred_empty(),
              "MANIFEST ordered after peer DRAIN during BEGIN is rejected without failing");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for DRAIN alone during BEGIN");
        const auto drain_w = drain_wire(drain_nonce_a);
        bool late_manifest_rejected = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (from_replay && wire_msg == drain_w && !late_manifest_rejected) {
                late_manifest_rejected = true;
                check(!h.state.sockets_allowed(h.now) &&
                      h.receive(make_evidence_wire(run, "MANIFEST")) == Decision::reject &&
                      !h.state.manifest_seen(),
                      "late direct MANIFEST during DRAIN replay is rejected when MANIFEST was not before DRAIN");
            }
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(drain_w) == Decision::defer, "DRAIN alone deferred during BEGIN");
        }, true), "BEGIN suppresses activation with DRAIN alone");
        check(late_manifest_rejected && h.state.peer_drain_accepted() && !h.state.manifest_seen() &&
              !h.state.sockets_allowed(h.now) && !h.state.failed() && h.state.deferred_empty(),
              "DRAIN alone during BEGIN denies sockets and late direct MANIFEST");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "prepared state for local revoke during manifest authorize");
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto drain_w = drain_wire(drain_nonce_a);
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::message && wire_msg == manifest_w) {
                h.state.revoke();
            }
            return true;
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(manifest_w) == Decision::defer, "MANIFEST deferred");
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred");
        }, true), "BEGIN remains suppressed after local revoke during manifest authorize");
        check(!h.state.manifest_seen() && h.state.peer_drain_accepted() && h.state.drain_nonce() == drain_nonce_a &&
              h.state.revoked() && !h.state.sockets_allowed(h.now) && !h.state.failed() && h.state.deferred_empty(),
              "local revoke during pre-terminal manifest authorize rejects manifest while completing peer drain");
    }

    // 25. Post-deferred replies enqueue before any current() pump (preventing reentrant overtaking during
    // post(DRAINED), post(BEGIN), and post(PREPARE)), and revalidate current() and authorize() on replay.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_w = ended_wire(true);
        check(h.receive(drain_w) == Decision::accept, "post(DRAINED) enqueue-before-pump setup");
        unsigned pre_replay_pumps = 0;
        unsigned replay_stop_pumps = 0;
        unsigned replay_ended_pumps = 0;
        bool stop_authed = false;
        bool ended_authed = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay) {
                ++pre_replay_pumps;
                if (wire_msg == stop_ev) {
                    check(h.receive(ended_w) == Decision::defer, "reentrant H2 ENDED must not overtake STOP");
                }
                return;
            }
            if (wire_msg == stop_ev) ++replay_stop_pumps;
            if (wire_msg == ended_w) ++replay_ended_pumps;
        };
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev) stop_authed = true;
            if (action == Action::cleanup && wire_msg == ended_w) ended_authed = true;
            return true;
        };
        check(h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(stop_ev) == Decision::defer, "STOP deferred before current() during post(DRAINED)");
            check(h.receive(ended_w) == Decision::defer, "H2 ENDED deferred behind STOP during post(DRAINED)");
        }, true), "post(DRAINED) replays STOP then H2 ENDED in arrival order");
        check(pre_replay_pumps == 0 && replay_stop_pumps == 1 && replay_ended_pumps == 1 &&
              stop_authed && ended_authed && h.state.evidence() == EvidencePhase::stop &&
              h.state.phase() == BridgePhase::ended && h.state.bridge_ended() && !h.state.failed() &&
              h.state.deferred_empty(),
              "post(DRAINED) enqueued STOP then H2 ENDED with zero pre-replay current() pumps and revalidated both on replay");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == stop_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved: STOP before H2 ENDED");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "post(BEGIN) enqueue-before-pump setup");
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        unsigned pre_replay_pumps = 0;
        unsigned replay_manifest_pumps = 0;
        unsigned replay_drain_pumps = 0;
        unsigned replay_stop_pumps = 0;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay) {
                ++pre_replay_pumps;
                if (wire_msg == manifest_w) {
                    check(h.receive(drain_w) == Decision::defer, "reentrant DRAIN must not overtake MANIFEST");
                }
                return;
            }
            if (wire_msg == manifest_w) ++replay_manifest_pumps;
            if (wire_msg == drain_w) ++replay_drain_pumps;
            if (wire_msg == stop_ev) ++replay_stop_pumps;
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(manifest_w) == Decision::defer, "MANIFEST deferred before current() during BEGIN");
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred before current() during BEGIN");
            check(h.receive(stop_ev) == Decision::defer, "STOP deferred before current() during BEGIN");
        }, true), "BEGIN suppresses activation while preserving MANIFEST -> DRAIN -> STOP order");
        check(pre_replay_pumps == 0 && replay_manifest_pumps == 1 && replay_drain_pumps == 1 &&
              replay_stop_pumps == 1 && h.state.manifest_seen() && h.state.evidence() == EvidencePhase::stop &&
              h.state.drain_nonce() == drain_nonce_a && !h.state.sockets_allowed(h.now) &&
              !h.state.failed() && h.state.deferred_empty(),
              "post(BEGIN) enqueued MANIFEST then terminals with zero pre-replay current() pumps and revalidated on replay");
        check(h.delivered.size() >= 3 &&
              h.delivered[h.delivered.size() - 3] == manifest_w &&
              h.delivered[h.delivered.size() - 2] == drain_w &&
              h.delivered[h.delivered.size() - 1] == stop_ev,
              "BEGIN replay order preserved: MANIFEST, DRAIN, STOP");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "post(BEGIN) replay current() revalidation setup");
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        unsigned pre_replay_pumps = 0;
        unsigned replay_manifest_pumps = 0;
        bool manifest_authed = false;
        bool stop_authed = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay) {
                ++pre_replay_pumps;
                return;
            }
            if (wire_msg == manifest_w) {
                ++replay_manifest_pumps;
                h.page_completed = false;
            }
        };
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::message && wire_msg == manifest_w) manifest_authed = true;
            if (action == Action::cleanup && wire_msg == stop_ev) stop_authed = true;
            return true;
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(manifest_w) == Decision::defer, "MANIFEST deferred during BEGIN");
            check(h.receive(stop_ev) == Decision::defer, "STOP deferred during BEGIN");
        }, true), "BEGIN remains suppressed when replay current() fails");
        check(pre_replay_pumps == 0 && replay_manifest_pumps == 1 && !manifest_authed && !stop_authed &&
              !h.state.manifest_seen() && !h.state.has_pending_stop_evidence() && h.state.deferred_empty() &&
              !h.state.failed(),
              "uncompleted page on replay current() rejects deferred replies without authorizing or wedging");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept && h.post(prepare_wire()) &&
              h.receive(prepared_wire()) == Decision::accept, "post(BEGIN) replay authorize() denial setup");
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto drain_w = drain_wire(drain_nonce_a);
        bool manifest_denied = false;
        bool drain_authed = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::message && wire_msg == manifest_w) {
                manifest_denied = true;
                return false;
            }
            if (action == Action::cleanup && wire_msg == drain_w) drain_authed = true;
            return true;
        };
        check(!h.post(begin_wire(), [&] {
            check(h.receive(manifest_w) == Decision::defer, "MANIFEST deferred during BEGIN");
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred during BEGIN");
        }, true), "BEGIN suppresses activation when replay denies MANIFEST");
        check(manifest_denied && drain_authed && !h.state.manifest_seen() && h.state.peer_drain_accepted() &&
              h.state.drain_nonce() == drain_nonce_a && !h.state.failed() && h.state.deferred_empty() &&
              !h.delivered.empty() && h.delivered.back() == drain_w,
              "replay authorize() denial rejects MANIFEST while still revalidating and committing DRAIN");
    }
    {
        ProofHarness h(*pkg);
        h.complete_navigation();
        check(h.receive("H2 READY PROOF1") == Decision::accept, "post(PREPARE) enqueue-before-pump setup");
        const auto prep_w = prepared_wire();
        unsigned pre_replay_pumps = 0;
        unsigned replay_prep_pumps = 0;
        bool prep_authed = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (wire_msg == prep_w) {
                if (!from_replay) ++pre_replay_pumps;
                else ++replay_prep_pumps;
            }
        };
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::message && wire_msg == prep_w) prep_authed = true;
            return true;
        };
        check(h.post(prepare_wire(), [&] {
            check(h.receive(prep_w) == Decision::defer, "PREPARED deferred before current() during post(PREPARE)");
        }, true), "post(PREPARE) replays PREPARED cleanly");
        check(pre_replay_pumps == 0 && replay_prep_pumps == 1 && prep_authed &&
              h.state.phase() == BridgePhase::prepared && h.state.deferred_empty(),
              "post(PREPARE) enqueues PREPARED before current() and revalidates current() and authorize() on replay");
    }

    // 26. Valid direct terminal receipt (STOP, DRAIN, ENDED) revokes synchronously before current() pump,
    // blocking GRANT, FRAME, PAINTED, INPUT, pixels, and sockets before current() returns.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "direct STOP sync revoke: grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "direct STOP sync revoke: frame 1 painted");
        post_and_release_frame(h, 1, 2, 103'000);
        check(h.state.first_paint_accepted() && h.state.frame_metadata_count() == 1 &&
              h.state.sockets_allowed(h.now), "direct STOP sync revoke: active sharing live");
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto control_pin = std::string(socket) + std::string(control_path);
        const auto media_pin = std::string(socket) + std::string(media_path);
        bool probed = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == stop_ev && !probed) {
                probed = true;
                check(h.state.revoked() && h.state.phase() == BridgePhase::stopping &&
                      !h.state.first_paint_accepted() && h.state.frame_metadata_count() == 0 &&
                      h.state.has_pending_stop_evidence() && !h.state.sockets_allowed(h.now) &&
                      !h.allow_socket(Action::control_socket, control_pin) &&
                      !h.allow_socket(Action::media_socket, media_pin) &&
                      h.post_pixels(pixels_wire(1, 3, 103'000), 4) == wire::PixelPost::not_posted &&
                      h.receive(grant_wire(2, 103'000)) == Decision::reject &&
                      h.receive(frame_wire(1, 3)) == Decision::reject &&
                      h.receive(make_painted_wire(1, 2, 2)) == Decision::reject &&
                      h.receive(input_wire(1)) == Decision::reject,
                      "direct STOP revokes before current(), blocking sockets, pixels, GRANT, FRAME, PAINTED, and INPUT");
            }
        };
        check(h.receive(stop_ev) == Decision::accept && probed && h.state.evidence() == EvidencePhase::stop &&
              h.state.revoked() && !h.state.failed() && h.delivered.back() == stop_ev,
              "direct STOP commits cleanly after blocking all active sharing during pre-prepare current()");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "direct DRAIN sync revoke: grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "direct DRAIN sync revoke: frame 1 painted");
        post_and_release_frame(h, 1, 2, 103'000);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto control_pin = std::string(socket) + std::string(control_path);
        const auto media_pin = std::string(socket) + std::string(media_path);
        bool probed = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == drain_w && !probed) {
                probed = true;
                check(h.state.revoked() && h.state.phase() == BridgePhase::stopping &&
                      !h.state.first_paint_accepted() && h.state.frame_metadata_count() == 0 &&
                      !h.state.sockets_allowed(h.now) &&
                      !h.allow_socket(Action::control_socket, control_pin) &&
                      !h.allow_socket(Action::media_socket, media_pin) &&
                      h.post_pixels(pixels_wire(1, 3, 103'000), 4) == wire::PixelPost::not_posted &&
                      h.receive(grant_wire(2, 103'000)) == Decision::reject &&
                      h.receive(frame_wire(1, 3)) == Decision::reject &&
                      h.receive(make_painted_wire(1, 2, 2)) == Decision::reject &&
                      h.receive(input_wire(1)) == Decision::reject,
                      "direct DRAIN revokes before current(), blocking sockets, pixels, GRANT, FRAME, PAINTED, and INPUT");
                check(h.receive(stop_ev) == Decision::defer && h.state.has_pending_stop_evidence(),
                      "reentrant STOP during direct DRAIN pre-prepare current() defers in arrival order");
            }
        };
        check(h.receive(drain_w) == Decision::accept && probed && h.state.drain_nonce() == drain_nonce_a &&
              h.state.peer_drain_accepted() && h.state.evidence() == EvidencePhase::stop &&
              !h.state.has_pending_stop_evidence() && h.state.deferred_empty() && !h.state.failed(),
              "direct DRAIN commits then replays deferred STOP in arrival order");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == drain_w &&
              h.delivered[h.delivered.size() - 1] == stop_ev,
              "direct DRAIN then reentrant STOP delivery order preserved");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "direct ENDED sync revoke: grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept, "direct ENDED sync revoke: frame 1 painted");
        post_and_release_frame(h, 1, 2, 103'000);
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto control_pin = std::string(socket) + std::string(control_path);
        const auto media_pin = std::string(socket) + std::string(media_path);
        bool probed = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == ended_ev && !probed) {
                probed = true;
                check(h.state.revoked() && h.state.phase() == BridgePhase::stopping &&
                      !h.state.first_paint_accepted() && h.state.frame_metadata_count() == 0 &&
                      h.state.has_pending_ended_evidence() && !h.state.sockets_allowed(h.now) &&
                      !h.allow_socket(Action::control_socket, control_pin) &&
                      !h.allow_socket(Action::media_socket, media_pin) &&
                      h.post_pixels(pixels_wire(1, 3, 103'000), 4) == wire::PixelPost::not_posted &&
                      h.receive(grant_wire(2, 103'000)) == Decision::reject &&
                      h.receive(frame_wire(1, 3)) == Decision::reject &&
                      h.receive(make_painted_wire(1, 2, 2)) == Decision::reject &&
                      h.receive(input_wire(1)) == Decision::reject,
                      "direct ENDED revokes before current(), blocking sockets, pixels, GRANT, FRAME, PAINTED, and INPUT");
                check(h.receive(drain_w) == Decision::defer,
                      "reentrant DRAIN during direct ENDED pre-prepare current() defers in arrival order");
            }
        };
        check(h.receive(ended_ev) == Decision::accept && probed && h.state.evidence() == EvidencePhase::ended &&
              h.state.stop_evidence_lost() && h.state.drain_nonce() == drain_nonce_a &&
              h.state.peer_drain_accepted() && !h.state.has_pending_ended_evidence() &&
              h.state.deferred_empty() && !h.state.failed(),
              "direct ENDED commits then replays deferred DRAIN in arrival order");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == drain_w,
              "direct ENDED then reentrant DRAIN delivery order preserved");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.page_completed = false;
        check(h.receive(make_evidence_wire(other_run, "STOP", "AAE")) == Decision::reject && !h.state.revoked(),
              "wrong-run STOP does not synchronously revoke before current()");
        check(h.receive(drain_wire(run)) == Decision::reject && !h.state.revoked(),
              "non-fresh DRAIN does not synchronously revoke before current()");
        check(h.receive(make_evidence_wire(other_run, "ENDED", "AAAA")) == Decision::reject && !h.state.revoked(),
              "wrong-run ENDED does not synchronously revoke before current()");
        h.page_completed = true;
        check(h.state.sockets_allowed(h.now) && !h.state.failed(),
              "invalid terminal messages on uncompleted page leave valid run active");
    }

    // 27. Prevent H2 ENDED overtaking in-flight or queued EVIDENCE ENDED while drained,
    // while preserving genuine absent-evidence unconfirmed fallback and exact arrival order.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept &&
              h.receive(stop_ev) == Decision::accept && h.post(drained_wire(drain_nonce_a)) &&
              h.state.phase() == BridgePhase::drained, "drained setup for authorize reentrant H2 ENDED");
        bool auth_reentered = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == ended_ev && !auth_reentered) {
                auth_reentered = true;
                check(h.state.has_pending_ended_evidence() && h.state.phase() == BridgePhase::drained &&
                      h.state.evidence() == EvidencePhase::stop,
                      "direct EVIDENCE ENDED tracked in-flight during authorize");
                check(h.receive(ended_w) == Decision::defer && h.state.phase() == BridgePhase::drained &&
                      !h.state.bridge_ended() && h.state.evidence() == EvidencePhase::stop,
                      "reentrant H2 ENDED from EVIDENCE ENDED authorize defers instead of overtaking before commit");
            }
            return true;
        };
        check(h.receive(ended_ev) == Decision::accept && auth_reentered &&
              h.state.evidence() == EvidencePhase::ended && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && !h.state.end_uncertain() && !h.state.stop_evidence_lost() &&
              !h.state.has_pending_ended_evidence() && h.state.deferred_empty() && !h.state.failed(),
              "EVIDENCE ENDED commits before replaying deferred H2 ENDED");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved: EVIDENCE ENDED before H2 ENDED (authorize reentrancy)");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept &&
              h.receive(stop_ev) == Decision::accept && h.post(drained_wire(drain_nonce_a)),
              "drained setup for pre-prepare current() reentrant H2 ENDED");
        bool pre_reentered = false;
        unsigned replay_ended_pumps = 0;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == ended_ev && !pre_reentered) {
                pre_reentered = true;
                check(h.state.has_pending_ended_evidence() && h.receive(ended_w) == Decision::defer &&
                      h.state.phase() == BridgePhase::drained && !h.state.bridge_ended(),
                      "reentrant H2 ENDED during EVIDENCE ENDED pre-prepare current() defers behind in-flight ENDED");
            } else if (from_replay && wire_msg == ended_w) {
                ++replay_ended_pumps;
            }
        };
        check(h.receive(ended_ev) == Decision::accept && pre_reentered && replay_ended_pumps == 1 &&
              h.state.evidence() == EvidencePhase::ended && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && !h.state.stop_evidence_lost() && h.state.deferred_empty() &&
              !h.state.failed(),
              "direct EVIDENCE ENDED commits before replaying H2 ENDED deferred during pre-prepare current()");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved across pre-prepare current()");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept &&
              h.receive(stop_ev) == Decision::accept && h.post(drained_wire(drain_nonce_a)),
              "drained setup for post-authorize current() reentrant H2 ENDED");
        bool post_reentered = false;
        h.on_post_authorize_current = [&](std::string_view wire_msg) {
            if (wire_msg == ended_ev && !post_reentered) {
                post_reentered = true;
                check(h.state.has_pending_ended_evidence() && h.receive(ended_w) == Decision::defer &&
                      h.state.phase() == BridgePhase::drained && !h.state.bridge_ended(),
                      "reentrant H2 ENDED during EVIDENCE ENDED post-authorize current() defers before commit");
            }
        };
        check(h.receive(ended_ev) == Decision::accept && post_reentered &&
              h.state.evidence() == EvidencePhase::ended && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && !h.state.stop_evidence_lost() && h.state.deferred_empty() &&
              !h.state.failed(),
              "direct EVIDENCE ENDED commits before replaying H2 ENDED deferred during post-authorize current()");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved across post-authorize current()");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept &&
              h.receive(stop_ev) == Decision::accept, "replayed EVIDENCE ENDED setup");
        bool replay_auth_reentered = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == ended_ev && !replay_auth_reentered) {
                replay_auth_reentered = true;
                check(h.state.has_pending_ended_evidence() && h.receive(ended_w) == Decision::defer &&
                      h.state.phase() == BridgePhase::drained && !h.state.bridge_ended(),
                      "reentrant H2 ENDED during replayed EVIDENCE ENDED authorize defers behind ENDED");
            }
            return true;
        };
        check(h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(ended_ev) == Decision::defer, "EVIDENCE ENDED deferred during post(DRAINED)");
        }, true), "post(DRAINED) replays EVIDENCE ENDED then deferred H2 ENDED");
        check(replay_auth_reentered && h.state.evidence() == EvidencePhase::ended &&
              h.state.phase() == BridgePhase::ended && h.state.bridge_ended() &&
              !h.state.stop_evidence_lost() && h.state.deferred_empty() && !h.state.failed(),
              "replayed EVIDENCE ENDED commits before reentrant H2 ENDED");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "replayed EVIDENCE ENDED then reentrant H2 ENDED delivery order preserved");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.receive(drain_w) == Decision::accept && h.post(drained_wire(drain_nonce_a)) &&
              h.state.phase() == BridgePhase::drained, "drained setup for queued EVIDENCE ENDED during STOP delivery");
        bool ended_deferred_in_stop_auth = false;
        bool h2_ended_deferred_in_stop_delivery = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == stop_ev && !ended_deferred_in_stop_auth) {
                ended_deferred_in_stop_auth = true;
                check(h.receive(ended_ev) == Decision::defer, "EVIDENCE ENDED deferred behind direct STOP");
            }
            return true;
        };
        h.on_message = [&](std::string_view msg) {
            if (msg == stop_ev && !h2_ended_deferred_in_stop_delivery) {
                h2_ended_deferred_in_stop_delivery = true;
                check(h.state.has_pending_ended_evidence() && !h.state.deferred_empty(),
                      "EVIDENCE ENDED still queued during STOP delivery callback");
                check(h.receive(ended_w) == Decision::defer && h.state.phase() == BridgePhase::drained &&
                      !h.state.bridge_ended(),
                      "H2 ENDED arriving during STOP delivery defers behind queued EVIDENCE ENDED");
            }
        };
        check(h.receive(stop_ev) == Decision::accept && ended_deferred_in_stop_auth &&
              h2_ended_deferred_in_stop_delivery && h.state.evidence() == EvidencePhase::ended &&
              h.state.phase() == BridgePhase::ended && h.state.bridge_ended() && !h.state.stop_evidence_lost() &&
              !h.state.has_pending_ended_evidence() && h.state.deferred_empty() && !h.state.failed(),
              "H2 ENDED cannot overtake queued EVIDENCE ENDED during STOP delivery");
        check(h.delivered.size() >= 3 &&
              h.delivered[h.delivered.size() - 3] == stop_ev &&
              h.delivered[h.delivered.size() - 2] == ended_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "delivery order preserved: STOP, queued EVIDENCE ENDED, H2 ENDED");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept &&
              h.receive(stop_ev) == Decision::accept && h.post(drained_wire(drain_nonce_a)),
              "denied EVIDENCE ENDED fallback setup");
        bool denied_once = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == ended_ev && !denied_once) {
                denied_once = true;
                check(h.receive(ended_w) == Decision::defer, "H2 ENDED deferred behind denied EVIDENCE ENDED");
                return false;
            }
            return true;
        };
        check(h.receive(ended_ev) == Decision::reject && denied_once &&
              h.state.evidence() == EvidencePhase::stop && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && !h.state.has_pending_ended_evidence() &&
              h.state.deferred_empty() && !h.state.failed() && h.delivered.back() == ended_w,
              "denied EVIDENCE ENDED releases lease and replays H2 ENDED as absent-evidence unconfirmed fallback");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_w = ended_wire(true);
        check(h.post(stop_wire()) && h.receive(drain_w) == Decision::accept &&
              h.receive(stop_ev) == Decision::accept && h.post(drained_wire(drain_nonce_a)),
              "genuine absent EVIDENCE ENDED fallback setup");
        check(h.receive(ended_w) == Decision::accept && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && h.state.evidence() == EvidencePhase::stop &&
              !h.state.stop_evidence_lost() && !h.state.failed(),
              "genuine absent EVIDENCE ENDED allows H2 ENDED immediately without advancing evidence");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        check(h.receive(drain_w) == Decision::accept && h.post(drained_wire(drain_nonce_a)) &&
              h.state.phase() == BridgePhase::drained, "first-arrival H2 ENDED then late EVIDENCE ENDED setup");
        bool late_ev_injected = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == ended_w && !late_ev_injected) {
                late_ev_injected = true;
                check(h.receive(ended_ev) == Decision::defer && h.state.evidence() == EvidencePhase::manifest,
                      "late EVIDENCE ENDED arriving after H2 ENDED defers behind in-flight H2 ENDED");
            }
            return true;
        };
        check(h.receive(ended_w) == Decision::accept && late_ev_injected && h.state.bridge_ended() &&
              h.state.phase() == BridgePhase::ended && h.state.evidence() == EvidencePhase::manifest &&
              h.state.failed() && h.state.deferred_empty(),
              "H2 ENDED commits first and late post-H2 ENDED evidence fails on replay without overtaking");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        check(h.receive(drain_w) == Decision::accept && h.post(drained_wire(drain_nonce_a)),
              "duplicate ENDED and reordered STOP during in-flight ENDED setup");
        bool dup_injected = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == ended_ev && !dup_injected) {
                dup_injected = true;
                check(h.receive(make_evidence_wire(run, "ENDED", "Az0_")) == Decision::fail,
                      "duplicate EVIDENCE ENDED during in-flight ENDED authorize fails immediately");
            }
            return true;
        };
        check(h.receive(ended_ev) == Decision::reject && dup_injected && h.state.failed() &&
              !h.state.has_pending_ended_evidence() && h.state.deferred_empty(),
              "duplicate EVIDENCE ENDED cleans up in-flight state cleanly");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        check(h.receive(drain_w) == Decision::accept && h.post(drained_wire(drain_nonce_a)),
              "reordered STOP during in-flight ENDED setup");
        bool stop_injected = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::cleanup && wire_msg == ended_ev && !stop_injected) {
                stop_injected = true;
                check(h.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::fail,
                      "reordered STOP during in-flight EVIDENCE ENDED authorize fails immediately");
            }
            return true;
        };
        check(h.receive(ended_ev) == Decision::reject && stop_injected && h.state.failed() &&
              !h.state.has_pending_ended_evidence() && h.state.deferred_empty(),
              "reordered STOP during in-flight EVIDENCE ENDED fails surface cleanly");
    }

    // 28. First-arrival reentrancy coverage for direct MANIFEST + peer terminals, local revoke override,
    // and direct STOP while drained pumping H2 ENDED in pre-prepare current().
    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto control_pin = std::string(socket) + std::string(control_path);
        bool pre_injected = false;
        bool auth_injected = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == manifest_w && !pre_injected) {
                pre_injected = true;
                check(h.receive(drain_w) == Decision::defer && h.state.revoked() &&
                      h.state.phase() == BridgePhase::stopping && !h.state.sockets_allowed(h.now) &&
                      !h.allow_socket(Action::control_socket, control_pin) &&
                      h.receive(grant_wire(1, 103'000)) == Decision::reject &&
                      h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
                      "reentrant peer DRAIN during direct MANIFEST pre-prepare current() revokes sharing while preserving MANIFEST order");
            }
        };
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::message && wire_msg == manifest_w && !auth_injected) {
                auth_injected = true;
                check(h.receive(stop_ev) == Decision::defer && h.state.has_pending_stop_evidence() &&
                      !h.state.sockets_allowed(h.now),
                      "reentrant peer STOP during direct MANIFEST authorize defers behind MANIFEST and DRAIN");
            }
            return true;
        };
        check(h.receive(manifest_w) == Decision::accept && pre_injected && auth_injected &&
              h.state.manifest_seen() && h.state.evidence() == EvidencePhase::stop &&
              h.state.drain_nonce() == drain_nonce_a && h.state.peer_drain_accepted() &&
              h.state.revoked() && !h.state.sockets_allowed(h.now) && !h.state.has_pending_stop_evidence() &&
              h.state.deferred_empty() && !h.state.failed(),
              "direct MANIFEST commits before replaying reentrant DRAIN and STOP in arrival order");
        check(h.delivered.size() >= 3 &&
              h.delivered[h.delivered.size() - 3] == manifest_w &&
              h.delivered[h.delivered.size() - 2] == drain_w &&
              h.delivered[h.delivered.size() - 1] == stop_ev,
              "first-arrival MANIFEST -> DRAIN -> STOP delivery order preserved");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, false);
        const auto manifest_w = make_evidence_wire(run, "MANIFEST", "Ag");
        const auto drain_w = drain_wire(drain_nonce_a);
        bool pre_injected = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == manifest_w && !pre_injected) {
                pre_injected = true;
                check(h.receive(drain_w) == Decision::defer && h.state.revoked(),
                      "peer DRAIN defers behind direct MANIFEST");
            }
        };
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::message && wire_msg == manifest_w) {
                h.state.revoke();
            }
            return true;
        };
        check(h.receive(manifest_w) == Decision::reject && pre_injected && !h.state.manifest_seen() &&
              h.state.peer_drain_accepted() && h.state.drain_nonce() == drain_nonce_a &&
              h.state.revoked() && !h.state.sockets_allowed(h.now) && !h.state.failed() &&
              h.state.deferred_empty(),
              "local revoke during direct MANIFEST authorize overrides pre-terminal manifest while completing deferred DRAIN");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_w = ended_wire(true);
        check(h.receive(drain_w) == Decision::accept && h.post(drained_wire(drain_nonce_a)) &&
              h.state.phase() == BridgePhase::drained, "first-arrival direct STOP while drained setup");
        bool pre_reentered = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == stop_ev && !pre_reentered) {
                pre_reentered = true;
                check(h.state.has_pending_stop_evidence() && h.receive(ended_w) == Decision::defer &&
                      h.state.phase() == BridgePhase::drained && !h.state.bridge_ended(),
                      "reentrant H2 ENDED during direct STOP pre-prepare current() defers behind STOP");
            }
        };
        check(h.receive(stop_ev) == Decision::accept && pre_reentered &&
              h.state.evidence() == EvidencePhase::stop && h.state.phase() == BridgePhase::ended &&
              h.state.bridge_ended() && !h.state.has_pending_stop_evidence() &&
              h.state.deferred_empty() && !h.state.failed(),
              "first-arrival direct STOP while drained commits before replaying H2 ENDED");
        check(h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == stop_ev &&
              h.delivered[h.delivered.size() - 1] == ended_w,
              "first-arrival direct STOP then H2 ENDED delivery order preserved");
    }
}

void idle_protocol() {
    const auto pkg = parse_manifest(manifest());
    check(pkg.has_value(), "manifest for idle protocol tests");

    const auto expect_idle = [](std::string_view run_id, std::string_view grant_text, std::string_view frame_text,
                                Time expected_grant, Time expected_frame, const char* label) {
        const std::string text = "H2 IDLE " + std::string(run_id) + " " + std::string(grant_text) + " " + std::string(frame_text);
        const auto parsed = decode_idle(text);
        check(parsed && parsed->run == run_id && parsed->run.data() == text.data() + 8 &&
              parsed->capture_grant == expected_grant && parsed->frame_id == expected_frame, label);
    };

    expect_idle(run, "1", "1", 1, 1, "minimum canonical production H2 IDLE");
    expect_idle("00000000000000000000000000000001", "7", "42", 7, 42, "distinct grant and frame order in H2 IDLE");
    expect_idle("0123456789abcdef0123456789abcdef", "9007199254740991", "9007199254740991",
                wire::maximum_wire_integer, wire::maximum_wire_integer, "maximum JS-safe integers in H2 IDLE");
    expect_idle("ffffffffffffffffffffffffffffffff", "1", "9007199254740991",
                1, wire::maximum_wire_integer, "highest hex run with mixed H2 IDLE bounds");

    const std::string valid_idle = idle_wire(1, 1);
    check(!wire::decode(valid_idle, Sender::native) && !wire::decode(valid_idle, Sender::web),
          "legacy tunnel_web::decode refuses H2 IDLE in both directions");
    check(!decode(valid_idle, Sender::native, *pkg) && !decode(valid_idle, Sender::web, *pkg),
          "production bridge decode remains disjoint from H2 IDLE");
    check(!decode_proof(valid_idle) && !decode_incoming(valid_idle, *pkg),
          "proof and incoming web-to-native decoders refuse H2 IDLE");
    const auto outgoing = decode_outgoing(valid_idle, *pkg);
    check(outgoing && outgoing->is_idle() && outgoing->kind == OutgoingKind::idle &&
          !outgoing->bridge && outgoing->idle && outgoing->idle->run == run &&
          outgoing->idle->capture_grant == 1 && outgoing->idle->frame_id == 1,
          "decode_outgoing recognizes production H2 IDLE");

    const std::string invalid_idles[] = {
        "",
        " H2 IDLE " + std::string(run) + " 1 1",
        "H2 IDLE " + std::string(run) + " 1 1 ",
        "H2 IDLE " + std::string(run) + " 1 1\n",
        "H2 IDLE " + std::string(run) + " 1 1\r",
        "H2 IDLE " + std::string(run) + " 1 1\r\n",
        "H2  IDLE " + std::string(run) + " 1 1",
        "H2 IDLE  " + std::string(run) + " 1 1",
        "H2 IDLE " + std::string(run) + "  1 1",
        "H2 IDLE " + std::string(run) + " 1  1",
        "H2\tIDLE " + std::string(run) + " 1 1",
        "H2 IDLE " + std::string(run) + "\t1 1",
        "H2\xc2\xa0IDLE " + std::string(run) + " 1 1",
        "H2 IDLE " + std::string(run) + " 1 1\x1f",
        "H2 IDLE " + std::string(run) + " 1 1\x7f",
        "H2 IDLE " + std::string(run) + " 1",
        "H2 IDLE " + std::string(run),
        "H2 IDLE " + std::string(run) + " 1 1 1",
        "H2 IDLE " + std::string(run) + " 1 1 extra",
        "H2 IDLE " + std::string(run) + " 1 " + std::string(4096, '1'),
        "H2 IDLE " + std::string(run) + " 1 " + std::string(100, '1'),
        "H2 IDLE " + std::string(run) + " 9007199254740992 1",
        "H2 IDLE " + std::string(run) + " 1 9007199254740992",
        "H2 IDLE " + std::string(run) + " 0 1",
        "H2 IDLE " + std::string(run) + " 1 0",
        "H2 IDLE " + std::string(run) + " 01 1",
        "H2 IDLE " + std::string(run) + " 1 01",
        "H2 IDLE " + std::string(run) + " +1 1",
        "H2 IDLE " + std::string(run) + " -1 1",
        "H2 IDLE " + std::string(run) + " 1.0 1",
        "H2 IDLE " + std::string(run) + " 1e1 1",
        "H2 IDLE " + std::string(run) + " 1a 1",
        "H2 IDLE 00000000000000000000000000000000 1 1",
        "H2 IDLE 1111111111111111111111111111111A 1 1",
        "H2 IDLE 1111111111111111111111111111111 1 1",
        "H2 IDLE 111111111111111111111111111111111 1 1",
        "H2 idle " + std::string(run) + " 1 1",
        "h2 IDLE " + std::string(run) + " 1 1",
        "H1 IDLE " + std::string(run) + " 1 1",
        "H3 IDLE " + std::string(run) + " 1 1",
        "H2 STOP " + std::string(run),
        "H2 FRAME " + std::string(run) + " 1 1",
    };
    for (const auto& bad : invalid_idles) {
        check(!decode_idle(bad), "malformed or non-canonical H2 IDLE rejected");
    }

    std::string trailing_nul = valid_idle;
    trailing_nul.push_back('\0');
    std::string embedded_nul = "H2 IDLE ";
    embedded_nul.append(run);
    embedded_nul.push_back('\0');
    embedded_nul.append("1 1");
    check(!decode_idle(trailing_nul) && !decode_idle(embedded_nul), "NUL in H2 IDLE rejected");

    // Incoming H2 IDLE from web fails closed as invalid host bridge data.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant before web-sent idle");
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame before web-sent idle");
        check(h.receive(valid_idle) == Decision::fail && h.state.failed(),
              "web-to-native H2 IDLE rejected as invalid bridge data");
    }
}

void idle_and_demand_correlation() {
    const auto pkg = parse_manifest(manifest());
    check(pkg.has_value(), "manifest for idle and demand correlation tests");

    // 1. Unsolicited PIXELS and IDLE rejected without committed H2 FRAME; mismatched run/grant/frame rejected.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant 1");
        check(!h.post(idle_wire(1, 1)) && h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
              "unsolicited IDLE and PIXELS rejected before committed H2 FRAME");
        check(h.buffer_closes.empty() && h.state.slot_drained() && !h.state.failed(),
              "unsolicited rejections emit no buffer_closed and do not fail surface");

        check(h.receive(frame_wire(2, 1)) == Decision::reject && !h.state.has_pending_demand(),
              "H2 FRAME with mismatched grant rejected");
        check(h.receive(frame_wire(1, 1)) == Decision::accept && h.state.has_pending_demand() &&
              h.state.pending_demand_grant() == 1 && h.state.pending_demand_frame() == 1,
              "matching H2 FRAME commits pending demand");
        check(h.receive(frame_wire(1, 2)) == Decision::reject && h.state.pending_demand_frame() == 1,
              "second crossed H2 FRAME rejected while first demand pending");
        check(!h.post(idle_wire(1, 1, other_run)) && !h.post(idle_wire(2, 1)) && !h.post(idle_wire(1, 2)),
              "mismatched run, grant, or frame H2 IDLE rejected without consuming demand");
        check(h.post_pixels(pixels_wire(1, 1, 103'000, other_run), 4) == wire::PixelPost::not_posted &&
              h.post_pixels(pixels_wire(2, 1, 103'000), 4) == wire::PixelPost::not_posted &&
              h.post_pixels(pixels_wire(1, 2, 103'000), 4) == wire::PixelPost::not_posted,
              "mismatched run, grant, or frame PIXELS rejected without consuming demand");
        check(h.state.has_pending_demand() && h.state.pending_demand_frame() == 1,
              "rejected mismatches preserve live pending demand");

        // Owner authorization for IDLE uses Action::idle; denial does not consume demand or fail surface.
        bool deny_idle_once = true;
        bool saw_idle_action = false;
        h.authorize = [&](Action action, std::string_view wire_msg) {
            if (action == Action::idle) {
                saw_idle_action = true;
                check(wire_msg == idle_wire(1, 1), "Action::idle carries exact H2 IDLE wire");
                if (deny_idle_once) {
                    deny_idle_once = false;
                    return false;
                }
            }
            return true;
        };
        check(!h.post(idle_wire(1, 1)) && saw_idle_action && h.state.has_pending_demand() && !h.state.failed(),
              "caller Action::idle denial (e.g. stricter monotonic deadline) rejects without consuming demand");

        // Accepted H2 IDLE consumes request once with no FrameSlot, RELEASED, buffer_closed, paint metadata, or input.
        check(h.post(idle_wire(1, 1)) && !h.state.has_pending_demand() && h.state.slot_drained() &&
              !h.state.buffer_open() && h.state.frame_metadata_count() == 0 && !h.state.first_paint_accepted() &&
              h.buffer_closes.empty(),
              "successful H2 IDLE consumes demand once with no slot, buffer, metadata, or paint");
        check(!h.post(idle_wire(1, 1)), "replayed H2 IDLE after consumption rejected");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted && h.buffer_closes.empty(),
              "stale PIXELS after idle rejected with no buffer_closed");
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && !h.state.first_paint_accepted(),
              "H2 PAINTED for idle frame rejected");
        check(h.receive(input_wire(1)) == Decision::reject, "H2 INPUT remains blocked after idle without genuine paint");
        check(h.receive(frame_wire(1, 1)) == Decision::reject, "replayed H2 FRAME for consumed frame id rejected");

        // Unsolicited H2 RELEASED after idle fails surface without inferring a buffer_closed id.
        check(h.receive(released_wire(1)) == Decision::fail && h.state.failed() && h.buffer_closes.empty(),
              "H2 RELEASED after idle fails without fabricating buffer_closed");
    }

    // 2. Successful H2 IDLE protects prior genuine paint, metadata, and input eligibility.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 105'000)) == Decision::accept, "grant for paint protection");
        post_and_release_frame(h, 1, 1, 105'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept && h.state.first_paint_accepted(),
              "frame 1 genuinely painted");
        post_and_release_frame(h, 1, 2, 105'000);
        check(h.state.frame_metadata_count() == 1 && h.buffer_closes.size() == 2,
              "frame 2 metadata live prior to idle");
        check(h.receive(frame_wire(1, 3)) == Decision::accept, "frame 3 demand");
        check(h.post(idle_wire(1, 3)) && !h.state.has_pending_demand() && h.state.first_paint_accepted() &&
              h.state.frame_metadata_count() == 1 && h.buffer_closes.size() == 2,
              "H2 IDLE protects prior genuine paint and prior frame metadata without adding new metadata");
        check(h.receive(make_painted_wire(1, 3, 2)) == Decision::reject,
              "H2 PAINTED for idle frame 3 rejected while prior paint stays intact");
        check(h.receive(input_wire(1)) == Decision::accept, "prior genuine paint input eligibility preserved after idle");
        check(h.receive(make_painted_wire(1, 2, 2)) == Decision::accept && h.state.frame_metadata_count() == 0,
              "prior genuine frame 2 metadata still usable after idle frame 3");
        post_and_release_frame(h, 1, 4, 105'000);
        check(h.state.frame_metadata_count() == 1 && h.buffer_closes.size() == 3,
              "subsequent real frame 4 succeeds cleanly after idle");
    }

    // 3. Grant renewal before original cutoff: TS tests 1057-77 parity (no grant rewrite, original grant only).
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.now = 100'000;
        check(h.receive(grant_wire(1, 100'500, run, 10, 500)) == Decision::accept, "grant 1 until 100500");
        h.now = 100'100;
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame 1 under grant 1");
        h.now = 100'300;
        check(h.receive(grant_wire(1, 101'800, run, 300, 1500)) == Decision::reject, "duplicate grant 1 rejected");
        check(h.receive(grant_wire(3, 101'800, run, 300, 1500)) == Decision::reject, "skipped grant 3 rejected");
        check(h.receive(grant_wire(2, 101'800, run, 5, 1500)) == Decision::reject, "elapsed regression grant rejected");
        check(h.receive(grant_wire(2, 101'800, run, 300, 1500)) == Decision::accept &&
              h.state.current_grant_sequence() == 2 && h.state.pending_demand_grant() == 1,
              "grant 2 renewal advances current grant without rewriting pending frame 1 demand");
        h.now = 100'350;
        check(!h.post(idle_wire(2, 1)), "IDLE rewritten to renewed grant 2 rejected");
        check(h.post_pixels(pixels_wire(2, 1, 101'800), 4) == wire::PixelPost::not_posted,
              "PIXELS rewritten to renewed grant 2 rejected");
        check(h.post(idle_wire(1, 1)) && !h.state.has_pending_demand(),
              "IDLE for still-live original grant 1 accepted before original cutoff");
        check(h.receive(frame_wire(1, 2)) == Decision::reject, "new H2 FRAME under stale grant 1 rejected after renewal");
        check(h.receive(frame_wire(2, 2)) == Decision::accept, "new H2 FRAME under renewed grant 2 accepted");
        check(h.post_pixels(pixels_wire(2, 2, 101'800), 4) == wire::PixelPost::posted &&
              h.receive(released_wire(2)) == Decision::accept, "PIXELS under renewed grant 2 succeeds");
    }

    // 4. Grant renewal past original wall cutoff rejects IDLE and PIXELS for original grant even while renewed grant is live.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.now = 100'000;
        check(h.receive(grant_wire(1, 100'500, run, 10, 500)) == Decision::accept, "grant 1");
        h.now = 100'100;
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame 1 under grant 1");
        h.now = 100'300;
        check(h.receive(grant_wire(2, 101'800, run, 300, 1500)) == Decision::accept, "grant 2 renewal");
        h.now = 100'500;
        check(!h.post(idle_wire(1, 1)) && !h.post(idle_wire(2, 1)),
              "IDLE rejected past original grant 1 wall cutoff despite live grant 2");
        check(h.post_pixels(pixels_wire(1, 1, 101'800), 4) == wire::PixelPost::not_posted &&
              h.post_pixels(pixels_wire(2, 1, 101'800), 4) == wire::PixelPost::not_posted,
              "PIXELS rejected past original grant 1 wall cutoff despite live grant 2");
    }

    // 5. PIXELS for original grant succeeds before original cutoff after renewal, and its paint deadline clamps to original cutoff.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.now = 100'000;
        check(h.receive(grant_wire(1, 100'500, run, 10, 500)) == Decision::accept, "grant 1");
        h.now = 100'100;
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame 1");
        h.now = 100'300;
        check(h.receive(grant_wire(2, 101'800, run, 300, 1500)) == Decision::accept, "grant 2");
        h.now = 100'350;
        check(h.post_pixels(pixels_wire(1, 1, 101'800), 4) == wire::PixelPost::posted &&
              h.receive(released_wire(1)) == Decision::accept,
              "PIXELS under still-live original grant 1 succeeds after renewal");
        h.now = 100'500;
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject && !h.state.first_paint_accepted(),
              "PAINTED past clamped original grant 1 cutoff rejected");
    }

    // 6. Expired current grant without renewal rejects IDLE, PIXELS, FRAME, and late renewal.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.now = 100'000;
        check(h.receive(grant_wire(1, 100'500, run, 10, 500)) == Decision::accept, "grant 1");
        h.now = 100'100;
        check(h.receive(frame_wire(1, 1)) == Decision::accept, "frame 1");
        h.now = 100'500;
        check(!h.post(idle_wire(1, 1)), "expired current grant rejects IDLE");
        check(h.post_pixels(pixels_wire(1, 1, 101'000), 4) == wire::PixelPost::not_posted,
              "expired current grant rejects PIXELS");
        check(h.receive(grant_wire(2, 102'000, run, 500, 1500)) == Decision::reject,
              "late grant renewal after expiry rejected");
    }

    // 7. Nested IDLE, PIXELS, FRAME, GRANT, STOP, and expiry at pre-authorize current(), authorize(), and COM boundaries.
    {
        // 7a. Expiry during pre-authorize current() blocks Action::idle completely.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.now = 100'000;
        check(h.receive(grant_wire(1, 100'500, run, 10, 500)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup pre-auth idle expiry");
        bool idle_authed = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::idle) idle_authed = true;
            return true;
        };
        check(!h.post(idle_wire(1, 1), {}, true, [&] { h.now = 100'500; }) && !idle_authed,
              "expiry during pre-authorize current() skips Action::idle");
    }
    {
        // 7b. Expiry during Action::idle fails purely local begin_outgoing_post without dispatching COM.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        h.now = 100'000;
        check(h.receive(grant_wire(1, 100'500, run, 10, 500)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup post-auth idle expiry");
        bool dispatched = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::idle) h.now = 100'500;
            return true;
        };
        check(!h.post(idle_wire(1, 1), [&] { dispatched = true; }) && !dispatched,
              "expiry during Action::idle blocks COM dispatch purely locally");
    }
    {
        // 7c. Nested IDLE inside Action::idle consumes once; outer IDLE cannot dispatch a second time.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup nested idle in authorize");
        unsigned dispatches = 0;
        bool reentered = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::idle && !reentered) {
                reentered = true;
                check(h.post(idle_wire(1, 1), [&] { ++dispatches; }), "inner nested IDLE succeeds once");
            }
            return true;
        };
        check(!h.post(idle_wire(1, 1), [&] { ++dispatches; }) && reentered && dispatches == 1,
              "outer IDLE refuses second dispatch after nested IDLE consumed demand");
    }
    {
        // 7c2. Nested PIXELS inside Action::idle consumes demand; outer IDLE cannot dispatch.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup nested pixels in Action::idle");
        bool idle_dispatched = false;
        bool nested_pixels_posted = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::idle && !nested_pixels_posted) {
                nested_pixels_posted =
                    h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted;
            }
            return true;
        };
        check(!h.post(idle_wire(1, 1), [&] { idle_dispatched = true; }) &&
              nested_pixels_posted && !idle_dispatched && h.state.buffer_open(),
              "nested PIXELS inside Action::idle consumes demand and prevents outer IDLE dispatch");
        check(h.receive(released_wire(1)) == Decision::accept && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::released_and_closed,
              "nested PIXELS buffer still releases and closes cleanly");
    }
    {
        // 7c3. Peer DRAIN during pre-authorize current() of post(H2 IDLE) revokes before Action::idle runs.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup peer DRAIN during pre-auth current()");
        bool idle_authed = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::idle) idle_authed = true;
            return true;
        };
        check(!h.post(idle_wire(1, 1), {}, true, [&] {
            check(h.receive(drain_wire(drain_nonce_a)) == Decision::accept, "peer DRAIN accepted in pre-auth current()");
        }) && !idle_authed && h.state.revoked() && h.state.drain_nonce() == drain_nonce_a,
              "peer DRAIN during pre-authorize current() revokes and skips Action::idle");
    }
    {
        // 7d. Nested IDLE, PIXELS, FRAME, GRANT, and STOP inside PostWebMessageAsString(H2 IDLE) COM boundary.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup COM boundary exclusion during IDLE");
        bool nested_checked = false;
        check(h.post(idle_wire(1, 1), [&] {
            nested_checked = true;
            check(!h.state.has_pending_demand(), "demand already consumed before IDLE COM dispatch");
            check(!h.post(idle_wire(1, 1)), "reentrant IDLE blocked by posting_ during IDLE COM");
            check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
                  "reentrant PIXELS blocked by posting_ during IDLE COM");
            check(h.receive(frame_wire(1, 2)) == Decision::reject,
                  "crossed H2 FRAME blocked during IDLE COM post");
            check(h.receive(grant_wire(2, 105'000, run, 20, 3000)) == Decision::accept &&
                  h.state.current_grant_sequence() == 2,
                  "H2 GRANT renewal preserved cleanly during IDLE COM post");
        }, true), "IDLE COM post succeeds while preserving grant renewal");
        check(nested_checked && !h.state.failed() && h.state.current_grant_sequence() == 2 &&
              h.receive(frame_wire(2, 2)) == Decision::accept,
              "post-IDLE state accepts next H2 FRAME under preserved grant 2");
    }
    {
        // 7e. Reentrant IDLE blocked during pixel_posting_ (both authorize and PostSharedBufferToScript).
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup pixel_posting_ exclusion for IDLE");
        bool auth_blocked = false;
        bool post_blocked = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::pixels) {
                auth_blocked = !h.post(idle_wire(1, 1));
            }
            return true;
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            post_blocked = !h.post(idle_wire(1, 1));
            check(h.receive(frame_wire(1, 2)) == Decision::reject, "crossed H2 FRAME blocked during pixel post");
        }) == wire::PixelPost::posted, "pixel post succeeds while excluding IDLE");
        check(auth_blocked && post_blocked && !h.state.has_pending_demand(),
              "IDLE excluded during both pixel authorize and pixel COM dispatch");
        check(h.receive(frame_wire(1, 2)) == Decision::reject, "crossed H2 FRAME blocked while buffer open");
        check(h.receive(released_wire(1)) == Decision::accept && h.receive(frame_wire(1, 2)) == Decision::accept,
              "H2 FRAME 2 accepted once frame 1 buffer released and closed");
    }
    {
        // 7f. Reentrant local Stop during Action::idle and during IDLE COM dispatch always wins.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup Stop in Action::idle");
        bool dispatched = false;
        h.authorize = [&](Action action, std::string_view) {
            if (action == Action::idle) {
                check(h.post(stop_wire()), "nested Stop inside Action::idle posts immediately");
            }
            return true;
        };
        check(!h.post(idle_wire(1, 1), [&] { dispatched = true; }) && !dispatched &&
              h.state.revoked() && h.state.stop_written(),
              "Stop inside Action::idle prevents IDLE dispatch and wins");
    }
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup Stop in IDLE COM");
        bool stop_busy = false;
        check(!h.post(idle_wire(1, 1), [&] {
            stop_busy = !h.post(stop_wire());
            check(h.state.revoked() && h.state.phase() == BridgePhase::stopping && !h.state.stop_written(),
                  "reentrant Stop during IDLE COM revokes immediately while busy");
        }, true), "IDLE post returns false after reentrant Stop");
        check(stop_busy && h.state.revoked() && !h.state.failed() && h.post(stop_wire()) && h.state.stop_written(),
              "local Stop posts cleanly once IDLE COM returns");
    }
    {
        // 7g. Unknown IDLE send (!com_ok) fails surface, never retries or revives demand, and discards deferred terminals.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup unknown IDLE send");
        check(!h.post(idle_wire(1, 1), [&] {
            check(h.receive(drain_wire(drain_nonce_a)) == Decision::defer, "DRAIN deferred before IDLE COM failure");
        }, false), "failed IDLE COM send returns false");
        check(h.state.failed() && h.state.uncertain_post() && !h.state.has_pending_demand() && h.state.deferred_empty(),
              "unknown IDLE send fails surface, never revives demand, and drops deferred terminals");
        check(!h.post(idle_wire(1, 1)) && h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
              "unknown IDLE send never retries");
    }

    // 8. Peer terminals during post(H2 IDLE) maintain first-arrival revocation and preserve exact replay order.
    {
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(make_painted_wire(1, 1, 1)) == Decision::accept && h.state.first_paint_accepted(),
              "painted before idle terminal");
        check(h.receive(frame_wire(1, 2)) == Decision::accept, "frame 2 demand");
        const auto drain_w = drain_wire(drain_nonce_a);
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto ended_ev = make_evidence_wire(run, "ENDED", "AAAA");
        const auto ended_w = ended_wire(true);
        const auto control_pin = std::string(socket) + std::string(control_path);
        bool drain_blocked_drained = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == drain_w) {
                drain_blocked_drained = !h.post(drained_wire(drain_nonce_a));
                check(drain_blocked_drained && h.state.has_pending_stop_evidence(),
                      "replayed DRAIN during IDLE still blocks DRAINED while STOP evidence queued");
            }
        };
        check(!h.post(idle_wire(1, 2), [&] {
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred during IDLE COM");
            check(h.state.revoked() && h.state.phase() == BridgePhase::stopping &&
                  !h.state.first_paint_accepted() && !h.state.sockets_allowed(h.now) &&
                  !h.allow_socket(Action::control_socket, control_pin) &&
                  h.receive(input_wire(1)) == Decision::reject &&
                  h.receive(grant_wire(2, 105'000, run, 20, 3000)) == Decision::reject,
                  "first-arrival DRAIN during IDLE immediately revokes sharing, paint, sockets, input, and grants");
            check(h.receive(stop_ev) == Decision::defer, "STOP evidence deferred behind DRAIN during IDLE COM");
        }, true), "IDLE returns false after peer terminal during COM");
        check(drain_blocked_drained && !h.state.failed() && h.state.drain_nonce() == drain_nonce_a &&
              h.state.peer_drain_accepted() && h.state.evidence() == EvidencePhase::stop &&
              h.state.deferred_empty() && h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == drain_w &&
              h.delivered[h.delivered.size() - 1] == stop_ev,
              "DRAIN then STOP replayed in arrival order after IDLE COM");
        check(h.post(drained_wire(drain_nonce_a), [&] {
            check(h.receive(ended_ev) == Decision::defer && h.receive(ended_w) == Decision::defer,
                  "ENDED proof and H2 ENDED deferred during DRAINED");
        }, true) && h.state.phase() == BridgePhase::ended && !h.state.stop_evidence_lost(),
              "shutdown completes cleanly after IDLE + peer DRAIN + STOP");
    }
    {
        // Reverse order: STOP evidence then DRAIN during post(H2 IDLE) preserves STOP -> DRAIN order.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup STOP then DRAIN during IDLE");
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        const auto drain_w = drain_wire(drain_nonce_a);
        check(!h.post(idle_wire(1, 1), [&] {
            check(h.receive(stop_ev) == Decision::defer && h.state.revoked(), "STOP deferred and revoked first");
            check(h.receive(drain_w) == Decision::defer, "DRAIN deferred second");
        }, true), "IDLE suppressed by STOP + DRAIN");
        check(!h.state.failed() && h.state.evidence() == EvidencePhase::stop && h.state.drain_nonce() == drain_nonce_a &&
              h.delivered.size() >= 2 &&
              h.delivered[h.delivered.size() - 2] == stop_ev &&
              h.delivered[h.delivered.size() - 1] == drain_w,
              "STOP then DRAIN delivery order preserved after IDLE");
    }
    {
        // Non-fresh DRAIN during post(H2 IDLE) fails surface; duplicate DRAIN / reordered STOP-after-ENDED fail surface.
        ProofHarness h1(*pkg);
        bring_to_active(h1, true);
        check(h1.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h1.receive(frame_wire(1, 1)) == Decision::accept, "setup non-fresh DRAIN during IDLE");
        check(!h1.post(idle_wire(1, 1), [&] {
            check(h1.receive(drain_wire(run)) == Decision::fail && h1.state.failed(),
                  "non-fresh DRAIN during IDLE fails immediately");
        }, true) && h1.state.failed(), "IDLE fails after non-fresh DRAIN");

        ProofHarness h2(*pkg);
        bring_to_active(h2, true);
        check(h2.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h2.receive(frame_wire(1, 1)) == Decision::accept, "setup reordered STOP after ENDED during IDLE");
        check(!h2.post(idle_wire(1, 1), [&] {
            check(h2.receive(make_evidence_wire(run, "ENDED", "AAAA")) == Decision::defer, "ENDED deferred");
            check(h2.receive(make_evidence_wire(run, "STOP", "AAE")) == Decision::fail, "STOP after ENDED fails");
        }, true) && h2.state.failed() && h2.state.deferred_empty(),
              "reordered STOP after ENDED during IDLE fails cleanly");
    }
    {
        // Queued terminal (e.g., direct STOP in-flight) blocks IDLE and FRAME.
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup queued terminal blocking IDLE");
        const auto stop_ev = make_evidence_wire(run, "STOP", "AAE");
        bool probed = false;
        h.on_pre_prepare_current = [&](std::string_view wire_msg, bool from_replay) {
            if (!from_replay && wire_msg == stop_ev && !probed) {
                probed = true;
                check(!h.post(idle_wire(1, 1)) && h.receive(frame_wire(1, 2)) == Decision::reject,
                      "in-flight direct STOP immediately blocks IDLE and FRAME before current()");
            }
        };
        check(h.receive(stop_ev) == Decision::accept && probed, "direct STOP completes after blocking IDLE");
    }
}

void borrowed_viewport() {
    // 1. Pure-fake BorrowedViewportSnapshot parity checks (including foreign process/thread, duplicate, reparented, intersection).
    const auto make_valid_snapshot = [] {
        BorrowedViewportSnapshot s{};
        s.panel_valid = true;
        s.viewport_valid = true;
        s.distinct_handles = true;
        s.panel_local = true;
        s.viewport_local = true;
        s.parent_matches = true;
        s.ancestor_matches = true;
        s.class_is_static = true;
        s.control_id_matches = true;
        s.dlg_item_matches = true;
        s.matching_id_children = 1;
        s.panel_clips_children = true;
        s.panel_rtl = false;
        s.viewport_style_valid = true;
        s.rects_valid = true;
        s.panel_client = {0, 0, 640, 360};
        s.panel_client_screen = {500, 200, 1140, 560};
        s.viewport_screen = {500 + viewport_left, 200, 499, 200 + viewport_height};
        s.viewport_client = {0, 0, viewport_width, viewport_height};
        return s;
    };
    check(valid_borrowed_viewport(make_valid_snapshot()), "valid borrowed viewport snapshot accepted");

    { auto s = make_valid_snapshot(); s.panel_valid = false; check(!valid_borrowed_viewport(s), "invalid panel rejected"); }
    { auto s = make_valid_snapshot(); s.viewport_valid = false; check(!valid_borrowed_viewport(s), "invalid viewport rejected"); }
    { auto s = make_valid_snapshot(); s.distinct_handles = false; check(!valid_borrowed_viewport(s), "panel == viewport rejected"); }
    { auto s = make_valid_snapshot(); s.panel_local = false; check(!valid_borrowed_viewport(s), "foreign process/thread panel rejected"); }
    { auto s = make_valid_snapshot(); s.viewport_local = false; check(!valid_borrowed_viewport(s), "foreign process/thread viewport rejected"); }
    { auto s = make_valid_snapshot(); s.parent_matches = false; check(!valid_borrowed_viewport(s), "reparented GetParent mismatch rejected"); }
    { auto s = make_valid_snapshot(); s.ancestor_matches = false; check(!valid_borrowed_viewport(s), "reparented GetAncestor mismatch rejected"); }
    { auto s = make_valid_snapshot(); s.class_is_static = false; check(!valid_borrowed_viewport(s), "non-STATIC class rejected"); }
    { auto s = make_valid_snapshot(); s.control_id_matches = false; check(!valid_borrowed_viewport(s), "wrong control ID rejected"); }
    { auto s = make_valid_snapshot(); s.dlg_item_matches = false; check(!valid_borrowed_viewport(s), "GetDlgItem mismatch rejected"); }
    { auto s = make_valid_snapshot(); s.matching_id_children = 0; check(!valid_borrowed_viewport(s), "missing ID 105 child rejected"); }
    { auto s = make_valid_snapshot(); s.matching_id_children = 2; check(!valid_borrowed_viewport(s), "duplicate ID 105 child rejected"); }
    { auto s = make_valid_snapshot(); s.panel_clips_children = false; check(!valid_borrowed_viewport(s), "unclipped panel rejected"); }
    { auto s = make_valid_snapshot(); s.panel_rtl = true; check(!valid_borrowed_viewport(s), "RTL panel rejected"); }
    { auto s = make_valid_snapshot(); s.viewport_style_valid = false; check(!valid_borrowed_viewport(s), "invalid viewport style rejected"); }
    { auto s = make_valid_snapshot(); s.rects_valid = false; check(!valid_borrowed_viewport(s), "unreadable rects rejected"); }
    { auto s = make_valid_snapshot(); s.panel_client.right = 0; check(!valid_borrowed_viewport(s), "zero-width panel client rejected"); }
    { auto s = make_valid_snapshot(); s.panel_client.bottom = 0; check(!valid_borrowed_viewport(s), "zero-height panel client rejected"); }
    { auto s = make_valid_snapshot(); s.viewport_client.right = 319; check(!valid_borrowed_viewport(s), "wrong viewport client width rejected"); }
    { auto s = make_valid_snapshot(); s.viewport_client.bottom = 179; check(!valid_borrowed_viewport(s), "wrong viewport client height rejected"); }
    {
        auto s = make_valid_snapshot();
        s.viewport_screen.left += 1;
        s.viewport_screen.right += 1;
        check(!valid_borrowed_viewport(s), "viewport touching panel edge (-320, 0) rejected");
    }
    {
        auto s = make_valid_snapshot();
        s.viewport_screen = {500, 200, 820, 380};
        check(!valid_borrowed_viewport(s), "viewport intersecting panel client rect rejected");
    }

    // 2. Real Win32 HWND validation via inspect_borrowed_viewport (hidden panel, no visible UI).
    const HINSTANCE module = GetModuleHandleW(nullptr);
    const DWORD owner_thread = GetCurrentThreadId();
    const auto make_panel = [&](DWORD style = WS_POPUP | WS_CLIPCHILDREN) {
        return CreateWindowExW(0, L"STATIC", L"", style, 600, 200, 640, 360, nullptr, nullptr, module, nullptr);
    };
    const auto make_vp = [&](HWND parent, int control_id = viewport_control_id, const wchar_t* cls = L"STATIC",
                             DWORD style = WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                             int x = viewport_left, int y = 0, int w = viewport_width, int h = viewport_height) {
        return CreateWindowExW(WS_EX_NOPARENTNOTIFY, cls, L"", style, x, y, w, h, parent,
                               reinterpret_cast<HMENU>(static_cast<INT_PTR>(control_id)), module, nullptr);
    };

    HWND panel = make_panel();
    HWND other_panel = make_panel();
    check(panel != nullptr && other_panel != nullptr, "hidden Win32 test panels created");
    HWND vp = make_vp(panel);
    check(vp != nullptr, "borrowed STATIC 105 child created");

    check(inspect_borrowed_viewport(panel, vp, owner_thread), "valid real Win32 borrowed viewport accepted");
    check(!inspect_borrowed_viewport(nullptr, vp, owner_thread) &&
          !inspect_borrowed_viewport(panel, nullptr, owner_thread) &&
          !inspect_borrowed_viewport(panel, panel, owner_thread),
          "null and self handles rejected");
    check(!inspect_borrowed_viewport(panel, vp, owner_thread + 1), "wrong owning STA thread rejected");

    // Duplicate ID 105 child (added after borrowed viewport in Z-order AND moved before it).
    HWND dup_vp = make_vp(panel, viewport_control_id);
    check(dup_vp != nullptr, "duplicate ID 105 child created");
    check(!inspect_borrowed_viewport(panel, vp, owner_thread),
          "duplicate ID 105 child rejected even when GetDlgItem returns borrowed viewport");
    SetWindowPos(dup_vp, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    check(!inspect_borrowed_viewport(panel, vp, owner_thread),
          "duplicate ID 105 child ahead in Z-order rejected");
    DestroyWindow(dup_vp);
    check(inspect_borrowed_viewport(panel, vp, owner_thread), "viewport valid again once duplicate removed");

    // Wrong class (BUTTON with ID 105) and wrong control ID (104).
    HWND wrong_class = make_vp(other_panel, viewport_control_id, L"BUTTON");
    check(wrong_class != nullptr && !inspect_borrowed_viewport(other_panel, wrong_class, owner_thread),
          "non-STATIC class with ID 105 rejected");
    DestroyWindow(wrong_class);

    HWND wrong_id = make_vp(other_panel, 104);
    check(wrong_id != nullptr && !inspect_borrowed_viewport(other_panel, wrong_id, owner_thread),
          "STATIC child with wrong ID 104 rejected");
    DestroyWindow(wrong_id);

    // Reparenting viewport to another panel fails immediately and never destroys borrowed child.
    SetParent(vp, other_panel);
    check(!inspect_borrowed_viewport(panel, vp, owner_thread), "reparented viewport rejected for original panel");
    check(inspect_borrowed_viewport(other_panel, vp, owner_thread), "reparented viewport matches new parent");
    SetParent(vp, panel);
    check(inspect_borrowed_viewport(panel, vp, owner_thread), "restored parent valid again");

    // Hidden viewport, missing WS_CLIPCHILDREN / WS_CLIPSIBLINGS, unclipped panel, and intersecting geometry rejected.
    ShowWindow(vp, SW_HIDE);
    check(!inspect_borrowed_viewport(panel, vp, owner_thread), "hidden borrowed viewport rejected");
    ShowWindow(vp, SW_SHOWNA);
    check(inspect_borrowed_viewport(panel, vp, owner_thread), "shown borrowed viewport valid again");

    MoveWindow(vp, 0, 0, viewport_width, viewport_height, FALSE);
    check(!inspect_borrowed_viewport(panel, vp, owner_thread), "intersecting viewport at (0,0) rejected");
    MoveWindow(vp, viewport_left, 0, viewport_width, viewport_height, FALSE);
    check(inspect_borrowed_viewport(panel, vp, owner_thread), "restored (-321,0) 320x180 geometry valid");

    const LONG_PTR panel_orig_style = GetWindowLongPtrW(panel, GWL_STYLE);
    SetWindowLongPtrW(panel, GWL_STYLE, panel_orig_style & ~static_cast<LONG_PTR>(WS_CLIPCHILDREN));
    check(!inspect_borrowed_viewport(panel, vp, owner_thread), "panel without WS_CLIPCHILDREN rejected");
    SetWindowLongPtrW(panel, GWL_STYLE, panel_orig_style);
    check(inspect_borrowed_viewport(panel, vp, owner_thread), "panel with WS_CLIPCHILDREN restored");

    const LONG_PTR vp_orig_style = GetWindowLongPtrW(vp, GWL_STYLE);
    SetWindowLongPtrW(vp, GWL_STYLE, vp_orig_style & ~static_cast<LONG_PTR>(WS_CLIPCHILDREN));
    check(!inspect_borrowed_viewport(panel, vp, owner_thread), "viewport without WS_CLIPCHILDREN rejected");
    SetWindowLongPtrW(vp, GWL_STYLE, vp_orig_style & ~static_cast<LONG_PTR>(WS_CLIPSIBLINGS));
    check(!inspect_borrowed_viewport(panel, vp, owner_thread), "viewport without WS_CLIPSIBLINGS rejected");
    SetWindowLongPtrW(vp, GWL_STYLE, vp_orig_style);
    check(inspect_borrowed_viewport(panel, vp, owner_thread), "viewport styles restored");

    // Foreign-thread Win32 panel/viewport rejected.
    std::atomic<HWND> foreign_panel{nullptr};
    std::atomic<HWND> foreign_vp{nullptr};
    std::atomic<bool> ready_flag{false};
    std::atomic<bool> release_flag{false};
    std::thread foreign_worker([&] {
        HWND fp = make_panel();
        HWND fv = fp ? make_vp(fp) : nullptr;
        foreign_panel.store(fp, std::memory_order_release);
        foreign_vp.store(fv, std::memory_order_release);
        ready_flag.store(true, std::memory_order_release);
        while (!release_flag.load(std::memory_order_acquire)) {
            Sleep(1);
        }
        if (fv) DestroyWindow(fv);
        if (fp) DestroyWindow(fp);
    });
    while (!ready_flag.load(std::memory_order_acquire)) {
        Sleep(1);
    }
    const HWND fp = foreign_panel.load(std::memory_order_acquire);
    const HWND fv = foreign_vp.load(std::memory_order_acquire);
    check(fp != nullptr && fv != nullptr && !inspect_borrowed_viewport(fp, fv, owner_thread),
          "foreign-thread panel and viewport rejected on owning STA");
    release_flag.store(true, std::memory_order_release);
    foreign_worker.join();

    // Mid-session viewport invalidation blocks open()/current() and borrowed child is never destroyed on fail/close.
    {
        const auto pkg = parse_manifest(manifest());
        check(pkg.has_value(), "manifest for viewport mid-session test");
        ProofHarness h(*pkg);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "active session on borrowed viewport");
        h.viewport_ok = false;
        check(!h.open() && !h.post(idle_wire(1, 1)) &&
              h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::not_posted,
              "reparented or invalid viewport immediately blocks outbound posts");
        h.close();
        check(IsWindow(vp) != FALSE && GetParent(vp) == panel && GetDlgItem(panel, viewport_control_id) == vp,
              "surface close never destroys borrowed panel-owned viewport child");
    }

    DestroyWindow(vp);
    DestroyWindow(panel);
    DestroyWindow(other_panel);
}

void buffer_close_accounting() {
    const auto pkg = parse_manifest(manifest());
    check(pkg.has_value(), "manifest for buffer close accounting tests");

    // 1. Delayed RELEASED + Close success: RELEASED delivered FIRST, then buffer_closed emitted ONCE as released_and_closed.
    {
        ProofHarness h(*pkg, 7);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup delayed release success");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "posted frame 1");
        check(h.buffer_closes.empty(), "no buffer_closed before RELEASED");
        bool checked_in_released_msg = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == released_wire(1)) {
                checked_in_released_msg = true;
                check(h.buffer_closes.empty() && h.state.buffer_open() && !h.state.slot_drained(),
                      "authenticated RELEASED delivered before Close + complete_buffer_close + buffer_closed");
                check(h.receive(make_painted_wire(1, 1, 1)) == Decision::reject,
                      "PAINTED rejected until buffer Close + complete_buffer_close complete");
            }
        };
        check(h.receive(released_wire(1), true) == Decision::accept && checked_in_released_msg,
              "delayed RELEASED accepted");
        check(h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 7 && h.buffer_closes[0].page.completed &&
              h.buffer_closes[0].run == run && h.buffer_closes[0].capture_grant == 1 &&
              h.buffer_closes[0].frame_id == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::released_and_closed,
              "delayed RELEASED + Close success emits exact released_and_closed once");
        check(h.events.size() >= 2 &&
              h.events[h.events.size() - 2] == ("msg:" + released_wire(1)) &&
              h.events[h.events.size() - 1] == "close:released:1:1",
              "event order proves RELEASED delivered strictly before buffer_closed");
        // Closing surface afterwards with no open buffer emits nothing (no id inferred from most recent frame).
        h.close();
        check(h.buffer_closes.size() == 1, "shutdown after already-closed buffer emits no second buffer_closed");
    }

    // 2. Delayed RELEASED + Close failure: RELEASED delivered first, fails surface, emits failed_or_uncertain once.
    {
        ProofHarness h(*pkg, 8);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup delayed release close failure");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "posted frame 1");
        check(h.receive(released_wire(1), false) == Decision::fail && h.state.failed(),
              "failed Close on delayed RELEASED fails surface");
        check(h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 8 && h.buffer_closes[0].run == run &&
              h.buffer_closes[0].capture_grant == 1 && h.buffer_closes[0].frame_id == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "failed Close never claims released_and_closed and emits failed_or_uncertain once");
        check(h.events.size() >= 2 &&
              h.events[h.events.size() - 2] == ("msg:" + released_wire(1)) &&
              h.events[h.events.size() - 1] == "close:uncertain:1:1",
              "failed Close still delivered RELEASED before failed_or_uncertain");
        h.close();
        check(h.buffer_closes.size() == 1, "close after failed Close does not duplicate buffer_closed");
    }

    // 3. Synchronous RELEASED during PostSharedBufferToScript + Close success / failure.
    {
        ProofHarness h(*pkg, 9);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup sync release success");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept, "synchronous RELEASED delivered during post");
            check(h.buffer_closes.empty(), "buffer_closed held until PostSharedBufferToScript returns");
        }, true, true) == wire::PixelPost::posted, "sync release post succeeds");
        check(h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 9 && h.buffer_closes[0].capture_grant == 1 &&
              h.buffer_closes[0].frame_id == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::released_and_closed,
              "synchronous RELEASED emits released_and_closed once after post returns");
        check(h.events.size() >= 2 &&
              h.events[h.events.size() - 2] == ("msg:" + released_wire(1)) &&
              h.events[h.events.size() - 1] == "close:released:1:1",
              "sync RELEASED order: message before close");
    }
    {
        ProofHarness h(*pkg, 10);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup sync release close failure");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept && h.buffer_closes.empty(),
                  "sync RELEASED delivered without premature close");
        }, true, false) == wire::PixelPost::posted, "post returned S_OK before Close failed");
        check(h.state.failed() && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 10 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "sync RELEASED + failed Close fails surface and emits failed_or_uncertain once");
    }

    // 4. Duplicate RELEASED (after close, reentrant during delayed RELEASED, and reentrant during sync RELEASED).
    {
        ProofHarness h(*pkg, 11);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::released_and_closed, "frame 1 closed");
        check(h.receive(released_wire(1)) == Decision::fail && h.state.failed() && h.buffer_closes.size() == 1,
              "duplicate RELEASED after close fails without fabricating second buffer_closed");
    }
    {
        ProofHarness h(*pkg, 12);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup reentrant dup RELEASED (delayed)");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "frame 1 posted");
        bool dup_fired = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == released_wire(1) && !dup_fired) {
                dup_fired = true;
                check(h.receive(released_wire(1)) == Decision::fail, "reentrant duplicate RELEASED fails immediately");
            }
        };
        check(h.receive(released_wire(1)) == Decision::accept && dup_fired && h.state.failed(),
              "outer delayed RELEASED finishes after reentrant dup failed surface");
        check(h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "reentrant duplicate RELEASED during delayed delivery emits failed_or_uncertain once, never released_and_closed");
    }
    {
        ProofHarness h(*pkg, 13);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup reentrant dup RELEASED (sync)");
        bool dup_fired = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == released_wire(1) && !dup_fired) {
                dup_fired = true;
                check(h.receive(released_wire(1)) == Decision::fail, "reentrant dup RELEASED during sync post fails");
                check(h.buffer_closes.empty(), "close still deferred until PostSharedBufferToScript returns");
            }
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept, "sync RELEASED delivered");
        }, true, true) == wire::PixelPost::posted, "sync post returned");
        check(dup_fired && h.state.failed() && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "reentrant duplicate RELEASED during sync post emits failed_or_uncertain once after return");
    }

    // 5. Reentrant Stop during synchronous RELEASED and during delayed RELEASED closes buffer cleanly and drains.
    {
        ProofHarness h(*pkg, 14);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup reentrant Stop in sync RELEASED");
        bool stop_attempted = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == released_wire(1)) {
                stop_attempted = true;
                check(!h.post(stop_wire()) && h.state.revoked(), "Stop inside sync RELEASED revokes while busy");
            }
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept && h.buffer_closes.empty(),
                  "sync RELEASED delivered during post");
        }, true, true) == wire::PixelPost::posted, "sync post with reentrant Stop completes");
        check(stop_attempted && h.state.revoked() && !h.state.failed() && h.state.slot_drained() &&
              h.state.frame_metadata_count() == 0 && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::released_and_closed,
              "sync RELEASED + reentrant Stop emits released_and_closed without recording paint metadata");
        check(h.post(stop_wire()) && h.receive(drain_wire(drain_nonce_a)) == Decision::accept &&
              h.post(drained_wire(drain_nonce_a)) && h.receive(ended_wire(true)) == Decision::accept,
              "shutdown completes cleanly after sync RELEASED + reentrant Stop");
    }
    {
        ProofHarness h(*pkg, 15);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup reentrant Stop in delayed RELEASED");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "frame 1 posted");
        bool stop_posted = false;
        bool drained_blocked_before_close = false;
        h.on_message = [&](std::string_view msg) {
            if (msg == released_wire(1)) {
                stop_posted = h.post(stop_wire(), [&] {
                    check(h.receive(drain_wire(drain_nonce_a)) == Decision::defer, "DRAIN deferred during Stop");
                }, true);
                drained_blocked_before_close = !h.post(drained_wire(drain_nonce_a));
            }
        };
        check(h.receive(released_wire(1)) == Decision::accept && stop_posted && drained_blocked_before_close,
              "delayed RELEASED blocks DRAINED until Close completes");
        check(!h.state.failed() && h.state.slot_drained() && h.state.frame_metadata_count() == 0 &&
              h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::released_and_closed,
              "delayed RELEASED + reentrant Stop emits released_and_closed and drains slot");
        check(h.post(drained_wire(drain_nonce_a)) && h.receive(ended_wire(true)) == Decision::accept,
              "DRAINED succeeds after delayed RELEASED buffer close");
    }

    // 6. Browser exit / forced close during PostSharedBufferToScript (with and without sync RELEASED) and delayed RELEASED.
    {
        ProofHarness h(*pkg, 16);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup forced close during sync RELEASED");
        h.on_message = [&](std::string_view msg) {
            if (msg == released_wire(1)) {
                h.close();
                check(h.buffer_closes.empty(), "forced close during sync RELEASED waits for post return");
            }
        };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept, "sync RELEASED delivered");
        }, true, true) == wire::PixelPost::posted, "post returned after forced close");
        check(h.closing && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 16 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "forced close during sync RELEASED never claims released_and_closed");
    }
    {
        ProofHarness h(*pkg, 17);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup browser exit during post without RELEASED");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            h.fail_surface("WebView2 browser process exited");
            check(h.buffer_closes.empty(), "browser exit during post waits for post return");
        }, true, true) == wire::PixelPost::posted, "post returned after browser exit");
        check(h.state.failed() && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 17 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "browser exit during post emits failed_or_uncertain once after return");
    }
    {
        ProofHarness h(*pkg, 18);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup forced close during delayed RELEASED");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "frame 1 posted");
        h.on_message = [&](std::string_view msg) {
            if (msg == released_wire(1)) h.close();
        };
        check(h.receive(released_wire(1)) == Decision::accept && h.closing && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "forced close during delayed RELEASED emits failed_or_uncertain once, never released_and_closed");
    }

    // 7. New generation isolation: generation 1 shutting down vs generation 2 running independently.
    {
        ProofHarness gen1(*pkg, 101);
        ProofHarness gen2(*pkg, 102);
        bring_to_active(gen1, true);
        bring_to_active(gen2, true);
        check(gen1.receive(grant_wire(1, 103'000)) == Decision::accept &&
              gen1.receive(frame_wire(1, 1)) == Decision::accept &&
              gen1.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted,
              "gen 1 opens buffer for frame 1");
        check(gen2.receive(grant_wire(1, 103'000)) == Decision::accept &&
              gen2.receive(frame_wire(1, 1)) == Decision::accept &&
              gen2.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted,
              "gen 2 opens buffer for frame 1");
        gen1.close();
        check(gen1.buffer_closes.size() == 1 && gen1.buffer_closes[0].page.generation == 101 &&
              gen1.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain &&
              gen2.buffer_closes.empty(),
              "gen 1 shutdown emits failed_or_uncertain tagged with generation 101");
        check(gen2.receive(released_wire(1)) == Decision::accept &&
              gen2.buffer_closes.size() == 1 && gen2.buffer_closes[0].page.generation == 102 &&
              gen2.buffer_closes[0].disposition == BufferCloseDisposition::released_and_closed,
              "gen 2 buffer closes independently tagged with generation 102");
    }

    // 8. Aborted allocation and unposted aborts distinguish no buffer/actually closed from uncertain.
    {
        ProofHarness h(*pkg, 20);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup aborted allocation (no buffer / closed)");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, {}, true, true, {}, false, true) == wire::PixelPost::not_posted,
              "aborted allocation returns not_posted");
        check(h.state.failed() && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 20 && h.buffer_closes[0].capture_grant == 1 &&
              h.buffer_closes[0].frame_id == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::unissued_discarded,
              "aborted allocation with no buffer/closed emits unissued_discarded once");
    }
    {
        ProofHarness h(*pkg, 21);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup aborted allocation with failed Close");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, {}, true, true, {}, false, false) == wire::PixelPost::not_posted,
              "aborted allocation with failed Close returns not_posted");
        check(h.state.failed() && !h.state.slot_drained() && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "aborted allocation with failed Close emits failed_or_uncertain and leaves slot uncertain");
    }
    {
        ProofHarness h(*pkg, 22);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup owner-denied unposted abort");
        h.authorize = [](Action action, std::string_view) { return action != Action::pixels; };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, {}, true, true, {}, true, true) == wire::PixelPost::not_posted,
              "denied pixel post aborts cleanly");
        check(!h.state.failed() && h.state.slot_drained() && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::unissued_discarded,
              "unposted abort with Close success emits unissued_discarded without failing surface");
    }
    {
        ProofHarness h(*pkg, 23);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup owner-denied unposted abort with failed Close");
        h.authorize = [](Action action, std::string_view) { return action != Action::pixels; };
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, {}, true, true, {}, true, false) == wire::PixelPost::not_posted,
              "denied pixel post with failed unposted Close returns not_posted");
        check(h.state.failed() && !h.state.slot_drained() && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "unposted abort with failed Close emits failed_or_uncertain and fails surface");
    }

    // 9. Unknown post (with and without sync RELEASED, and Surface::State fail-on-unknown parity).
    {
        ProofHarness h(*pkg, 24);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup unknown post without sync RELEASED");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, {}, false, true, {}, true, true, true) == wire::PixelPost::unknown,
              "unknown post returns unknown");
        check(h.state.failed() && h.closing && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].page.generation == 24 && h.buffer_closes[0].capture_grant == 1 &&
              h.buffer_closes[0].frame_id == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "unknown post emits failed_or_uncertain once");
        h.close();
        check(h.buffer_closes.size() == 1, "subsequent close after unknown post never duplicates buffer_closed");
    }
    {
        ProofHarness h(*pkg, 25);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup unknown post with sync RELEASED");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4, [&] {
            check(h.receive(released_wire(1)) == Decision::accept && h.buffer_closes.empty(),
                  "sync RELEASED arrives before failing post returns");
        }, false, true, {}, true, true, true) == wire::PixelPost::unknown, "unknown post with sync RELEASED returns unknown");
        check(h.state.failed() && h.closing && h.buffer_closes.size() == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "unknown post with sync RELEASED never claims released_and_closed and emits failed_or_uncertain once");
    }

    // 10. Shutdown with open buffer vs no open buffer (pending FRAME demand or post-IDLE never fabricates buffer_closed).
    {
        ProofHarness h(*pkg, 26);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept, "setup shutdown with open buffer");
        check(h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted, "frame 1 open");
        h.close();
        check(h.buffer_closes.size() == 1 && h.buffer_closes[0].page.generation == 26 &&
              h.buffer_closes[0].run == run && h.buffer_closes[0].capture_grant == 1 &&
              h.buffer_closes[0].frame_id == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "shutdown with open buffer emits failed_or_uncertain once with exact id");
        h.close();
        check(h.buffer_closes.size() == 1, "idempotent close never duplicates buffer_closed");
    }
    {
        ProofHarness h(*pkg, 27);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept, "grant");
        post_and_release_frame(h, 1, 1, 103'000);
        check(h.receive(frame_wire(1, 2)) == Decision::accept, "unstaged frame 2 demand");
        h.close();
        check(h.buffer_closes.size() == 1 && h.buffer_closes[0].frame_id == 1,
              "shutdown with unstaged FRAME 2 demand never fabricates buffer_closed for frame 2 or repeats frame 1");
    }
    {
        ProofHarness h(*pkg, 28);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept &&
              h.post(idle_wire(1, 1)), "frame 1 completed via IDLE");
        h.close();
        check(h.buffer_closes.empty(), "shutdown after IDLE emits zero buffer_closed events");
    }
    {
        // Failed Stop COM post while buffer is open emits failed_or_uncertain once for the open buffer.
        ProofHarness h(*pkg, 29);
        bring_to_active(h, true);
        check(h.receive(grant_wire(1, 103'000)) == Decision::accept &&
              h.receive(frame_wire(1, 1)) == Decision::accept &&
              h.post_pixels(pixels_wire(1, 1, 103'000), 4) == wire::PixelPost::posted,
              "frame 1 open before failed Stop post");
        check(!h.post(stop_wire(), {}, false) && h.state.failed(), "failed Stop COM post fails surface");
        check(h.buffer_closes.size() == 1 && h.buffer_closes[0].page.generation == 29 &&
              h.buffer_closes[0].capture_grant == 1 && h.buffer_closes[0].frame_id == 1 &&
              h.buffer_closes[0].disposition == BufferCloseDisposition::failed_or_uncertain,
              "failed Stop COM post while buffer open emits failed_or_uncertain once");
        h.close();
        check(h.buffer_closes.size() == 1, "subsequent close does not duplicate buffer_closed");
    }
}

} // namespace

int wmain(int argc, const wchar_t* const* argv) {
    check(argc == 3 && (std::wstring_view(argv[2]) == L"present" || std::wstring_view(argv[2]) == L"absent"), "test arguments");
    policy();
    proof();
    idle_protocol();
    identity();
    buffers();
    pulse_timing();
    proof_readiness_and_manifest();
    proof_paint_and_input();
    proof_evidence_and_shutdown_directions();
    idle_and_demand_correlation();
    borrowed_viewport();
    buffer_close_accounting();
    embedded(argv[1], std::wstring_view(argv[2]) == L"present");
    profile();
    std::printf("Frontera staff web surface: %u offline checks passed.\n", checked);
}
