#include "staff_web_resources.hpp"
#include "staff_web_identity.hpp"

#include <wrl.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

using namespace frontera::staff_web;
namespace wire = frontera::tunnel_web;

constexpr auto viewer = "https://viewer.frontera-offline-qualification.com:9443";
constexpr auto socket = "wss://host.frontera-offline-qualification.com";
constexpr auto run = "11111111111111111111111111111111";
constexpr auto attempt = "22222222222222222222222222222222";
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

} // namespace

int wmain(int argc, const wchar_t* const* argv) {
    check(argc == 3 && (std::wstring_view(argv[2]) == L"present" || std::wstring_view(argv[2]) == L"absent"), "test arguments");
    policy();
    proof();
    identity();
    buffers();
    embedded(argv[1], std::wstring_view(argv[2]) == L"present");
    profile();
    std::printf("Frontera staff web surface: %u offline checks passed.\n", checked);
}
