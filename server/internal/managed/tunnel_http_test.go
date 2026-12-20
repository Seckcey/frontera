package managed

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

const (
	staffTunnelTestSecret      = "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2"
	staffTunnelUnavailableJSON = "{\"protocol\":\"frontera-staff-tunnel-v2\",\"state\":\"unavailable\"}\n"
)

type staffTunnelFixtures struct {
	dest         Destination
	generation   uint64
	actor        StaffID
	publicKey    [deviceKeyBytes]byte
	publicKeyHex string
	publicHash   [sha256.Size]byte
	binding      [sha256.Size]byte
	bindingHex   string
	attempt      [milepostAttemptBytes]byte
	attemptHex   string
	signature    [deviceSigBytes]byte
	signatureHex string
	session      string
	kx           [staffTunnelKeyBytes]byte
	kxB64        string
	sign         [staffTunnelKeyBytes]byte
	signB64      string
	challengeHex string
}

func TestPrivateConnectPair(t *testing.T) {
	f := newStaffTunnelFixtures(t)
	pin := strings.Repeat("ab", 32)
	for _, name := range []string{"valid", "wrong payload", "wrong operation", "noncanonical", "zero"} {
		op := "connect"
		if name == "wrong operation" {
			op = "progress"
		}
		fields := f.validFields(op)
		fields["payload"], fields["direct_pair_sha256"] = "frontera_console_v3", pin
		if op == "connect" {
			fields["admission_revision"] = 1
		}
		switch name {
		case "wrong payload":
			fields["payload"] = "frontera_console_v2"
		case "noncanonical":
			fields["direct_pair_sha256"] = strings.ToUpper(pin)
		case "zero":
			fields["direct_pair_sha256"] = strings.Repeat("0", 64)
		}
		body, err := json.Marshal(fields)
		r, ok := parseStaffTunnelRequest(body)
		if err != nil || ok != (name == "valid") || ok && r.directPair != pin {
			t.Fatal(name)
		}
	}
}

func newStaffTunnelFixtures(t *testing.T) staffTunnelFixtures {
	t.Helper()
	devPriv, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{0x21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	portalPriv, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var pub [deviceKeyBytes]byte
	copy(pub[:], devPriv.PublicKey().Bytes())
	pubHash := sha256.Sum256(pub[:])
	portalBinding := sha256.Sum256(portalPriv.PublicKey().Bytes())

	attempt := [milepostAttemptBytes]byte{
		0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
		0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
	}
	var sig [deviceSigBytes]byte
	copy(sig[:], bytes.Repeat([]byte{0x5a, 0xc3}, 32))

	rawSession := bytes.Repeat([]byte{0x37}, sessionIDBytes)
	var kx, sign [staffTunnelKeyBytes]byte
	copy(kx[:], bytes.Repeat([]byte{0x11}, staffTunnelKeyBytes))
	copy(sign[:], bytes.Repeat([]byte{0x22}, staffTunnelKeyBytes))

	dest := Destination{TenantID: 11, ClientID: 22, AgentID: 33}
	const gen uint64 = 9
	const actor StaffID = 42
	challenge := DeviceChallenge{
		Operation:  LaunchDeviceProof,
		StaffID:    actor,
		Enrollment: Enrollment{Destination: dest, Generation: gen, DeviceKeyHash: pubHash},
		Nonce:      sha256.Sum256([]byte("staff-tunnel-v2-test-nonce")),
	}

	return staffTunnelFixtures{
		dest:         dest,
		generation:   gen,
		actor:        actor,
		publicKey:    pub,
		publicKeyHex: hex.EncodeToString(pub[:]),
		publicHash:   pubHash,
		binding:      portalBinding,
		bindingHex:   hex.EncodeToString(portalBinding[:]),
		attempt:      attempt,
		attemptHex:   hex.EncodeToString(attempt[:]),
		signature:    sig,
		signatureHex: hex.EncodeToString(sig[:]),
		session:      base64.RawURLEncoding.EncodeToString(rawSession),
		kx:           kx,
		kxB64:        base64.RawURLEncoding.EncodeToString(kx[:]),
		sign:         sign,
		signB64:      base64.RawURLEncoding.EncodeToString(sign[:]),
		challengeHex: hex.EncodeToString(challenge.SigningBytes()),
	}
}

func (f staffTunnelFixtures) publicHashHex() string { return hex.EncodeToString(f.publicHash[:]) }

func (f staffTunnelFixtures) validFields(op string) map[string]any {
	fields := map[string]any{
		"protocol":   staffTunnelProtocol,
		"op":         op,
		"tenant_id":  f.dest.TenantID,
		"client_id":  f.dest.ClientID,
		"agent_id":   f.dest.AgentID,
		"generation": int64(f.generation),
	}
	if !staffTunnelLeaseDeviceOp(op) {
		fields["user_id"] = int64(f.actor)
		fields["role"] = string(RoleTech)
	}
	switch op {
	case "poll":
		fields["public_key"] = f.publicKeyHex
		fields["lease"] = f.bindingHex
	case "registration_open", "registration_status":
		fields["public_key"] = f.publicKeyHex
		fields["nonce"] = f.publicHashHex()
		if op == "registration_status" {
			fields["lease"] = f.bindingHex
			fields["retired_generation"] = int64(f.generation - 1)
		}
	case "status":
	case "connect":
		fields["binding"] = f.bindingHex
	case "prove":
		fields["public_key"] = f.publicKeyHex
		fields["attempt"] = f.attemptHex
		fields["signature"] = f.signatureHex
	case "register_host":
		fields["public_key"] = f.publicKeyHex
		fields["attempt"] = f.attemptHex
		fields["session"] = f.session
		fields["kx"] = f.kxB64
		fields["sign"] = f.signB64
		fields["signature"] = f.signatureHex
	case "progress", "stop":
		fields["binding"] = f.bindingHex
		fields["attempt"] = f.attemptHex
	case "viewer":
		fields["binding"] = f.bindingHex
		fields["attempt"] = f.attemptHex
		fields["kx"] = f.kxB64
		fields["sign"] = f.signB64
	case "challenge_media":
		fields["public_key"] = f.publicKeyHex
		fields["attempt"] = f.attemptHex
		fields["session"] = f.session
	case "renew_media":
		fields["public_key"] = f.publicKeyHex
		fields["attempt"] = f.attemptHex
		fields["session"] = f.session
		fields["signature"] = f.signatureHex
	}
	return fields
}

func newStaffTunnelHTTPRequest(method, target string, body []byte) *http.Request {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+staffTunnelTestSecret)
	return req
}

func assertStaffTunnelHeaders(t *testing.T, header http.Header) {
	t.Helper()
	if header.Get("Content-Type") != "application/json" ||
		header.Get("Cache-Control") != "no-store" ||
		header.Get("X-Content-Type-Options") != "nosniff" ||
		header.Get("Access-Control-Allow-Origin") != "" ||
		header.Get("Set-Cookie") != "" ||
		header.Get("Location") != "" {
		t.Fatalf("unexpected response headers: content-type=%q cache-control=%q nosniff=%q",
			header.Get("Content-Type"), header.Get("Cache-Control"), header.Get("X-Content-Type-Options"))
	}
}

type staffTunnelTrapBody struct {
	t *testing.T
}

func (b staffTunnelTrapBody) Read([]byte) (int, error) {
	b.t.Helper()
	b.t.Errorf("request body read before boundary gate completed")
	return 0, errors.New("unexpected read")
}

func (b staffTunnelTrapBody) Close() error { return nil }

type staffTunnelErrorBody struct{}

func (staffTunnelErrorBody) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (staffTunnelErrorBody) Close() error             { return nil }

func TestStaffTunnelHTTPValidOperations(t *testing.T) {
	f := newStaffTunnelFixtures(t)
	b6432 := func(b byte) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
	}
	b6416 := func(b byte) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16))
	}

	reg := &staffTunnelRegistrationResponse{
		Binding:            b6432(0x61),
		Nonce:              b6416(0x62),
		RegisterByMs:       1765740060000,
		AuthorityPublicKey: b6432(0x63),
		HardExpiryMs:       1765741800000,
		ViewerOrigin:       "https://portal.frontera.internal",
		HostOrigin:         "https://host.frontera.internal",
		HostSocketTarget:   "wss://relay.frontera.internal/v2/host",
	}
	hostBoot := &staffTunnelBootstrap{
		Role:               "host",
		SID:                f.session,
		Binding:            b6432(0x61),
		Purpose:            "staff_support",
		ViewerOrigin:       "https://portal.frontera.internal",
		HostOrigin:         "https://host.frontera.internal",
		SourceOrigin:       "https://host.frontera.internal",
		SocketTarget:       "wss://relay.frontera.internal/v2/host",
		AuthorityPublicKey: b6432(0x63),
		HardExpiryMs:       1765741800000,
		Tickets: staffTunnelTickets{
			Control: b6432(0x71),
			Media:   b6432(0x72),
		},
	}
	viewerBoot := &staffTunnelBootstrap{
		Role:               "viewer",
		SID:                f.session,
		Binding:            b6432(0x61),
		Purpose:            "staff_support",
		ViewerOrigin:       "https://portal.frontera.internal",
		HostOrigin:         "https://host.frontera.internal",
		SourceOrigin:       "https://portal.frontera.internal",
		SocketTarget:       "wss://relay.frontera.internal/v2/viewer",
		AuthorityPublicKey: b6432(0x63),
		HardExpiryMs:       1765741800000,
		Tickets: staffTunnelTickets{
			Control: b6432(0x73),
			Media:   b6432(0x74),
		},
	}

	baseDevice := func(op string, role Role) milepostRequest {
		req := milepostRequest{
			op: op,
			milepostAccess: milepostAccess{
				enrollment: Enrollment{
					Destination:   f.dest,
					Generation:    f.generation,
					DeviceKeyHash: f.publicHash,
				},
			},
			publicKey: f.publicKey,
		}
		if !staffTunnelLeaseDeviceOp(op) {
			req.actor = f.actor
			req.role = role
		}
		return req
	}
	basePortal := func(op string, role Role, withBinding bool) milepostRequest {
		var hash [sha256.Size]byte
		if withBinding {
			hash = f.binding
		}
		return milepostRequest{
			op: op,
			milepostAccess: milepostAccess{
				actor: f.actor,
				role:  role,
				enrollment: Enrollment{
					Destination:   f.dest,
					Generation:    f.generation,
					DeviceKeyHash: hash,
				},
			},
		}
	}

	cases := []struct {
		name      string
		op        string
		overrides map[string]any
		wantReq   staffTunnelRequest
		stubResp  staffTunnelResponse
		wantKeys  []string
	}{
		{
			name:    "poll",
			op:      "poll",
			wantReq: staffTunnelRequest{milepostRequest: baseDevice("poll", ""), lease: f.binding},
			stubResp: staffTunnelResponse{
				State:     "launch",
				Attempt:   f.attemptHex,
				StaffID:   f.actor,
				Role:      RoleTech,
				Challenge: f.challengeHex,
			},
			wantKeys: []string{"protocol", "state", "attempt", "user_id", "role", "challenge"},
		},
		{
			name:    "registration_open",
			op:      "registration_open",
			wantReq: staffTunnelRequest{milepostRequest: baseDevice("registration_open", ""), nonce: f.publicHash},
			stubResp: staffTunnelResponse{
				State: "opened", Binding: f.publicHashHex(), Lease: f.bindingHex, Nonce: f.publicHashHex(), Generation: f.generation,
			},
			wantKeys: []string{"protocol", "state", "binding", "lease", "nonce", "generation"},
		},
		{
			name: "registration_status",
			op:   "registration_status",
			wantReq: staffTunnelRequest{
				milepostRequest: baseDevice("registration_status", ""), nonce: f.publicHash, lease: f.binding,
				retiredGeneration: f.generation - 1,
			},
			stubResp: staffTunnelResponse{
				State: "expired", Binding: f.publicHashHex(), Lease: f.bindingHex, Nonce: f.publicHashHex(),
				Generation: f.generation, RetiredGeneration: f.generation - 1,
			},
			wantKeys: []string{"protocol", "state", "binding", "lease", "nonce", "generation", "retired_generation"},
		},
		{
			name:      "status",
			op:        "status",
			overrides: map[string]any{"role": string(RoleAdmin)},
			wantReq:   staffTunnelRequest{milepostRequest: basePortal("status", RoleAdmin, false)},
			stubResp: staffTunnelResponse{
				State:   "ready",
				Binding: f.bindingHex,
			},
			wantKeys: []string{"protocol", "state", "binding"},
		},
		{
			name:    "connect",
			op:      "connect",
			wantReq: staffTunnelRequest{milepostRequest: basePortal("connect", RoleTech, true)},
			stubResp: staffTunnelResponse{
				State:   "pending",
				Attempt: f.attemptHex,
			},
			wantKeys: []string{"protocol", "state", "attempt"},
		},
		{
			name: "prove",
			op:   "prove",
			wantReq: func() staffTunnelRequest {
				m := baseDevice("prove", RoleTech)
				m.attempt = f.attempt
				m.signature = f.signature
				return staffTunnelRequest{milepostRequest: m}
			}(),
			stubResp: staffTunnelResponse{
				State:        "register_required",
				Attempt:      f.attemptHex,
				Session:      f.session,
				Registration: reg,
			},
			wantKeys: []string{"protocol", "state", "attempt", "session", "registration"},
		},
		{
			name:      "register_host",
			op:        "register_host",
			overrides: map[string]any{"role": string(RoleAdmin)},
			wantReq: func() staffTunnelRequest {
				m := baseDevice("register_host", RoleAdmin)
				m.attempt = f.attempt
				m.session = f.session
				m.signature = f.signature
				return staffTunnelRequest{milepostRequest: m, kx: f.kx, sign: f.sign}
			}(),
			stubResp: staffTunnelResponse{
				State:     "connected",
				Bootstrap: hostBoot,
			},
			wantKeys: []string{"protocol", "state", "bootstrap"},
		},
		{
			name: "progress",
			op:   "progress",
			wantReq: func() staffTunnelRequest {
				m := basePortal("progress", RoleTech, true)
				m.attempt = f.attempt
				return staffTunnelRequest{milepostRequest: m}
			}(),
			stubResp: staffTunnelResponse{State: "authorized"},
			wantKeys: []string{"protocol", "state"},
		},
		{
			name: "viewer",
			op:   "viewer",
			wantReq: func() staffTunnelRequest {
				m := basePortal("viewer", RoleTech, true)
				m.attempt = f.attempt
				return staffTunnelRequest{milepostRequest: m, kx: f.kx, sign: f.sign}
			}(),
			stubResp: staffTunnelResponse{
				State:     "connected",
				Bootstrap: viewerBoot,
			},
			wantKeys: []string{"protocol", "state", "bootstrap"},
		},
		{
			name: "challenge_media",
			op:   "challenge_media",
			wantReq: func() staffTunnelRequest {
				m := baseDevice("challenge_media", RoleTech)
				m.attempt = f.attempt
				m.session = f.session
				return staffTunnelRequest{milepostRequest: m}
			}(),
			stubResp: staffTunnelResponse{
				State:     "renewal",
				Challenge: f.challengeHex,
			},
			wantKeys: []string{"protocol", "state", "challenge"},
		},
		{
			name: "renew_media",
			op:   "renew_media",
			wantReq: func() staffTunnelRequest {
				m := baseDevice("renew_media", RoleTech)
				m.attempt = f.attempt
				m.session = f.session
				m.signature = f.signature
				return staffTunnelRequest{milepostRequest: m}
			}(),
			stubResp: staffTunnelResponse{State: "renewed"},
			wantKeys: []string{"protocol", "state"},
		},
		{
			name:      "stop",
			op:        "stop",
			overrides: map[string]any{"role": string(RoleAdmin)},
			wantReq: func() staffTunnelRequest {
				m := basePortal("stop", RoleAdmin, true)
				m.attempt = f.attempt
				return staffTunnelRequest{milepostRequest: m}
			}(),
			stubResp: staffTunnelResponse{State: "stop_confirmed"},
			wantKeys: []string{"protocol", "state"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var gotReq staffTunnelRequest
			h, err := staffTunnelHTTP(staffTunnelTestSecret, func(_ context.Context, req staffTunnelRequest) staffTunnelResponse {
				calls++
				gotReq = req
				return tc.stubResp
			})
			if err != nil {
				t.Fatalf("construct handler: %v", err)
			}

			fields := f.validFields(tc.op)
			maps.Copy(fields, tc.overrides)
			body, err := json.Marshal(fields)
			if err != nil {
				t.Fatalf("marshal %s: %v", tc.op, err)
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, body))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s returned HTTP %d, want 200", tc.name, rec.Code)
			}
			assertStaffTunnelHeaders(t, rec.Header())
			if calls != 1 {
				t.Fatalf("%s invoked apply %d times, want 1", tc.name, calls)
			}
			if gotReq != tc.wantReq {
				t.Fatalf("%s decoded request mismatch", tc.name)
			}

			rawBytes := rec.Body.Bytes()
			var gotResp staffTunnelResponse
			dec := json.NewDecoder(bytes.NewReader(rawBytes))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&gotResp); err != nil {
				t.Fatalf("%s decode response: %v", tc.name, err)
			}
			wantResp := tc.stubResp
			wantResp.Protocol = staffTunnelProtocol
			if !reflect.DeepEqual(gotResp, wantResp) {
				t.Fatalf("%s response mismatch: state=%q protocol=%q", tc.name, gotResp.State, gotResp.Protocol)
			}

			var rawObj map[string]json.RawMessage
			if err := json.Unmarshal(rawBytes, &rawObj); err != nil {
				t.Fatalf("%s unmarshal raw map: %v", tc.name, err)
			}
			if len(rawObj) != len(tc.wantKeys) {
				t.Fatalf("%s emitted %d top-level keys, want %d", tc.name, len(rawObj), len(tc.wantKeys))
			}
			for _, k := range tc.wantKeys {
				if _, ok := rawObj[k]; !ok {
					t.Fatalf("%s missing expected JSON key %q", tc.name, k)
				}
			}
		})
	}

	for _, state := range []string{"waiting", "registered", "stopped", "stop_unconfirmed", "unavailable"} {
		t.Run("state_"+state, func(t *testing.T) {
			h, err := staffTunnelHTTP(staffTunnelTestSecret, func(context.Context, staffTunnelRequest) staffTunnelResponse {
				return staffTunnelResponse{State: state}
			})
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(f.validFields("status"))
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, body))
			want := "{\"protocol\":\"frontera-staff-tunnel-v2\",\"state\":\"" + state + "\"}\n"
			if rec.Code != http.StatusOK || rec.Body.String() != want {
				t.Fatalf("state %s returned HTTP %d body %q", state, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestStaffTunnelHTTPBoundaryRejections(t *testing.T) {
	noop := func(context.Context, staffTunnelRequest) staffTunnelResponse {
		return staffTunnelResponse{State: "waiting"}
	}
	for _, tc := range []struct {
		name   string
		secret string
		apply  func(context.Context, staffTunnelRequest) staffTunnelResponse
	}{
		{"empty_secret", "", noop},
		{"zero_secret", strings.Repeat("00", milepostSecretBytes), noop},
		{"uppercase_secret", strings.ToUpper(staffTunnelTestSecret), noop},
		{"short_secret", staffTunnelTestSecret[:62], noop},
		{"long_secret", staffTunnelTestSecret + "00", noop},
		{"non_hex_secret", strings.Repeat("g1", milepostSecretBytes), noop},
		{"trailing_space_secret", staffTunnelTestSecret + " ", noop},
		{"nil_apply", staffTunnelTestSecret, nil},
	} {
		t.Run("config_"+tc.name, func(t *testing.T) {
			if h, err := staffTunnelHTTP(tc.secret, tc.apply); h != nil || err == nil {
				t.Fatalf("accepted invalid configuration %s", tc.name)
			}
		})
	}

	f := newStaffTunnelFixtures(t)
	validBody, err := json.Marshal(f.validFields("status"))
	if err != nil {
		t.Fatal(err)
	}

	calls := 0
	h, err := staffTunnelHTTP(staffTunnelTestSecret, func(context.Context, staffTunnelRequest) staffTunnelResponse {
		calls++
		return staffTunnelResponse{State: "waiting"}
	})
	if err != nil {
		t.Fatal(err)
	}

	preReadCases := []struct {
		name   string
		mutate func(*http.Request)
		status int
		allow  string
	}{
		{"v1_path", func(r *http.Request) { r.URL.Path = "/v1/milepost" }, http.StatusNotFound, ""},
		{"trailing_slash_path", func(r *http.Request) { r.URL.Path = "/v2/milepost/" }, http.StatusNotFound, ""},
		{"wrong_path", func(r *http.Request) { r.URL.Path = "/v2/tunnel" }, http.StatusNotFound, ""},
		{"query_string", func(r *http.Request) { r.URL.RawQuery = "op=status" }, http.StatusNotFound, ""},
		{"force_query", func(r *http.Request) { r.URL.ForceQuery = true }, http.StatusNotFound, ""},
		{"escaped_path", func(r *http.Request) { r.URL.RawPath = "/v2/%6dilepost" }, http.StatusNotFound, ""},
		{"invalid_raw_path", func(r *http.Request) { r.URL.RawPath = "/v2/other" }, http.StatusNotFound, ""},
		{"nil_url", func(r *http.Request) { r.URL = nil }, http.StatusNotFound, ""},
		{"absolute_form_request", func(r *http.Request) {
			abs := newStaffTunnelHTTPRequest(http.MethodPost, "https://portal.frontera.internal/v2/milepost", nil)
			abs.Body = r.Body
			*r = *abs
		}, http.StatusNotFound, ""},
		{"absolute_request_uri", func(r *http.Request) { r.RequestURI = "https://portal.frontera.internal/v2/milepost" }, http.StatusNotFound, ""},
		{"absolute_parsed_url", func(r *http.Request) {
			r.URL.Scheme = "https"
			r.URL.Host = "portal.frontera.internal"
		}, http.StatusNotFound, ""},
		{"empty_request_uri", func(r *http.Request) { r.RequestURI = "" }, http.StatusNotFound, ""},
		{"encoded_request_uri", func(r *http.Request) { r.RequestURI = "/v2/%6dilepost" }, http.StatusNotFound, ""},
		{"dot_segment_request_uri", func(r *http.Request) { r.RequestURI = "/v2/./milepost" }, http.StatusNotFound, ""},
		{"double_slash_request_uri", func(r *http.Request) { r.RequestURI = "//v2/milepost" }, http.StatusNotFound, ""},
		{"query_mark_request_uri", func(r *http.Request) { r.RequestURI = "/v2/milepost?" }, http.StatusNotFound, ""},
		{"asterisk_request_uri", func(r *http.Request) { r.RequestURI = "*" }, http.StatusNotFound, ""},
		{"method_get", func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed, http.MethodPost},
		{"method_options", func(r *http.Request) { r.Method = http.MethodOptions }, http.StatusMethodNotAllowed, http.MethodPost},
		{"method_put", func(r *http.Request) { r.Method = http.MethodPut }, http.StatusMethodNotAllowed, http.MethodPost},
		{"cookie", func(r *http.Request) { r.Header.Set("Cookie", "sid=1") }, http.StatusForbidden, ""},
		{"cookie2", func(r *http.Request) { r.Header.Set("Cookie2", "$Version=1") }, http.StatusForbidden, ""},
		{"origin", func(r *http.Request) { r.Header.Set("Origin", "https://example.invalid") }, http.StatusForbidden, ""},
		{"referer", func(r *http.Request) { r.Header.Set("Referer", "https://example.invalid/") }, http.StatusForbidden, ""},
		{"sec_fetch_site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, http.StatusForbidden, ""},
		{"sec_fetch_mode", func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors") }, http.StatusForbidden, ""},
		{"sec_ch_ua", func(r *http.Request) { r.Header.Set("Sec-CH-UA", "\"Chromium\";v=\"130\"") }, http.StatusForbidden, ""},
		{"ac_request_method", func(r *http.Request) { r.Header.Set("Access-Control-Request-Method", "POST") }, http.StatusForbidden, ""},
		{"x_requested_with", func(r *http.Request) { r.Header.Set("X-Requested-With", "XMLHttpRequest") }, http.StatusForbidden, ""},
		{"forwarded", func(r *http.Request) { r.Header.Set("Forwarded", "for=192.0.2.1") }, http.StatusForbidden, ""},
		{"x_forwarded_for", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.1") }, http.StatusForbidden, ""},
		{"x_forwarded_proto", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") }, http.StatusForbidden, ""},
		{"x_forwarded_host", func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "example.invalid") }, http.StatusForbidden, ""},
		{"via", func(r *http.Request) { r.Header.Set("Via", "1.1 proxy") }, http.StatusForbidden, ""},
		{"x_real_ip", func(r *http.Request) { r.Header.Set("X-Real-IP", "192.0.2.1") }, http.StatusForbidden, ""},
		{"true_client_ip", func(r *http.Request) { r.Header.Set("True-Client-IP", "192.0.2.1") }, http.StatusForbidden, ""},
		{"cf_connecting_ip", func(r *http.Request) { r.Header.Set("CF-Connecting-IP", "192.0.2.1") }, http.StatusForbidden, ""},
		{"cf_ray", func(r *http.Request) { r.Header.Set("CF-Ray", "89abcdef01234567-SJC") }, http.StatusForbidden, ""},
		{"cf_visitor", func(r *http.Request) { r.Header.Set("CF-Visitor", `{"scheme":"https"}`) }, http.StatusForbidden, ""},
		{"cf_connecting_ip_underscore", func(r *http.Request) { r.Header.Set("CF_Connecting_IP", "192.0.2.1") }, http.StatusForbidden, ""},
		{"tailscale_user_login", func(r *http.Request) { r.Header.Set("Tailscale-User-Login", "ops@example.invalid") }, http.StatusForbidden, ""},
		{"tailscale_funnel_request", func(r *http.Request) { r.Header.Set("Tailscale-Funnel-Request", "?1") }, http.StatusForbidden, ""},
		{"tailscale_underscore", func(r *http.Request) { r.Header.Set("Tailscale_User_Login", "ops@example.invalid") }, http.StatusForbidden, ""},
		{"x_tailscale_user", func(r *http.Request) { r.Header.Set("X-Tailscale-User", "ops@example.invalid") }, http.StatusForbidden, ""},
		{"x_forwarded_for_underscore", func(r *http.Request) { r.Header.Set("X_Forwarded_For", "192.0.2.1") }, http.StatusForbidden, ""},
		{"x_real_ip_underscore", func(r *http.Request) { r.Header.Set("X_Real_IP", "192.0.2.1") }, http.StatusForbidden, ""},
		{"sec_fetch_site_underscore", func(r *http.Request) { r.Header.Set("Sec_Fetch_Site", "cross-site") }, http.StatusForbidden, ""},
		{"cdn_loop", func(r *http.Request) { r.Header.Set("CDN-Loop", "cloudflare") }, http.StatusForbidden, ""},
		{"proxy_header", func(r *http.Request) { r.Header.Set("Proxy", "http://192.0.2.1:8080") }, http.StatusForbidden, ""},
		{"proxy_auth", func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Basic ZHVtbXk=") }, http.StatusForbidden, ""},
		{"proxy_connection", func(r *http.Request) { r.Header.Set("Proxy-Connection", "keep-alive") }, http.StatusForbidden, ""},
		{"upgrade_websocket", func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }, http.StatusForbidden, ""},
		{"connection_upgrade", func(r *http.Request) { r.Header.Set("Connection", "keep-alive, Upgrade") }, http.StatusForbidden, ""},
		{"upgrade_insecure", func(r *http.Request) { r.Header.Set("Upgrade-Insecure-Requests", "1") }, http.StatusForbidden, ""},
		{"http2_settings", func(r *http.Request) { r.Header.Set("HTTP2-Settings", "AAMAAABkAAQCAAAAAAIAAAAA") }, http.StatusForbidden, ""},
		{"trailer_header", func(r *http.Request) { r.Header.Set("Trailer", "X-Meta") }, http.StatusForbidden, ""},
		{"declared_trailer", func(r *http.Request) { r.Trailer = http.Header{"X-Meta": nil} }, http.StatusForbidden, ""},
		{"connection_trailer", func(r *http.Request) { r.Header.Set("Connection", "keep-alive, trailer") }, http.StatusForbidden, ""},
		{"missing_auth", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized, ""},
		{"wrong_auth", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("d2", 32)) }, http.StatusUnauthorized, ""},
		{"v1_secret_auth", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testMilepostSecret) }, http.StatusUnauthorized, ""},
		{"lowercase_bearer", func(r *http.Request) { r.Header.Set("Authorization", "bearer "+staffTunnelTestSecret) }, http.StatusUnauthorized, ""},
		{"basic_scheme", func(r *http.Request) { r.Header.Set("Authorization", "Basic "+staffTunnelTestSecret) }, http.StatusUnauthorized, ""},
		{"duplicate_auth", func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+staffTunnelTestSecret) }, http.StatusUnauthorized, ""},
		{"missing_content_type", func(r *http.Request) { r.Header.Del("Content-Type") }, http.StatusUnsupportedMediaType, ""},
		{"text_content_type", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType, ""},
		{"charset_content_type", func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }, http.StatusUnsupportedMediaType, ""},
		{"duplicate_content_type", func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, http.StatusUnsupportedMediaType, ""},
		{"gzip_encoding", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusUnsupportedMediaType, ""},
		{"identity_encoding", func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, http.StatusUnsupportedMediaType, ""},
	}

	for _, tc := range preReadCases {
		t.Run(tc.name, func(t *testing.T) {
			req := newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, validBody)
			req.Body = staffTunnelTrapBody{t: t}
			tc.mutate(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("%s returned HTTP %d, want %d", tc.name, rec.Code, tc.status)
			}
			assertStaffTunnelHeaders(t, rec.Header())
			if rec.Header().Get("Allow") != tc.allow {
				t.Fatalf("%s Allow=%q, want %q", tc.name, rec.Header().Get("Allow"), tc.allow)
			}
			if rec.Body.String() != staffTunnelUnavailableJSON {
				t.Fatalf("%s returned unexpected body %q", tc.name, rec.Body.String())
			}
		})
	}

	t.Run("wire_declared_trailer_before_body", func(t *testing.T) {
		raw := fmt.Sprintf(
			"POST %s HTTP/1.1\r\nHost: tunnel.internal\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nTrailer: X-Meta\r\n\r\n%x\r\n%s\r\n0\r\nX-Meta: 1\r\n\r\n",
			staffTunnelPath, staffTunnelTestSecret, len(validBody), validBody,
		)
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Body = staffTunnelTrapBody{t: t}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || rec.Body.String() != staffTunnelUnavailableJSON {
			t.Fatalf("wire_declared_trailer_before_body returned HTTP %d body %q", rec.Code, rec.Body.String())
		}
		assertStaffTunnelHeaders(t, rec.Header())
	})

	for _, tc := range []struct {
		name    string
		trailer string
	}{
		{"populated_trailer_after_body", "X-Meta: 1"},
		{"populated_forwarding_trailer_after_body", "Tailscale_User_Login: ops@example.invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(
				"POST %s HTTP/1.1\r\nHost: tunnel.internal\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n%s\r\n\r\n",
				staffTunnelPath, staffTunnelTestSecret, len(validBody), validBody, tc.trailer,
			)
			req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
			if err != nil {
				t.Fatal(err)
			}
			if len(req.Trailer) != 0 {
				t.Fatalf("unexpected pre-read trailer: %v", req.Trailer)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if len(req.Trailer) == 0 {
				t.Fatal("expected trailer to be populated after body read")
			}
			if rec.Code != http.StatusForbidden || rec.Body.String() != staffTunnelUnavailableJSON {
				t.Fatalf("%s returned HTTP %d body %q", tc.name, rec.Code, rec.Body.String())
			}
			assertStaffTunnelHeaders(t, rec.Header())
		})
	}

	t.Run("nil_body", func(t *testing.T) {
		req := newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, nil)
		req.Body = nil
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || rec.Body.String() != staffTunnelUnavailableJSON {
			t.Fatalf("nil_body returned HTTP %d", rec.Code)
		}
	})

	t.Run("read_error_body", func(t *testing.T) {
		req := newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, nil)
		req.Body = staffTunnelErrorBody{}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || rec.Body.String() != staffTunnelUnavailableJSON {
			t.Fatalf("read_error_body returned HTTP %d", rec.Code)
		}
	})

	t.Run("oversized_body_4097", func(t *testing.T) {
		pad := bytes.Repeat([]byte(" "), staffTunnelBodyLimit+1-len(validBody))
		oversized := append(append([]byte{}, validBody...), pad...)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, oversized))
		if rec.Code != http.StatusRequestEntityTooLarge || rec.Body.String() != staffTunnelUnavailableJSON {
			t.Fatalf("oversized body returned HTTP %d", rec.Code)
		}
	})

	if calls != 0 {
		t.Fatalf("rejected boundary requests reached apply %d times", calls)
	}

	t.Run("exact_limit_4096", func(t *testing.T) {
		pad := bytes.Repeat([]byte(" "), staffTunnelBodyLimit-len(validBody))
		bounded := append(append([]byte{}, validBody...), pad...)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, bounded))
		if rec.Code != http.StatusOK || calls != 1 {
			t.Fatalf("4096-byte valid request returned HTTP %d with %d apply calls", rec.Code, calls)
		}
	})
}

func TestStaffTunnelHTTPSchemaRejections(t *testing.T) {
	f := newStaffTunnelFixtures(t)
	marshalMap := func(m map[string]any) []byte {
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	mutateOp := func(op string, edit func(map[string]any)) []byte {
		m := f.validFields(op)
		edit(m)
		return marshalMap(m)
	}

	statusJSON := string(marshalMap(f.validFields("status")))
	compressedKey := append([]byte{0x02}, f.publicKey[1:33]...)
	nonCanonicalSession := f.session[:21] + "B"
	nonCanonicalKey32 := f.kxB64[:42] + "F"

	cases := []struct {
		name string
		body []byte
	}{
		{"empty_body", []byte{}},
		{"whitespace_only", []byte("   \n\t ")},
		{"invalid_utf8", []byte{0xff, 0xfe, '{', '}'}},
		{"json_null", []byte("null")},
		{"json_array", []byte("[]")},
		{"json_number", []byte("42")},
		{"json_string", []byte(`"frontera-staff-tunnel-v2"`)},
		{"empty_object", []byte("{}")},
		{"unclosed_object", []byte(`{"protocol":"frontera-staff-tunnel-v2"`)},
		{"trailing_object", []byte(statusJSON + "{}")},
		{"trailing_token", []byte(statusJSON + " 1")},
		{"duplicate_key", []byte(strings.Replace(statusJSON, `"agent_id":33`, `"agent_id":33,"agent_id":33`, 1))},
		{"escaped_duplicate_agent_id", []byte(strings.Replace(statusJSON, `"agent_id":33`, `"agent_id":33,"agent_\u0069d":33`, 1))},
		{"escaped_duplicate_protocol", []byte(strings.Replace(statusJSON, `"protocol":"frontera-staff-tunnel-v2"`, `"protocol":"frontera-staff-tunnel-v2","\u0070rotocol":"frontera-staff-tunnel-v2"`, 1))},
		{"case_mismatch_key", []byte(strings.Replace(statusJSON, `"agent_id"`, `"Agent_ID"`, 1))},
		{"missing_protocol_version", mutateOp("status", func(m map[string]any) { delete(m, "protocol") })},
		{"null_protocol", mutateOp("status", func(m map[string]any) { m["protocol"] = nil })},
		{"numeric_protocol", mutateOp("status", func(m map[string]any) { m["protocol"] = 2 })},
		{"wrong_protocol_v1", mutateOp("status", func(m map[string]any) { m["protocol"] = "frontera-staff-tunnel-v1" })},
		{"empty_protocol", mutateOp("status", func(m map[string]any) { m["protocol"] = "" })},
		{"missing_op", mutateOp("status", func(m map[string]any) { delete(m, "op") })},
		{"null_op", mutateOp("status", func(m map[string]any) { m["op"] = nil })},
		{"v1_prove_media_op", mutateOp("prove", func(m map[string]any) { m["op"] = "prove_media" })},
		{"wfh_poll_op", mutateOp("poll", func(m map[string]any) { m["op"] = "wfh_poll" })},
		{"wfh_prove_op", mutateOp("prove", func(m map[string]any) { m["op"] = "wfh_prove" })},
		{"wfh_viewer_op", mutateOp("viewer", func(m map[string]any) { m["op"] = "wfh_viewer" })},
		{"wfh_stop_op", mutateOp("stop", func(m map[string]any) { m["op"] = "wfh_stop" })},
		{"unknown_op", mutateOp("status", func(m map[string]any) { m["op"] = "ping" })},
		{"poll_with_user_id", mutateOp("poll", func(m map[string]any) { m["user_id"] = 42 })},
		{"poll_with_role", mutateOp("poll", func(m map[string]any) { m["role"] = "tech" })},
		{"poll_with_user_and_role", mutateOp("poll", func(m map[string]any) { m["user_id"] = 42; m["role"] = "tech" })},
		{"unleased_poll", mutateOp("poll", func(m map[string]any) { delete(m, "lease") })},
		{"open_with_supplied_lease", mutateOp("registration_open", func(m map[string]any) { m["lease"] = f.bindingHex })},
		{"open_without_nonce", mutateOp("registration_open", func(m map[string]any) { delete(m, "nonce") })},
		{"status_lease_zero", mutateOp("registration_status", func(m map[string]any) { m["lease"] = strings.Repeat("00", staffTunnelKeyBytes) })},
		{"status_nonce_uppercase", mutateOp("registration_status", func(m map[string]any) { m["nonce"] = strings.ToUpper(f.publicHashHex()) })},
		{"status_missing_retired_generation", mutateOp("registration_status", func(m map[string]any) { delete(m, "retired_generation") })},
		{"status_retired_generation_out_of_range", mutateOp("registration_status", func(m map[string]any) { m["retired_generation"] = (1 << 60) + 1 })},
		{"registration_status_with_staff", mutateOp("registration_status", func(m map[string]any) { m["user_id"] = 42; m["role"] = "tech" })},
		{"status_missing_user_id", mutateOp("status", func(m map[string]any) { delete(m, "user_id") })},
		{"status_missing_role", mutateOp("status", func(m map[string]any) { delete(m, "role") })},
		{"role_viewer_invalid", mutateOp("status", func(m map[string]any) { m["role"] = "viewer" })},
		{"role_host_invalid", mutateOp("status", func(m map[string]any) { m["role"] = "host" })},
		{"role_uppercase_invalid", mutateOp("status", func(m map[string]any) { m["role"] = "ADMIN" })},
		{"role_null", mutateOp("status", func(m map[string]any) { m["role"] = nil })},
		{"role_number", mutateOp("status", func(m map[string]any) { m["role"] = 1 })},
		{"status_extra_key", mutateOp("status", func(m map[string]any) { m["extra"] = true })},
		{"status_with_binding", mutateOp("status", func(m map[string]any) { m["binding"] = f.bindingHex })},
		{"register_host_15_fields", mutateOp("register_host", func(m map[string]any) { m["extra"] = "x" })},
		{"connect_missing_binding", mutateOp("connect", func(m map[string]any) { delete(m, "binding") })},
		{"connect_with_public_key", mutateOp("connect", func(m map[string]any) { delete(m, "binding"); m["public_key"] = f.publicKeyHex })},
		{"connect_with_attempt", mutateOp("connect", func(m map[string]any) { m["attempt"] = f.attemptHex })},
		{"prove_missing_attempt_v1_shape", mutateOp("prove", func(m map[string]any) { delete(m, "attempt") })},
		{"prove_with_session", mutateOp("prove", func(m map[string]any) { m["session"] = f.session })},
		{"register_host_missing_session", mutateOp("register_host", func(m map[string]any) { delete(m, "session") })},
		{"register_host_missing_kx", mutateOp("register_host", func(m map[string]any) { delete(m, "kx") })},
		{"register_host_missing_sign", mutateOp("register_host", func(m map[string]any) { delete(m, "sign") })},
		{"register_host_missing_signature", mutateOp("register_host", func(m map[string]any) { delete(m, "signature") })},
		{"progress_missing_attempt", mutateOp("progress", func(m map[string]any) { delete(m, "attempt") })},
		{"progress_with_public_key", mutateOp("progress", func(m map[string]any) { delete(m, "binding"); m["public_key"] = f.publicKeyHex })},
		{"viewer_missing_kx_sign_v1_shape", mutateOp("viewer", func(m map[string]any) { delete(m, "kx"); delete(m, "sign") })},
		{"viewer_with_session", mutateOp("viewer", func(m map[string]any) { m["session"] = f.session })},
		{"challenge_media_missing_attempt_v1_shape", mutateOp("challenge_media", func(m map[string]any) { delete(m, "attempt") })},
		{"challenge_media_with_signature", mutateOp("challenge_media", func(m map[string]any) { m["signature"] = f.signatureHex })},
		{"renew_media_missing_attempt_v1_shape", mutateOp("renew_media", func(m map[string]any) { delete(m, "attempt") })},
		{"stop_missing_binding", mutateOp("stop", func(m map[string]any) { delete(m, "binding") })},
		{"public_key_all_zero", mutateOp("poll", func(m map[string]any) { m["public_key"] = strings.Repeat("00", deviceKeyBytes) })},
		{"public_key_off_curve", mutateOp("poll", func(m map[string]any) { m["public_key"] = "04" + strings.Repeat("00", 64) })},
		{"public_key_compressed", mutateOp("poll", func(m map[string]any) { m["public_key"] = hex.EncodeToString(compressedKey) })},
		{"public_key_uppercase", mutateOp("poll", func(m map[string]any) { m["public_key"] = strings.ToUpper(f.publicKeyHex) })},
		{"public_key_null", mutateOp("poll", func(m map[string]any) { m["public_key"] = nil })},
		{"binding_all_zero", mutateOp("connect", func(m map[string]any) { m["binding"] = strings.Repeat("00", sha256.Size) })},
		{"binding_uppercase", mutateOp("connect", func(m map[string]any) { m["binding"] = strings.ToUpper(f.bindingHex) })},
		{"binding_short", mutateOp("connect", func(m map[string]any) { m["binding"] = f.bindingHex[:62] })},
		{"binding_null", mutateOp("connect", func(m map[string]any) { m["binding"] = nil })},
		{"attempt_all_zero", mutateOp("progress", func(m map[string]any) { m["attempt"] = strings.Repeat("00", milepostAttemptBytes) })},
		{"attempt_uppercase", mutateOp("progress", func(m map[string]any) { m["attempt"] = strings.ToUpper(f.attemptHex) })},
		{"attempt_short", mutateOp("progress", func(m map[string]any) { m["attempt"] = f.attemptHex[:30] })},
		{"attempt_null", mutateOp("progress", func(m map[string]any) { m["attempt"] = nil })},
		{"signature_all_zero", mutateOp("prove", func(m map[string]any) { m["signature"] = strings.Repeat("00", deviceSigBytes) })},
		{"signature_uppercase", mutateOp("prove", func(m map[string]any) { m["signature"] = strings.ToUpper(f.signatureHex) })},
		{"signature_short", mutateOp("prove", func(m map[string]any) { m["signature"] = f.signatureHex[:126] })},
		{"signature_null", mutateOp("prove", func(m map[string]any) { m["signature"] = nil })},
		{"session_all_zero", mutateOp("challenge_media", func(m map[string]any) {
			m["session"] = base64.RawURLEncoding.EncodeToString(make([]byte, sessionIDBytes))
		})},
		{"session_padded", mutateOp("challenge_media", func(m map[string]any) { m["session"] = f.session + "==" })},
		{"session_std_base64", mutateOp("challenge_media", func(m map[string]any) { m["session"] = "+" + f.session[1:] })},
		{"session_noncanonical_bits", mutateOp("challenge_media", func(m map[string]any) { m["session"] = nonCanonicalSession })},
		{"session_wrong_len", mutateOp("challenge_media", func(m map[string]any) { m["session"] = f.session[:21] })},
		{"session_null", mutateOp("challenge_media", func(m map[string]any) { m["session"] = nil })},
		{"kx_all_zero", mutateOp("viewer", func(m map[string]any) {
			m["kx"] = base64.RawURLEncoding.EncodeToString(make([]byte, staffTunnelKeyBytes))
		})},
		{"sign_all_zero", mutateOp("viewer", func(m map[string]any) {
			m["sign"] = base64.RawURLEncoding.EncodeToString(make([]byte, staffTunnelKeyBytes))
		})},
		{"kx_padded", mutateOp("viewer", func(m map[string]any) { m["kx"] = f.kxB64 + "=" })},
		{"kx_std_base64", mutateOp("viewer", func(m map[string]any) { m["kx"] = "/" + f.kxB64[1:] })},
		{"kx_noncanonical_bits", mutateOp("viewer", func(m map[string]any) { m["kx"] = nonCanonicalKey32 })},
		{"sign_noncanonical_bits", mutateOp("viewer", func(m map[string]any) { m["sign"] = nonCanonicalKey32 })},
		{"kx_wrong_len", mutateOp("viewer", func(m map[string]any) { m["kx"] = f.kxB64[:42] })},
		{"kx_null", mutateOp("viewer", func(m map[string]any) { m["kx"] = nil })},
		{"kx_equals_sign_viewer", mutateOp("viewer", func(m map[string]any) { m["sign"] = f.kxB64 })},
		{"kx_equals_sign_register_host", mutateOp("register_host", func(m map[string]any) { m["sign"] = f.kxB64 })},
	}

	for _, field := range []string{"tenant_id", "client_id", "agent_id", "generation", "user_id"} {
		target := `"` + field + `":`
		for _, rawVal := range []string{`"3"`, "0", "-1", "03", "3.0", "3e0", "9223372036854775808", "null", "true"} {
			var orig string
			switch field {
			case "tenant_id":
				orig = target + "11"
			case "client_id":
				orig = target + "22"
			case "agent_id":
				orig = target + "33"
			case "generation":
				orig = target + "9"
			case "user_id":
				orig = target + "42"
			}
			cases = append(cases, struct {
				name string
				body []byte
			}{
				name: field + "_" + rawVal,
				body: []byte(strings.Replace(statusJSON, orig, target+rawVal, 1)),
			})
		}
	}

	calls := 0
	h, err := staffTunnelHTTP(staffTunnelTestSecret, func(context.Context, staffTunnelRequest) staffTunnelResponse {
		calls++
		return staffTunnelResponse{State: "waiting"}
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newStaffTunnelHTTPRequest(http.MethodPost, staffTunnelPath, tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s returned HTTP %d, want 400", tc.name, rec.Code)
			}
			assertStaffTunnelHeaders(t, rec.Header())
			if rec.Body.String() != staffTunnelUnavailableJSON {
				t.Fatalf("%s returned unexpected body %q", tc.name, rec.Body.String())
			}
		})
	}
	if calls != 0 {
		t.Fatalf("invalid schema requests reached apply %d times", calls)
	}
}
