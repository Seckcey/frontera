package managed

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

const (
	testStaffTunnelSecret       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testStaffTunnelViewerOrigin = "https://portal.frontera.example"
	testStaffTunnelHostOrigin   = "https://frontera-host.invalid"
	testStaffTunnelHostSocket   = "wss://relay-host.frontera.example"
	testStaffTunnelViewerSocket = "wss://portal.frontera.example"
)

type testTunnelClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func newTestTunnelClock() *testTunnelClock {
	return &testTunnelClock{
		wall: time.Now().UTC().Truncate(time.Millisecond).Add(2 * time.Second),
	}
}

func (c *testTunnelClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

func (c *testTunnelClock) Mono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mono
}

func (c *testTunnelClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.wall = c.wall.Add(d)
	c.mono += d
	c.mu.Unlock()
}

type testDeviceIdentity struct {
	priv       *ecdsa.PrivateKey
	pub        [deviceKeyBytes]byte
	pubHex     string
	binding    [sha256.Size]byte
	bindingHex string
}

func newTestDeviceIdentity(t *testing.T) testDeviceIdentity {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecdhPub, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("PublicKey.ECDH: %v", err)
	}
	rawPub := ecdhPub.Bytes()
	if len(rawPub) != deviceKeyBytes {
		t.Fatalf("unexpected public key length %d", len(rawPub))
	}
	var id testDeviceIdentity
	id.priv = priv
	copy(id.pub[:], rawPub)
	id.pubHex = hex.EncodeToString(id.pub[:])
	id.binding = sha256.Sum256(id.pub[:])
	id.bindingHex = hex.EncodeToString(id.binding[:])
	return id
}

func (d testDeviceIdentity) signTranscriptHex(t *testing.T, transcript []byte) string {
	t.Helper()
	digest := sha256.Sum256(transcript)
	r, s, err := ecdsa.Sign(rand.Reader, d.priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	var sig [deviceSigBytes]byte
	r.FillBytes(sig[:deviceScalarBytes])
	s.FillBytes(sig[deviceScalarBytes:])
	return hex.EncodeToString(sig[:])
}

func (d testDeviceIdentity) signHexChallenge(t *testing.T, challengeHex string) string {
	t.Helper()
	transcript, err := hex.DecodeString(challengeHex)
	if err != nil {
		t.Fatalf("hex.DecodeString challenge: %v", err)
	}
	return d.signTranscriptHex(t, transcript)
}

func (d testDeviceIdentity) signHostRegistration(
	t *testing.T,
	reg *staffTunnelRegistrationResponse,
	kx, sign [staffTunnelKeyBytes]byte,
) string {
	t.Helper()
	if reg == nil {
		t.Fatal("nil registration response")
	}
	rawBinding, err := base64.RawURLEncoding.Strict().DecodeString(reg.Binding)
	if err != nil || len(rawBinding) != sha256.Size {
		t.Fatalf("invalid registration binding: %v", err)
	}
	rawNonce, err := base64.RawURLEncoding.Strict().DecodeString(reg.Nonce)
	if err != nil || len(rawNonce) != sha256.Size {
		t.Fatalf("invalid registration nonce: %v", err)
	}
	var binding, nonce [sha256.Size]byte
	copy(binding[:], rawBinding)
	copy(nonce[:], rawNonce)
	transcript := staffTunnelRegistrationSigningBytes(binding, nonce, reg.RegisterByMs, kx, sign)
	return d.signTranscriptHex(t, transcript)
}

type testEndpointKeys struct {
	kx       [staffTunnelKeyBytes]byte
	kxB64    string
	sign     [staffTunnelKeyBytes]byte
	signB64  string
	signPriv ed25519.PrivateKey
}

func newTestEndpointKeys(t *testing.T) testEndpointKeys {
	t.Helper()
	kxPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("X25519.GenerateKey: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	var keys testEndpointKeys
	copy(keys.kx[:], kxPriv.PublicKey().Bytes())
	keys.kxB64 = base64.RawURLEncoding.EncodeToString(keys.kx[:])
	copy(keys.sign[:], pub)
	keys.signB64 = base64.RawURLEncoding.EncodeToString(keys.sign[:])
	keys.signPriv = priv
	return keys
}

func (k testEndpointKeys) signEnvelope(t *testing.T, payload any) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal payload: %v", err)
	}
	sig := ed25519.Sign(k.signPriv, body)
	wire, err := json.Marshal(tunnel.Signed{
		Body:      base64.RawURLEncoding.EncodeToString(body),
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
	if err != nil {
		t.Fatalf("json.Marshal Signed: %v", err)
	}
	return wire
}

func defaultTestScope() MilepostScope {
	return MilepostScope{
		Destination: Destination{
			TenantID: 11,
			ClientID: 22,
			AgentID:  33,
		},
		StaffID: 44,
	}
}

func defaultTestConfig(t *testing.T) (StaffTunnelConfig, *tunnel.Relay) {
	t.Helper()
	auth, err := tunnel.NewAuthority()
	if err != nil {
		t.Fatalf("tunnel.NewAuthority: %v", err)
	}
	relay := tunnel.NewRelay()
	t.Cleanup(func() {
		_ = relay.Close()
	})
	return StaffTunnelConfig{
		Secret:           testStaffTunnelSecret,
		Scope:            defaultTestScope(),
		Authority:        auth,
		Relay:            relay,
		ViewerOrigin:     testStaffTunnelViewerOrigin,
		HostOrigin:       testStaffTunnelHostOrigin,
		HostSocketTarget: testStaffTunnelHostSocket,
	}, relay
}

func postStaffTunnelContext(
	t *testing.T,
	ctx context.Context,
	handler http.Handler,
	secret string,
	payload map[string]any,
) (int, staffTunnelResponse, map[string]any) {
	t.Helper()
	req := staffTunnelTestRequest(t, ctx, secret, payload)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return readStaffTunnelTestResponse(t, rec)
}

func staffTunnelTestRequest(t *testing.T, ctx context.Context, secret string, payload map[string]any) *http.Request {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, staffTunnelPath, bytes.NewReader(body))
	if ctx != nil {
		req = req.WithContext(ctx)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func readStaffTunnelTestResponse(t *testing.T, rec *httptest.ResponseRecorder) (int, staffTunnelResponse, map[string]any) {
	t.Helper()
	var parsed staffTunnelResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("json.Unmarshal response (%q): %v", rec.Body.String(), err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("json.Unmarshal map (%q): %v", rec.Body.String(), err)
	}
	if parsed.Protocol != staffTunnelProtocol {
		t.Fatalf("protocol = %q, want %q", parsed.Protocol, staffTunnelProtocol)
	}
	return rec.Code, parsed, rawMap
}

func postStaffTunnel(
	t *testing.T,
	handler http.Handler,
	payload map[string]any,
) (staffTunnelResponse, map[string]any) {
	t.Helper()
	code, resp, raw := postStaffTunnelContext(t, context.Background(), handler, testStaffTunnelSecret, payload)
	if code != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200 (resp=%+v)", code, resp)
	}
	return resp, raw
}

func startStaffTunnelPost(t *testing.T, ctx context.Context, h *StaffTunnelHandler, payload map[string]any) <-chan *httptest.ResponseRecorder {
	t.Helper()
	req := staffTunnelTestRequest(t, ctx, testStaffTunnelSecret, payload)
	results := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		results <- rec
	}()
	return results
}

func awaitStaffTunnelValue[T any](t *testing.T, results <-chan T, operation string) T {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case result := <-results:
		return result
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", operation)
		var zero T
		return zero
	}
}

func awaitStaffTunnelPost(t *testing.T, results <-chan *httptest.ResponseRecorder, operation string) (staffTunnelResponse, map[string]any) {
	t.Helper()
	rec := awaitStaffTunnelValue(t, results, operation)
	code, resp, raw := readStaffTunnelTestResponse(t, rec)
	if code != http.StatusOK {
		t.Fatalf("%s HTTP status = %d, want 200 (resp=%+v)", operation, code, resp)
	}
	return resp, raw
}

func baseOpPayload(scope MilepostScope, generation int64, op string, role Role) map[string]any {
	m := map[string]any{
		"protocol":   staffTunnelProtocol,
		"op":         op,
		"tenant_id":  scope.Destination.TenantID,
		"client_id":  scope.Destination.ClientID,
		"agent_id":   scope.Destination.AgentID,
		"generation": generation,
	}
	if !staffTunnelLeaseDeviceOp(op) {
		m["user_id"] = int64(scope.StaffID)
		m["role"] = string(role)
	}
	return m
}

func openTestStaffTunnelLease(t *testing.T, h *StaffTunnelHandler, scope MilepostScope, generation int64, dev testDeviceIdentity) staffTunnelResponse {
	t.Helper()
	nonce := make([]byte, staffTunnelKeyBytes)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	payload := baseOpPayload(scope, generation, "registration_open", "")
	payload["public_key"] = dev.pubHex
	payload["nonce"] = hex.EncodeToString(nonce)
	resp, _ := postStaffTunnel(t, h, payload)
	return resp
}

func testStaffTunnelPoll(t *testing.T, h *StaffTunnelHandler, scope MilepostScope, generation int64, dev testDeviceIdentity) map[string]any {
	t.Helper()
	opened := openTestStaffTunnelLease(t, h, scope, generation, dev)
	if opened.State != "opened" {
		t.Fatalf("expected registration open, got %s", opened.State)
	}
	payload := baseOpPayload(scope, generation, "poll", "")
	payload["public_key"] = dev.pubHex
	payload["lease"] = opened.Lease
	return payload
}

func assertExactJSONKeys(t *testing.T, raw map[string]any, wantKeys ...string) {
	t.Helper()
	if len(raw) != len(wantKeys) {
		t.Fatalf("response keys = %v (len %d), want %v (len %d)", raw, len(raw), wantKeys, len(wantKeys))
	}
	for _, k := range wantKeys {
		if _, ok := raw[k]; !ok {
			t.Fatalf("missing key %q in response %v", k, raw)
		}
	}
}

func decodeSID(t *testing.T, encoded string) [sessionIDBytes]byte {
	t.Helper()
	sid, ok := decodeCanonicalSessionID(encoded)
	if !ok {
		t.Fatalf("invalid canonical session ID %q", encoded)
	}
	return sid
}

func TestStaffTunnelConfigValidation(t *testing.T) {
	baseCfg, _ := defaultTestConfig(t)

	badConfigs := []struct {
		name   string
		mutate func(*StaffTunnelConfig)
	}{
		{name: "empty secret", mutate: func(c *StaffTunnelConfig) { c.Secret = "" }},
		{name: "zero secret", mutate: func(c *StaffTunnelConfig) { c.Secret = strings.Repeat("0", 64) }},
		{name: "uppercase secret", mutate: func(c *StaffTunnelConfig) { c.Secret = strings.ToUpper(testStaffTunnelSecret) }},
		{name: "short secret", mutate: func(c *StaffTunnelConfig) { c.Secret = testStaffTunnelSecret[:62] }},
		{name: "zero staff", mutate: func(c *StaffTunnelConfig) { c.Scope.StaffID = 0 }},
		{name: "negative tenant", mutate: func(c *StaffTunnelConfig) { c.Scope.Destination.TenantID = -1 }},
		{name: "zero client", mutate: func(c *StaffTunnelConfig) { c.Scope.Destination.ClientID = 0 }},
		{name: "zero agent", mutate: func(c *StaffTunnelConfig) { c.Scope.Destination.AgentID = 0 }},
		{name: "nil authority", mutate: func(c *StaffTunnelConfig) { c.Authority = nil }},
		{name: "uninitialized authority", mutate: func(c *StaffTunnelConfig) { c.Authority = &tunnel.Authority{} }},
		{name: "nil relay", mutate: func(c *StaffTunnelConfig) { c.Relay = nil }},
		{name: "empty viewer origin", mutate: func(c *StaffTunnelConfig) { c.ViewerOrigin = "" }},
		{name: "http viewer origin", mutate: func(c *StaffTunnelConfig) { c.ViewerOrigin = "http://portal.frontera.example" }},
		{name: "viewer trailing slash", mutate: func(c *StaffTunnelConfig) { c.ViewerOrigin = "https://portal.frontera.example/" }},
		{name: "viewer default port", mutate: func(c *StaffTunnelConfig) { c.ViewerOrigin = "https://portal.frontera.example:443" }},
		{name: "viewer reserved invalid domain", mutate: func(c *StaffTunnelConfig) { c.ViewerOrigin = "https://portal.invalid" }},
		{name: "wrong host origin", mutate: func(c *StaffTunnelConfig) { c.HostOrigin = "https://host.frontera.example" }},
		{name: "ws host socket", mutate: func(c *StaffTunnelConfig) { c.HostSocketTarget = "ws://relay-host.frontera.example" }},
		{name: "host socket trailing slash", mutate: func(c *StaffTunnelConfig) { c.HostSocketTarget = "wss://relay-host.frontera.example/" }},
		{name: "host socket reserved invalid", mutate: func(c *StaffTunnelConfig) { c.HostSocketTarget = "wss://frontera-host.invalid" }},
		{
			name: "self alias dns authority",
			mutate: func(c *StaffTunnelConfig) {
				c.ViewerOrigin = "https://portal.frontera.example"
				c.HostSocketTarget = "wss://portal.frontera.example"
			},
		},
		{
			name: "self alias loopback port",
			mutate: func(c *StaffTunnelConfig) {
				c.ViewerOrigin = "https://localhost:8443"
				c.HostSocketTarget = "wss://127.0.0.1:8443"
			},
		},
		{
			name: "self alias ipv6 loopback port",
			mutate: func(c *StaffTunnelConfig) {
				c.ViewerOrigin = "https://[::1]:9443"
				c.HostSocketTarget = "wss://localhost:9443"
			},
		},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseCfg
			tc.mutate(&cfg)
			h, err := NewStaffTunnelHandler(cfg)
			if err == nil || h != nil {
				if h != nil {
					_ = h.Shutdown(context.Background())
				}
				t.Fatalf("expected error for %s, got handler=%v err=%v", tc.name, h, err)
			}
		})
	}

	validHandler, err := NewStaffTunnelHandler(baseCfg)
	if err != nil {
		t.Fatalf("NewStaffTunnelHandler valid config: %v", err)
	}
	if err := validHandler.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestLaunchStampAfterWallRollback(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Shutdown(context.Background())
	dev := newTestDeviceIdentity(t)
	poll := testStaffTunnelPoll(t, h, cfg.Scope, 1, dev)
	postStaffTunnel(t, h, poll)
	connect := baseOpPayload(cfg.Scope, 1, "connect", RoleAdmin)
	connect["binding"] = dev.bindingHex
	postStaffTunnel(t, h, connect)
	want := clock.Now().Add(time.Second).UnixMilli()
	clock.mu.Lock()
	clock.wall = clock.wall.Add(-5 * time.Second)
	clock.mono += time.Second
	clock.mu.Unlock()
	rec := <-startStaffTunnelPost(t, context.Background(), h, poll)
	if !strings.Contains(rec.Body.String(), `"state":"launch"`) || rec.Header().Get("X-Frontera-Time-Ms") != fmt.Sprint(want) {
		t.Fatal("launch must use the advancing issuer time across a wall rollback")
	}
}

func TestStaffTunnelHTTPWireAndResponseGating(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatalf("newStaffTunnelHandler: %v", err)
	}
	defer func() { _ = h.Shutdown(context.Background()) }()

	srv := httptest.NewServer(h)
	defer srv.Close()

	// Real HTTP wire call for status -> waiting.
	statusBody, _ := json.Marshal(baseOpPayload(cfg.Scope, 1, "status", RoleAdmin))
	httpReq, err := http.NewRequest(http.MethodPost, srv.URL+staffTunnelPath, bytes.NewReader(statusBody))
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+cfg.Secret)
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := srv.Client().Do(httpReq)
	if err != nil {
		t.Fatalf("Client.Do: %v", err)
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("wire status code = %d, want 200", httpResp.StatusCode)
	}

	// Wrong path, wrong method, disallowed browser/proxy headers, bad auth, bad media type, extra JSON field.
	req404 := httptest.NewRequest(http.MethodPost, "/v1/milepost", bytes.NewReader(statusBody))
	req404.Header.Set("Authorization", "Bearer "+cfg.Secret)
	req404.Header.Set("Content-Type", "application/json")
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("wrong path code = %d, want 404", rec404.Code)
	}

	req405 := httptest.NewRequest(http.MethodGet, staffTunnelPath, nil)
	rec405 := httptest.NewRecorder()
	h.ServeHTTP(rec405, req405)
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET code = %d, want 405", rec405.Code)
	}

	req403 := httptest.NewRequest(http.MethodPost, staffTunnelPath, bytes.NewReader(statusBody))
	req403.Header.Set("Authorization", "Bearer "+cfg.Secret)
	req403.Header.Set("Content-Type", "application/json")
	req403.Header.Set("Origin", cfg.ViewerOrigin)
	rec403 := httptest.NewRecorder()
	h.ServeHTTP(rec403, req403)
	if rec403.Code != http.StatusForbidden {
		t.Fatalf("Origin header code = %d, want 403", rec403.Code)
	}

	code401, resp401, raw401 := postStaffTunnelContext(t, context.Background(), h, strings.Repeat("f", 64), baseOpPayload(cfg.Scope, 1, "status", RoleAdmin))
	if code401 != http.StatusUnauthorized || resp401.State != staffTunnelUnavailableState {
		t.Fatalf("bad secret = (%d, %+v), want 401 unavailable", code401, resp401)
	}
	assertExactJSONKeys(t, raw401, "protocol", "state")

	extraPayload := baseOpPayload(cfg.Scope, 1, "status", RoleAdmin)
	extraPayload["extra"] = "nope"
	code400, resp400, raw400 := postStaffTunnelContext(t, context.Background(), h, cfg.Secret, extraPayload)
	if code400 != http.StatusBadRequest || resp400.State != staffTunnelUnavailableState {
		t.Fatalf("extra field = (%d, %+v), want 400 unavailable", code400, resp400)
	}
	assertExactJSONKeys(t, raw400, "protocol", "state")

	// Direct response-gating validation against malformed internal responses and role-swapped bootstraps.
	rawSID := [sessionIDBytes]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	rawBind := sha256.Sum256([]byte("binding"))
	rawCtrl := sha256.Sum256([]byte("ctrl"))
	rawMedia := sha256.Sum256([]byte("media"))
	hostBoot := &staffTunnelBootstrap{
		Role:               string(tunnel.RoleHost),
		SID:                base64.RawURLEncoding.EncodeToString(rawSID[:]),
		Binding:            base64.RawURLEncoding.EncodeToString(rawBind[:]),
		Purpose:            tunnel.PurposeStaff,
		ViewerOrigin:       cfg.ViewerOrigin,
		HostOrigin:         cfg.HostOrigin,
		SourceOrigin:       cfg.HostOrigin,
		SocketTarget:       cfg.HostSocketTarget,
		AuthorityPublicKey: h.authorityPubB64,
		HardExpiryMs:       clock.Now().Add(time.Minute).UnixMilli(),
		Tickets: staffTunnelTickets{
			Control: base64.RawURLEncoding.EncodeToString(rawCtrl[:]),
			Media:   base64.RawURLEncoding.EncodeToString(rawMedia[:]),
		},
	}

	if got := h.sanitizeResponse(staffTunnelRequest{milepostRequest: milepostRequest{op: "viewer"}}, staffTunnelResponse{State: "connected", Bootstrap: hostBoot}); got.State != staffTunnelUnavailableState || got.Bootstrap != nil {
		t.Fatalf("viewer accepted host bootstrap: %+v", got)
	}
	if got := h.sanitizeResponse(staffTunnelRequest{milepostRequest: milepostRequest{op: "register_host"}}, staffTunnelResponse{
		State:     "connected",
		Session:   hostBoot.SID,
		Bootstrap: hostBoot,
	}); got.State != staffTunnelUnavailableState || got.Bootstrap != nil || got.Session != "" {
		t.Fatalf("register_host accepted stray flat session field: %+v", got)
	}
	if got := h.sanitizeResponse(staffTunnelRequest{milepostRequest: milepostRequest{op: "poll"}}, staffTunnelResponse{
		State:   "registered",
		Attempt: strings.Repeat("a", 32),
	}); got.State != staffTunnelUnavailableState || got.Attempt != "" {
		t.Fatalf("poll registered accepted stray attempt: %+v", got)
	}
	if got := h.sanitizeResponse(staffTunnelRequest{milepostRequest: milepostRequest{op: "progress"}}, staffTunnelResponse{
		State:   "pending",
		Attempt: strings.Repeat("a", 32),
	}); got.State != staffTunnelUnavailableState || got.Attempt != "" {
		t.Fatalf("progress pending accepted stray attempt: %+v", got)
	}
	if got := h.sanitizeResponse(staffTunnelRequest{milepostRequest: milepostRequest{op: "challenge_media"}}, staffTunnelResponse{
		State:     "renewal",
		StaffID:   cfg.Scope.StaffID,
		Challenge: "deadbeef",
	}); got.State != staffTunnelUnavailableState || got.StaffID != 0 || got.Challenge != "" {
		t.Fatalf("challenge_media accepted stray user_id: %+v", got)
	}
	if got := h.sanitizeResponse(staffTunnelRequest{milepostRequest: milepostRequest{op: "register_host"}}, staffTunnelResponse{State: "connected", Bootstrap: hostBoot}); got.State != "connected" || got.Bootstrap == nil || got.Bootstrap.Role != "host" {
		t.Fatalf("valid host bootstrap rejected: %+v", got)
	}
	expiredHost := *hostBoot
	expiredHost.HardExpiryMs = clock.Now().UnixMilli()
	hostRequest := staffTunnelRequest{milepostRequest: milepostRequest{op: "register_host"}}
	if got := h.sanitizeResponse(hostRequest, staffTunnelResponse{State: "connected", Bootstrap: &expiredHost}); got.State != staffTunnelUnavailableState {
		t.Fatalf("expired bootstrap allowed: %+v", got)
	}

	reg := &staffTunnelRegistrationResponse{
		Binding:            hostBoot.Binding,
		Nonce:              hostBoot.Tickets.Control,
		RegisterByMs:       clock.Now().Add(time.Second).UnixMilli(),
		AuthorityPublicKey: h.authorityPubB64,
		HardExpiryMs:       hostBoot.HardExpiryMs,
		ViewerOrigin:       cfg.ViewerOrigin,
		HostOrigin:         cfg.HostOrigin,
		HostSocketTarget:   cfg.HostSocketTarget,
	}
	proveReq := staffTunnelRequest{milepostRequest: milepostRequest{op: "prove"}}
	proveResp := staffTunnelResponse{
		State: "register_required", Attempt: strings.Repeat("ab", milepostAttemptBytes),
		Session: hostBoot.SID, Registration: reg,
	}
	if got := h.sanitizeResponse(proveReq, proveResp); got.State != "register_required" {
		t.Fatalf("fresh registration rejected: %+v", got)
	}
	reg.RegisterByMs = clock.Now().UnixMilli()
	if got := h.sanitizeResponse(proveReq, proveResp); got.State != staffTunnelUnavailableState {
		t.Fatalf("expired registration allowed: %+v", got)
	}

	enrollment := Enrollment{Destination: cfg.Scope.Destination, Generation: 1, DeviceKeyHash: rawBind}
	pollReq := staffTunnelRequest{milepostRequest: milepostRequest{op: "poll", enrollment: enrollment}}
	renewReq := staffTunnelRequest{milepostRequest: milepostRequest{
		op: "challenge_media", enrollment: enrollment, session: hostBoot.SID,
	}}
	launchChallenge := DeviceChallenge{
		Operation: LaunchDeviceProof, StaffID: cfg.Scope.StaffID, Enrollment: enrollment, Nonce: rawCtrl,
	}
	renewChallenge := launchChallenge
	renewChallenge.Operation, renewChallenge.SessionID = RenewDeviceProof, rawSID
	badScope := launchChallenge
	badScope.Enrollment.Generation++
	zeroNonce := renewChallenge
	zeroNonce.Nonce = [sha256.Size]byte{}
	badSession := renewChallenge
	badSession.SessionID[0]++
	encode := func(c DeviceChallenge) string { return hex.EncodeToString(c.SigningBytes()) }
	for _, tc := range []struct {
		name, challenge string
		req             staffTunnelRequest
		valid           bool
	}{
		{"launch", encode(launchChallenge), pollReq, true},
		{"renewal", encode(renewChallenge), renewReq, true},
		{"short challenge", "deadbeef", pollReq, false},
		{"uppercase challenge", strings.ToUpper(encode(launchChallenge)), pollReq, false},
		{"wrong launch operation", encode(renewChallenge), pollReq, false},
		{"wrong renewal operation", encode(launchChallenge), renewReq, false},
		{"wrong enrollment scope", encode(badScope), pollReq, false},
		{"wrong renewal session", encode(badSession), renewReq, false},
		{"zero nonce", encode(zeroNonce), renewReq, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := staffTunnelResponse{State: "renewal", Challenge: tc.challenge}
			if tc.req.op == "poll" {
				response.State, response.Attempt, response.StaffID, response.Role = "launch", proveResp.Attempt, cfg.Scope.StaffID, RoleAdmin
			}
			got := h.sanitizeResponse(tc.req, response)
			if tc.valid && (got.State != response.State || got.Challenge != tc.challenge) ||
				!tc.valid && (got.State != staffTunnelUnavailableState || got.Challenge != "") {
				t.Fatalf("challenge response = %+v, valid = %t", got, tc.valid)
			}
		})
	}

}

func TestStaffTunnelFullLifecycleRenewAndConfirmedStop(t *testing.T) {
	testStaffTunnelRenewAndStop(t, false)
}

func TestConsoleLockKeepsSignedStopReceipt(t *testing.T) {
	testStaffTunnelRenewAndStop(t, true)
}

func testStaffTunnelRenewAndStop(t *testing.T, reportLock bool) {
	cfg, relay := defaultTestConfig(t)
	h, err := NewStaffTunnelHandler(cfg)
	if err != nil {
		t.Fatalf("NewStaffTunnelHandler: %v", err)
	}
	defer func() { _ = h.Shutdown(context.Background()) }()

	dev := newTestDeviceIdentity(t)
	const gen = int64(7)

	// 1. status -> waiting
	resp, raw := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, gen, "status", RoleAdmin))
	if resp.State != "waiting" {
		t.Fatalf("status = %q, want waiting", resp.State)
	}
	assertExactJSONKeys(t, raw, "protocol", "state")

	// 2. idle poll -> registered
	pollPayload := testStaffTunnelPoll(t, h, cfg.Scope, gen, dev)
	resp, raw = postStaffTunnel(t, h, pollPayload)
	if resp.State != "registered" {
		t.Fatalf("poll = %q, want registered", resp.State)
	}
	assertExactJSONKeys(t, raw, "protocol", "state")

	// 3. status -> ready(binding)
	resp, raw = postStaffTunnel(t, h, baseOpPayload(cfg.Scope, gen, "status", RoleAdmin))
	if resp.State != "ready" || resp.Binding != dev.bindingHex {
		t.Fatalf("status = %+v, want ready binding=%s", resp, dev.bindingHex)
	}
	assertExactJSONKeys(t, raw, "protocol", "state", "binding")

	// 4. connect -> pending(attempt)
	connectPayload := baseOpPayload(cfg.Scope, gen, "connect", RoleTech)
	connectPayload["binding"] = dev.bindingHex
	resp, raw = postStaffTunnel(t, h, connectPayload)
	if resp.State != "pending" || len(resp.Attempt) != 32 {
		t.Fatalf("connect = %+v, want pending with 32-hex attempt", resp)
	}
	assertExactJSONKeys(t, raw, "protocol", "state", "attempt")
	attemptHex := resp.Attempt

	// Duplicate connect rejected without disturbing active attempt.
	dupResp, _ := postStaffTunnel(t, h, connectPayload)
	if dupResp.State != staffTunnelUnavailableState {
		t.Fatalf("concurrent connect = %q, want unavailable", dupResp.State)
	}

	// progress before prove -> pending (no extra fields).
	progPayload := baseOpPayload(cfg.Scope, gen, "progress", RoleTech)
	progPayload["binding"] = dev.bindingHex
	progPayload["attempt"] = attemptHex
	resp, raw = postStaffTunnel(t, h, progPayload)
	if resp.State != "pending" {
		t.Fatalf("progress before prove = %q, want pending", resp.State)
	}
	assertExactJSONKeys(t, raw, "protocol", "state")

	// 5. poll -> launch(attempt, user_id, role, challenge)
	resp, raw = postStaffTunnel(t, h, pollPayload)
	if resp.State != "launch" || resp.Attempt != attemptHex || resp.StaffID != cfg.Scope.StaffID || resp.Role != RoleTech || resp.Challenge == "" {
		t.Fatalf("poll launch = %+v", resp)
	}
	assertExactJSONKeys(t, raw, "protocol", "state", "attempt", "user_id", "role", "challenge")
	launchSig := dev.signHexChallenge(t, resp.Challenge)

	// 6. prove -> register_required(attempt, session, registration), no tickets, not yet authorized.
	provePayload := baseOpPayload(cfg.Scope, gen, "prove", RoleTech)
	provePayload["public_key"] = dev.pubHex
	provePayload["attempt"] = attemptHex
	provePayload["signature"] = launchSig
	resp, raw = postStaffTunnel(t, h, provePayload)
	if resp.State != "register_required" || resp.Attempt != attemptHex || resp.Registration == nil {
		t.Fatalf("prove = %+v, want register_required", resp)
	}
	assertExactJSONKeys(t, raw, "protocol", "state", "attempt", "session", "registration")
	sidStr := resp.Session
	sid := decodeSID(t, sidStr)
	regInfo := resp.Registration
	if regInfo.ViewerOrigin != cfg.ViewerOrigin || regInfo.HostOrigin != cfg.HostOrigin || regInfo.HostSocketTarget != cfg.HostSocketTarget {
		t.Fatalf("unexpected registration origins: %+v", regInfo)
	}

	// Session must not be in relay or authorized before register_host; viewer must be refused; poll must return idle registered.
	if relay.Lookup(sid) != nil {
		t.Fatal("session added to relay prematurely before register_host")
	}
	resp, raw = postStaffTunnel(t, h, progPayload)
	if resp.State != "pending" {
		t.Fatalf("progress before register_host = %q, want pending", resp.State)
	}
	assertExactJSONKeys(t, raw, "protocol", "state")

	viewerKeys := newTestEndpointKeys(t)
	viewerPayload := baseOpPayload(cfg.Scope, gen, "viewer", RoleTech)
	viewerPayload["binding"] = dev.bindingHex
	viewerPayload["attempt"] = attemptHex
	viewerPayload["kx"] = viewerKeys.kxB64
	viewerPayload["sign"] = viewerKeys.signB64
	if earlyViewer, _ := postStaffTunnel(t, h, viewerPayload); earlyViewer.State != staffTunnelUnavailableState {
		t.Fatalf("viewer before register_host = %+v, want unavailable", earlyViewer)
	}
	if postProvePoll, pollRaw := postStaffTunnel(t, h, pollPayload); postProvePoll.State != "registered" {
		t.Fatalf("poll after prove = %+v, want registered", postProvePoll)
	} else {
		assertExactJSONKeys(t, pollRaw, "protocol", "state")
	}

	// 7. register_host -> connected(host bootstrap only).
	hostKeys := newTestEndpointKeys(t)
	regHostSig := dev.signHostRegistration(t, regInfo, hostKeys.kx, hostKeys.sign)
	regHostPayload := baseOpPayload(cfg.Scope, gen, "register_host", RoleTech)
	regHostPayload["public_key"] = dev.pubHex
	regHostPayload["attempt"] = attemptHex
	regHostPayload["session"] = sidStr
	regHostPayload["kx"] = hostKeys.kxB64
	regHostPayload["sign"] = hostKeys.signB64
	regHostPayload["signature"] = regHostSig
	resp, raw = postStaffTunnel(t, h, regHostPayload)
	if resp.State != "connected" || resp.Bootstrap == nil {
		t.Fatalf("register_host = %+v, want connected", resp)
	}
	assertExactJSONKeys(t, raw, "protocol", "state", "bootstrap")
	hostBoot := resp.Bootstrap
	if hostBoot.Role != "host" || hostBoot.SID != sidStr || hostBoot.Binding != regInfo.Binding ||
		hostBoot.SourceOrigin != cfg.HostOrigin || hostBoot.SocketTarget != cfg.HostSocketTarget ||
		hostBoot.HardExpiryMs != regInfo.HardExpiryMs {
		t.Fatalf("unexpected host bootstrap: %+v", hostBoot)
	}

	// Verify no premature manifest or lease when only host is registered.
	sess := relay.Lookup(sid)
	if sess == nil {
		t.Fatal("session missing from relay after register_host")
	}
	if _, err := sess.SignedManifest(); !errors.Is(err, tunnel.ErrManifestNotReady) {
		t.Fatalf("SignedManifest before viewer = %v, want ErrManifestNotReady", err)
	}
	if _, err := sess.IssueChallenge(tunnel.RoleHost, time.Now()); !errors.Is(err, tunnel.ErrSessionNotActive) {
		t.Fatalf("IssueChallenge before viewer/admit = %v, want ErrSessionNotActive", err)
	}
	if sess.CanForward(time.Now()) {
		t.Fatal("CanForward true before viewer/admit/leases")
	}

	// 8. progress -> authorized
	resp, raw = postStaffTunnel(t, h, progPayload)
	if resp.State != "authorized" {
		t.Fatalf("progress after register_host = %q, want authorized", resp.State)
	}
	assertExactJSONKeys(t, raw, "protocol", "state")

	// 9. viewer -> connected(viewer bootstrap only, exact wss:// + viewer authority).
	before := sess.Status(h.now()).IssuerTime.UnixMilli()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, staffTunnelTestRequest(t, context.Background(), cfg.Secret, viewerPayload))
	_, resp, raw = readStaffTunnelTestResponse(t, rec)
	var stamp int64
	if _, err := fmt.Sscan(rec.Header().Get("X-Frontera-Time-Ms"), &stamp); err != nil ||
		stamp < before || stamp > sess.Status(h.now()).IssuerTime.UnixMilli() {
		t.Fatal("viewer stamp outside session issuer interval")
	}
	if resp.State != "connected" || resp.Bootstrap == nil {
		t.Fatalf("viewer = %+v, want connected", resp)
	}
	assertExactJSONKeys(t, raw, "protocol", "state", "bootstrap")
	viewerBoot := resp.Bootstrap
	if viewerBoot.Role != "viewer" || viewerBoot.SID != sidStr || viewerBoot.Binding != regInfo.Binding ||
		viewerBoot.SourceOrigin != cfg.ViewerOrigin || viewerBoot.SocketTarget != testStaffTunnelViewerSocket ||
		viewerBoot.Tickets.Control == hostBoot.Tickets.Control || viewerBoot.Tickets.Media == hostBoot.Tickets.Media {
		t.Fatalf("unexpected viewer bootstrap: %+v", viewerBoot)
	}

	// Still no premature lease before all 4 lanes admit!
	manifestDigest, err := sess.ManifestDigestString()
	if err != nil {
		t.Fatalf("ManifestDigestString: %v", err)
	}
	if _, err := sess.IssueChallenge(tunnel.RoleViewer, time.Now()); !errors.Is(err, tunnel.ErrSessionNotActive) {
		t.Fatalf("IssueChallenge before all lanes admitted = %v, want ErrSessionNotActive", err)
	}

	// Admit all 4 lanes and acquire short leases for both roles.
	now := time.Now()
	if err := sess.Admit(tunnel.RoleHost, tunnel.LaneControl, hostBoot.Tickets.Control, now); err != nil {
		t.Fatalf("Admit host control: %v", err)
	}
	if err := sess.Admit(tunnel.RoleHost, tunnel.LaneMedia, hostBoot.Tickets.Media, now); err != nil {
		t.Fatalf("Admit host media: %v", err)
	}
	if err := sess.Admit(tunnel.RoleViewer, tunnel.LaneControl, viewerBoot.Tickets.Control, now); err != nil {
		t.Fatalf("Admit viewer control: %v", err)
	}
	if _, err := sess.IssueChallenge(tunnel.RoleHost, time.Now()); !errors.Is(err, tunnel.ErrSessionNotActive) {
		t.Fatalf("IssueChallenge with 3/4 lanes = %v, want ErrSessionNotActive", err)
	}
	if err := sess.Admit(tunnel.RoleViewer, tunnel.LaneMedia, viewerBoot.Tickets.Media, time.Now()); err != nil {
		t.Fatalf("Admit viewer media: %v", err)
	}

	for _, item := range []struct {
		role tunnel.Role
		keys testEndpointKeys
	}{
		{role: tunnel.RoleHost, keys: hostKeys},
		{role: tunnel.RoleViewer, keys: viewerKeys},
	} {
		nonce, err := sess.IssueChallenge(item.role, time.Now())
		if err != nil {
			t.Fatalf("IssueChallenge(%s): %v", item.role, err)
		}
		chBytes := item.keys.signEnvelope(t, tunnel.LeaseChallenge{
			Type:   tunnel.TypeChallenge,
			Digest: manifestDigest,
			Role:   item.role,
			Seq:    1,
			Nonce:  nonce,
		})
		if _, err := sess.IssueLease(item.role, chBytes, time.Now()); err != nil {
			t.Fatalf("IssueLease(%s): %v", item.role, err)
		}
	}
	if !sess.CanForward(time.Now()) {
		t.Fatal("expected CanForward true after 4 lanes admitted and both leases issued")
	}

	// 10. challenge_media -> renewal(challenge), renew_media -> renewed.
	_, _ = postStaffTunnel(t, h, pollPayload)
	chMediaPayload := baseOpPayload(cfg.Scope, gen, "challenge_media", RoleTech)
	chMediaPayload["public_key"] = dev.pubHex
	chMediaPayload["attempt"] = attemptHex
	chMediaPayload["session"] = sidStr
	resp, raw = postStaffTunnel(t, h, chMediaPayload)
	if resp.State != "renewal" || resp.Challenge == "" {
		t.Fatalf("challenge_media = %+v, want renewal", resp)
	}
	assertExactJSONKeys(t, raw, "protocol", "state", "challenge")
	firstRenewalChallenge := resp.Challenge
	renewSig := dev.signHexChallenge(t, firstRenewalChallenge)

	renewPayload := baseOpPayload(cfg.Scope, gen, "renew_media", RoleTech)
	renewPayload["public_key"] = dev.pubHex
	renewPayload["attempt"] = attemptHex
	renewPayload["session"] = sidStr
	renewPayload["signature"] = renewSig
	resp, raw = postStaffTunnel(t, h, renewPayload)
	if resp.State != "renewed" {
		t.Fatalf("renew_media = %+v, want renewed", resp)
	}
	assertExactJSONKeys(t, raw, "protocol", "state")

	// Replay of spent renewal signature fails without killing active session; fresh renewal succeeds.
	if replayRenew, _ := postStaffTunnel(t, h, renewPayload); replayRenew.State != staffTunnelUnavailableState {
		t.Fatalf("replayed renew_media = %+v, want unavailable", replayRenew)
	}
	resp2, _ := postStaffTunnel(t, h, chMediaPayload)
	if resp2.State != "renewal" || resp2.Challenge == "" || resp2.Challenge == firstRenewalChallenge {
		t.Fatalf("rotated challenge_media = %+v", resp2)
	}
	renewPayload["signature"] = dev.signHexChallenge(t, resp2.Challenge)
	if resp3, _ := postStaffTunnel(t, h, renewPayload); resp3.State != "renewed" {
		t.Fatalf("second renew_media = %+v, want renewed", resp3)
	}

	// 11. stop with real host signed StopConfirmation -> stop_confirmed, plus cached receipt retry.
	if reportLock {
		if got, _ := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, gen, "console_locked", "")); got.State != "locked" {
			t.Fatalf("lock report = %q", got.State)
		}
	}
	stopPayload := baseOpPayload(cfg.Scope, gen, "stop", RoleTech)
	stopPayload["binding"] = dev.bindingHex
	stopPayload["attempt"] = attemptHex

	stopCh := startStaffTunnelPost(t, context.Background(), h, stopPayload)

	deadline := time.Now().Add(2 * time.Second)
	var stopNoticeWire []byte
	for time.Now().Before(deadline) {
		var ok bool
		stopNoticeWire, ok = sess.StopNotification()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(stopNoticeWire) == 0 {
		t.Fatal("timed out waiting for session StopNotification")
	}
	var signedStop tunnel.Signed
	if err := json.Unmarshal(stopNoticeWire, &signedStop); err != nil {
		t.Fatalf("json.Unmarshal signed stop: %v", err)
	}
	stopBody, err := base64.RawURLEncoding.Strict().DecodeString(signedStop.Body)
	if err != nil {
		t.Fatalf("decode stop body: %v", err)
	}
	var notice tunnel.StopNotice
	if err := json.Unmarshal(stopBody, &notice); err != nil {
		t.Fatalf("json.Unmarshal StopNotice: %v", err)
	}
	confirmWire := hostKeys.signEnvelope(t, tunnel.StopConfirmation{
		Type:      tunnel.TypeStopped,
		Digest:    notice.Digest,
		Challenge: notice.Challenge,
	})
	if _, err := sess.ConfirmStop(confirmWire, time.Now()); err != nil {
		t.Fatalf("ConfirmStop: %v", err)
	}

	gotStop, stopRaw := awaitStaffTunnelPost(t, stopCh, "confirmed Stop")
	if gotStop.State != "stop_confirmed" {
		t.Fatalf("stop = %+v, want stop_confirmed", gotStop)
	}
	assertExactJSONKeys(t, stopRaw, "protocol", "state")

	// Cached receipt returns truthful stop_confirmed on retry for exact attempt/identity.
	retryStop, retryRaw := postStaffTunnel(t, h, stopPayload)
	if retryStop.State != "stop_confirmed" {
		t.Fatalf("cached stop retry = %+v, want stop_confirmed", retryStop)
	}
	assertExactJSONKeys(t, retryRaw, "protocol", "state")
}

func TestStaffTunnelScopeIdentityMismatchFailedProofAndReplay(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	h, err := NewStaffTunnelHandler(cfg)
	if err != nil {
		t.Fatalf("NewStaffTunnelHandler: %v", err)
	}
	defer func() { _ = h.Shutdown(context.Background()) }()

	dev := newTestDeviceIdentity(t)
	otherDev := newTestDeviceIdentity(t)
	const gen = int64(3)
	fakeAttempt := strings.Repeat("ab", milepostAttemptBytes)

	// Wrong-order calls before device polls online.
	connectPayload := baseOpPayload(cfg.Scope, gen, "connect", RoleAdmin)
	connectPayload["binding"] = dev.bindingHex
	if r, _ := postStaffTunnel(t, h, connectPayload); r.State != staffTunnelUnavailableState {
		t.Fatalf("connect before poll = %+v, want unavailable", r)
	}

	// Out-of-scope poll and status must return vague unavailable and not bind.
	badTenantPoll := baseOpPayload(cfg.Scope, gen, "poll", "")
	badTenantPoll["tenant_id"] = cfg.Scope.Destination.TenantID + 1
	badTenantPoll["public_key"] = dev.pubHex
	badTenantPoll["lease"] = strings.Repeat("2b", staffTunnelKeyBytes)
	if r, _ := postStaffTunnel(t, h, badTenantPoll); r.State != staffTunnelUnavailableState {
		t.Fatalf("bad tenant poll = %+v", r)
	}
	badStaffStatus := baseOpPayload(cfg.Scope, gen, "status", RoleAdmin)
	badStaffStatus["user_id"] = int64(cfg.Scope.StaffID + 1)
	if r, _ := postStaffTunnel(t, h, badStaffStatus); r.State != staffTunnelUnavailableState {
		t.Fatalf("bad staff status = %+v, want unavailable", r)
	}

	// Bind legitimate device.
	pollPayload := testStaffTunnelPoll(t, h, cfg.Scope, gen, dev)
	if r, _ := postStaffTunnel(t, h, pollPayload); r.State != "registered" {
		t.Fatalf("poll = %+v", r)
	}

	// Key substitution on same generation rejected without rebinding.
	substPoll := baseOpPayload(cfg.Scope, gen, "poll", "")
	substPoll["public_key"] = otherDev.pubHex
	substPoll["lease"] = pollPayload["lease"]
	if r, _ := postStaffTunnel(t, h, substPoll); r.State != staffTunnelUnavailableState {
		t.Fatalf("key substitution poll = %+v, want unavailable", r)
	}
	if st, _ := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, gen, "status", RoleAdmin)); st.State != "ready" || st.Binding != dev.bindingHex {
		t.Fatalf("status after substitution attempt = %+v", st)
	}

	// Wrong-order prove before connect.
	earlyProve := baseOpPayload(cfg.Scope, gen, "prove", RoleAdmin)
	earlyProve["public_key"] = dev.pubHex
	earlyProve["attempt"] = fakeAttempt
	earlyProve["signature"] = strings.Repeat("12", deviceSigBytes)
	if r, _ := postStaffTunnel(t, h, earlyProve); r.State != staffTunnelUnavailableState {
		t.Fatalf("prove before connect = %+v", r)
	}

	// Connect with wrong binding rejected; valid connect succeeds.
	wrongBindConnect := baseOpPayload(cfg.Scope, gen, "connect", RoleAdmin)
	wrongBindConnect["binding"] = otherDev.bindingHex
	if r, _ := postStaffTunnel(t, h, wrongBindConnect); r.State != staffTunnelUnavailableState {
		t.Fatalf("wrong binding connect = %+v", r)
	}
	connResp, _ := postStaffTunnel(t, h, connectPayload)
	if connResp.State != "pending" {
		t.Fatalf("connect = %+v", connResp)
	}
	attemptHex := connResp.Attempt

	launchResp, _ := postStaffTunnel(t, h, pollPayload)
	if launchResp.State != "launch" {
		t.Fatalf("poll launch = %+v", launchResp)
	}
	validLaunchSig := dev.signHexChallenge(t, launchResp.Challenge)
	wrongDevLaunchSig := otherDev.signHexChallenge(t, launchResp.Challenge)

	// Failed prove (bad signature, wrong role, wrong attempt, wrong staff) must not redeem or kill attempt.
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "bad signature", mutate: func(m map[string]any) { m["signature"] = wrongDevLaunchSig }},
		{name: "wrong role", mutate: func(m map[string]any) { m["role"] = string(RoleTech) }},
		{name: "wrong attempt", mutate: func(m map[string]any) { m["attempt"] = fakeAttempt }},
		{name: "wrong staff", mutate: func(m map[string]any) { m["user_id"] = int64(cfg.Scope.StaffID + 9) }},
		{name: "wrong public key", mutate: func(m map[string]any) { m["public_key"] = otherDev.pubHex }},
	} {
		p := baseOpPayload(cfg.Scope, gen, "prove", RoleAdmin)
		p["public_key"] = dev.pubHex
		p["attempt"] = attemptHex
		p["signature"] = validLaunchSig
		tc.mutate(p)
		if r, _ := postStaffTunnel(t, h, p); r.State != staffTunnelUnavailableState {
			t.Fatalf("prove (%s) = %+v, want unavailable", tc.name, r)
		}
	}

	// Valid prove still succeeds!
	provePayload := baseOpPayload(cfg.Scope, gen, "prove", RoleAdmin)
	provePayload["public_key"] = dev.pubHex
	provePayload["attempt"] = attemptHex
	provePayload["signature"] = validLaunchSig
	proveResp, _ := postStaffTunnel(t, h, provePayload)
	if proveResp.State != "register_required" {
		t.Fatalf("valid prove after bad proofs = %+v", proveResp)
	}
	sidStr := proveResp.Session

	// Replay prove rejected without killing attempt.
	if r, _ := postStaffTunnel(t, h, provePayload); r.State != staffTunnelUnavailableState {
		t.Fatalf("replayed prove = %+v", r)
	}

	// Wrong-order challenge_media / renew_media before register_host rejected without killing attempt.
	chBeforeHost := baseOpPayload(cfg.Scope, gen, "challenge_media", RoleAdmin)
	chBeforeHost["public_key"] = dev.pubHex
	chBeforeHost["attempt"] = attemptHex
	chBeforeHost["session"] = sidStr
	if r, _ := postStaffTunnel(t, h, chBeforeHost); r.State != staffTunnelUnavailableState {
		t.Fatalf("challenge_media before register_host = %+v", r)
	}

	// Failed register_host signature and mismatched session/role rejected; valid register_host succeeds.
	hostKeys := newTestEndpointKeys(t)
	goodRegSig := dev.signHostRegistration(t, proveResp.Registration, hostKeys.kx, hostKeys.sign)
	badRegSig := otherDev.signHostRegistration(t, proveResp.Registration, hostKeys.kx, hostKeys.sign)

	badRegHost := baseOpPayload(cfg.Scope, gen, "register_host", RoleAdmin)
	badRegHost["public_key"] = dev.pubHex
	badRegHost["attempt"] = attemptHex
	badRegHost["session"] = sidStr
	badRegHost["kx"] = hostKeys.kxB64
	badRegHost["sign"] = hostKeys.signB64
	badRegHost["signature"] = badRegSig
	if r, _ := postStaffTunnel(t, h, badRegHost); r.State != staffTunnelUnavailableState {
		t.Fatalf("bad sig register_host = %+v", r)
	}

	goodRegHost := baseOpPayload(cfg.Scope, gen, "register_host", RoleAdmin)
	goodRegHost["public_key"] = dev.pubHex
	goodRegHost["attempt"] = attemptHex
	goodRegHost["session"] = sidStr
	goodRegHost["kx"] = hostKeys.kxB64
	goodRegHost["sign"] = hostKeys.signB64
	goodRegHost["signature"] = goodRegSig
	if r, _ := postStaffTunnel(t, h, goodRegHost); r.State != "connected" || r.Bootstrap == nil || r.Bootstrap.Role != "host" {
		t.Fatalf("valid register_host = %+v", r)
	}

	// Replay register_host rejected without killing healthy attempt.
	if r, _ := postStaffTunnel(t, h, goodRegHost); r.State != staffTunnelUnavailableState {
		t.Fatalf("replayed register_host = %+v", r)
	}

	// Viewer reusing host key rejected without killing healthy attempt; valid viewer succeeds; replay viewer rejected.
	collideViewer := baseOpPayload(cfg.Scope, gen, "viewer", RoleAdmin)
	collideViewer["binding"] = dev.bindingHex
	collideViewer["attempt"] = attemptHex
	collideViewer["kx"] = hostKeys.kxB64
	collideViewer["sign"] = newTestEndpointKeys(t).signB64
	if r, _ := postStaffTunnel(t, h, collideViewer); r.State != staffTunnelUnavailableState {
		t.Fatalf("colliding key viewer = %+v", r)
	}

	viewerKeys := newTestEndpointKeys(t)
	goodViewer := baseOpPayload(cfg.Scope, gen, "viewer", RoleAdmin)
	goodViewer["binding"] = dev.bindingHex
	goodViewer["attempt"] = attemptHex
	goodViewer["kx"] = viewerKeys.kxB64
	goodViewer["sign"] = viewerKeys.signB64
	if r, _ := postStaffTunnel(t, h, goodViewer); r.State != "connected" || r.Bootstrap == nil || r.Bootstrap.Role != "viewer" {
		t.Fatalf("valid viewer = %+v", r)
	}
	if r, _ := postStaffTunnel(t, h, goodViewer); r.State != staffTunnelUnavailableState {
		t.Fatalf("replayed viewer = %+v", r)
	}

	// Mismatched role/binding/user on stop must NOT stop the healthy session.
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "wrong role", mutate: func(m map[string]any) { m["role"] = string(RoleTech) }},
		{name: "wrong binding", mutate: func(m map[string]any) { m["binding"] = otherDev.bindingHex }},
		{name: "wrong user", mutate: func(m map[string]any) { m["user_id"] = int64(cfg.Scope.StaffID + 1) }},
		{name: "wrong client", mutate: func(m map[string]any) { m["client_id"] = cfg.Scope.Destination.ClientID + 1 }},
		{name: "wrong attempt", mutate: func(m map[string]any) { m["attempt"] = fakeAttempt }},
	} {
		sp := baseOpPayload(cfg.Scope, gen, "stop", RoleAdmin)
		sp["binding"] = dev.bindingHex
		sp["attempt"] = attemptHex
		tc.mutate(sp)
		if r, _ := postStaffTunnel(t, h, sp); r.State != staffTunnelUnavailableState {
			t.Fatalf("mismatched stop (%s) = %+v", tc.name, r)
		}
	}

	// Progress remains authorized!
	progPayload := baseOpPayload(cfg.Scope, gen, "progress", RoleAdmin)
	progPayload["binding"] = dev.bindingHex
	progPayload["attempt"] = attemptHex
	if r, _ := postStaffTunnel(t, h, progPayload); r.State != "authorized" {
		t.Fatalf("progress after mismatched stops = %+v, want authorized", r)
	}

	// Exact bound stop now terminates unconfirmed (no sockets admitted).
	stopPayload := baseOpPayload(cfg.Scope, gen, "stop", RoleAdmin)
	stopPayload["binding"] = dev.bindingHex
	stopPayload["attempt"] = attemptHex
	if r, _ := postStaffTunnel(t, h, stopPayload); r.State != "stop_unconfirmed" {
		t.Fatalf("bound stop = %+v, want stop_unconfirmed", r)
	}
}

func TestStaffTunnelExpiriesGenerationRevocationAndCrossAttemptStop(t *testing.T) {
	cfg, relay := defaultTestConfig(t)
	clock := newTestTunnelClock()
	h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatalf("newStaffTunnelHandler: %v", err)
	}
	defer func() { _ = h.Shutdown(context.Background()) }()

	dev := newTestDeviceIdentity(t)
	gen := int64(1)

	periodLeases := make(map[int64]string)
	poll := func(g int64, d testDeviceIdentity) staffTunnelResponse {
		payload := baseOpPayload(cfg.Scope, g, "poll", "")
		payload["public_key"] = d.pubHex
		if lease := periodLeases[g]; lease != "" {
			payload["lease"] = lease
			reply, _ := postStaffTunnel(t, h, payload)
			if reply.State != staffTunnelUnavailableState {
				return reply
			}
		}
		opened := openTestStaffTunnelLease(t, h, cfg.Scope, g, d)
		if opened.State != "opened" {
			return opened
		}
		periodLeases[g] = opened.Lease
		payload["lease"] = opened.Lease
		reply, _ := postStaffTunnel(t, h, payload)
		return reply
	}
	status := func(g int64) staffTunnelResponse {
		r, _ := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, g, "status", RoleAdmin))
		return r
	}
	connect := func(g int64, d testDeviceIdentity) string {
		p := baseOpPayload(cfg.Scope, g, "connect", RoleAdmin)
		p["binding"] = d.bindingHex
		r, _ := postStaffTunnel(t, h, p)
		if r.State != "pending" {
			t.Fatalf("connect = %+v, want pending", r)
		}
		return r.Attempt
	}
	stopCall := func(g int64, d testDeviceIdentity, attempt string) staffTunnelResponse {
		p := baseOpPayload(cfg.Scope, g, "stop", RoleAdmin)
		p["binding"] = d.bindingHex
		p["attempt"] = attempt
		r, _ := postStaffTunnel(t, h, p)
		return r
	}

	// A. Pre-session stop while online -> stopped, replay -> unavailable.
	if r := poll(gen, dev); r.State != "registered" {
		t.Fatalf("poll = %+v", r)
	}
	a0 := connect(gen, dev)
	if r := stopCall(gen, dev, a0); r.State != "stopped" {
		t.Fatalf("pre-session stop = %+v, want stopped", r)
	}
	if r := stopCall(gen, dev, a0); r.State != staffTunnelUnavailableState {
		t.Fatalf("replayed pre-session stop = %+v, want unavailable", r)
	}

	// B. Pre-session stop AFTER 45s online loss (within 60s ticket window) -> stopped.
	aOnlineLoss := connect(gen, dev)
	clock.Advance(46 * time.Second)
	if r := status(gen); r.State != "waiting" {
		t.Fatalf("status after 46s = %+v, want waiting", r)
	}
	if r := stopCall(gen, dev, aOnlineLoss); r.State != "stopped" {
		t.Fatalf("pre-session stop after online loss = %+v, want stopped", r)
	}
	if r := stopCall(gen, dev, aOnlineLoss); r.State != staffTunnelUnavailableState {
		t.Fatalf("replay stop after online loss = %+v, want unavailable", r)
	}

	type testConnectedSession struct {
		attempt    string
		sid        string
		sess       *tunnel.Session
		hostKeys   testEndpointKeys
		viewerKeys testEndpointKeys
		hostBoot   *staffTunnelBootstrap
		viewerBoot *staffTunnelBootstrap
		seq        uint64
	}
	admitAndLease := func(cs *testConnectedSession, at time.Time) {
		t.Helper()
		if err := cs.sess.Admit(tunnel.RoleHost, tunnel.LaneControl, cs.hostBoot.Tickets.Control, at); err != nil {
			t.Fatalf("Admit host control: %v", err)
		}
		if err := cs.sess.Admit(tunnel.RoleHost, tunnel.LaneMedia, cs.hostBoot.Tickets.Media, at); err != nil {
			t.Fatalf("Admit host media: %v", err)
		}
		if err := cs.sess.Admit(tunnel.RoleViewer, tunnel.LaneControl, cs.viewerBoot.Tickets.Control, at); err != nil {
			t.Fatalf("Admit viewer control: %v", err)
		}
		if err := cs.sess.Admit(tunnel.RoleViewer, tunnel.LaneMedia, cs.viewerBoot.Tickets.Media, at); err != nil {
			t.Fatalf("Admit viewer media: %v", err)
		}
	}
	renewLeases := func(cs *testConnectedSession, at time.Time) {
		t.Helper()
		cs.seq++
		digest, err := cs.sess.ManifestDigestString()
		if err != nil {
			t.Fatalf("ManifestDigestString: %v", err)
		}
		for _, item := range []struct {
			role tunnel.Role
			keys testEndpointKeys
		}{
			{role: tunnel.RoleHost, keys: cs.hostKeys},
			{role: tunnel.RoleViewer, keys: cs.viewerKeys},
		} {
			nonce, err := cs.sess.IssueChallenge(item.role, at)
			if err != nil {
				t.Fatalf("IssueChallenge(%s): %v", item.role, err)
			}
			chWire := item.keys.signEnvelope(t, tunnel.LeaseChallenge{
				Type:   tunnel.TypeChallenge,
				Digest: digest,
				Role:   item.role,
				Seq:    cs.seq,
				Nonce:  nonce,
			})
			if _, err := cs.sess.IssueLease(item.role, chWire, at); err != nil {
				t.Fatalf("IssueLease(%s): %v", item.role, err)
			}
		}
	}

	openConnectedSession := func(g int64, d testDeviceIdentity) *testConnectedSession {
		t.Helper()
		attempt := connect(g, d)
		launch := poll(g, d)
		if launch.State != "launch" {
			t.Fatalf("launch poll = %+v", launch)
		}
		pp := baseOpPayload(cfg.Scope, g, "prove", RoleAdmin)
		pp["public_key"] = d.pubHex
		pp["attempt"] = attempt
		pp["signature"] = d.signHexChallenge(t, launch.Challenge)
		pr, _ := postStaffTunnel(t, h, pp)
		if pr.State != "register_required" {
			t.Fatalf("prove = %+v", pr)
		}
		hk := newTestEndpointKeys(t)
		rh := baseOpPayload(cfg.Scope, g, "register_host", RoleAdmin)
		rh["public_key"] = d.pubHex
		rh["attempt"] = attempt
		rh["session"] = pr.Session
		rh["kx"] = hk.kxB64
		rh["sign"] = hk.signB64
		rh["signature"] = d.signHostRegistration(t, pr.Registration, hk.kx, hk.sign)
		hostResp, _ := postStaffTunnel(t, h, rh)
		if hostResp.State != "connected" || hostResp.Bootstrap == nil {
			t.Fatalf("register_host = %+v", hostResp)
		}
		vk := newTestEndpointKeys(t)
		vp := baseOpPayload(cfg.Scope, g, "viewer", RoleAdmin)
		vp["binding"] = d.bindingHex
		vp["attempt"] = attempt
		vp["kx"] = vk.kxB64
		vp["sign"] = vk.signB64
		viewerResp, _ := postStaffTunnel(t, h, vp)
		if viewerResp.State != "connected" || viewerResp.Bootstrap == nil {
			t.Fatalf("viewer = %+v", viewerResp)
		}
		sess := relay.Lookup(decodeSID(t, pr.Session))
		if sess == nil {
			t.Fatal("session missing in relay")
		}
		return &testConnectedSession{
			attempt:    attempt,
			sid:        pr.Session,
			sess:       sess,
			hostKeys:   hk,
			viewerKeys: vk,
			hostBoot:   hostResp.Bootstrap,
			viewerBoot: viewerResp.Bootstrap,
		}
	}

	// C. Launch an active session; verify poll + progress + leases stay live to +42s,
	//    but poll alone never extends GrantExpiry past initial 45s.
	if r := poll(gen, dev); r.State != "registered" {
		t.Fatalf("poll = %+v", r)
	}
	cs1 := openConnectedSession(gen, dev)
	admitAndLease(cs1, clock.Now())
	renewLeases(cs1, clock.Now())
	prog1 := baseOpPayload(cfg.Scope, gen, "progress", RoleAdmin)
	prog1["binding"] = dev.bindingHex
	prog1["attempt"] = cs1.attempt

	for range 21 {
		clock.Advance(2 * time.Second)
		if r := poll(gen, dev); r.State != "registered" {
			t.Fatalf("keepalive poll = %+v", r)
		}
		if r, _ := postStaffTunnel(t, h, prog1); r.State != "authorized" {
			t.Fatalf("progress before 45s grant expiry = %+v, want authorized", r)
		}
		renewLeases(cs1, clock.Now())
		if !cs1.sess.CanForward(clock.Now()) {
			t.Fatal("expected forwarding live before 45s grant expiry")
		}
	}
	// Advance past initial 45s GrantExpiry (+42s -> +44s -> +46s) without renew_media.
	clock.Advance(2 * time.Second)
	renewLeases(cs1, clock.Now())
	clock.Advance(2 * time.Second)
	if r, _ := postStaffTunnel(t, h, prog1); r.State != staffTunnelUnavailableState {
		t.Fatalf("progress after unrenewed 45s grant = %+v, want unavailable", r)
	}
	// progress-before-Stop: stop right after progress retired the expired session returns stop_unconfirmed.
	if r := stopCall(gen, dev, cs1.attempt); r.State != "stop_unconfirmed" {
		t.Fatalf("stop after progress-retired grant expiry = %+v, want stop_unconfirmed", r)
	}

	// D. poll + renew_media extends GrantExpiry past 45s, while missing 8s progress expires session.
	cs2 := openConnectedSession(gen, dev)
	admitAndLease(cs2, clock.Now())
	renewLeases(cs2, clock.Now())
	prog2 := baseOpPayload(cfg.Scope, gen, "progress", RoleAdmin)
	prog2["binding"] = dev.bindingHex
	prog2["attempt"] = cs2.attempt
	for i := range 28 {
		clock.Advance(2 * time.Second)
		if r, _ := postStaffTunnel(t, h, prog2); r.State != "authorized" {
			t.Fatalf("step %d progress = %+v, want authorized", i, r)
		}
		if i == 14 {
			// At +30s, refresh online via poll and renew media grant to extend past +45s.
			if r := poll(gen, dev); r.State != "registered" {
				t.Fatalf("poll before renew = %+v", r)
			}
			ch2 := baseOpPayload(cfg.Scope, gen, "challenge_media", RoleAdmin)
			ch2["public_key"] = dev.pubHex
			ch2["attempt"] = cs2.attempt
			ch2["session"] = cs2.sid
			chResp, _ := postStaffTunnel(t, h, ch2)
			if chResp.State != "renewal" {
				t.Fatalf("challenge_media = %+v", chResp)
			}
			ren2 := baseOpPayload(cfg.Scope, gen, "renew_media", RoleAdmin)
			ren2["public_key"] = dev.pubHex
			ren2["attempt"] = cs2.attempt
			ren2["session"] = cs2.sid
			ren2["signature"] = dev.signHexChallenge(t, chResp.Challenge)
			if r, _ := postStaffTunnel(t, h, ren2); r.State != "renewed" {
				t.Fatalf("renew_media = %+v", r)
			}
		}
		renewLeases(cs2, clock.Now())
		if !cs2.sess.CanForward(clock.Now()) {
			t.Fatalf("expected forwarding live at step %d (+%ds)", i, (i+1)*2)
		}
	}
	// Anchor the final progress update to an exact millisecond before advancing the
	// shared test clock. The authority's real monotonic clock can otherwise put a
	// fractional millisecond between the progress deadline and the floored leases.
	const progressStep = time.Second
	lastProgress := clock.Now().Add(progressStep)
	if err := cs2.sess.RefreshProgress(lastProgress); err != nil {
		t.Fatalf("refresh progress at exact cutoff anchor: %v", err)
	}
	clock.Advance(progressStep)
	renewLeases(cs2, clock.Now())

	// Keep both three-second leases current while progress goes silent for eight seconds.
	const leaseStep = 2 * time.Second
	for elapsed := leaseStep; elapsed < tunnel.MaxProgressAllowance; elapsed += leaseStep {
		clock.Advance(leaseStep)
		renewLeases(cs2, clock.Now())
		if !cs2.sess.CanForward(clock.Now()) {
			t.Fatalf("forwarding ended after %s without progress, before its deadline", elapsed)
		}
	}
	progressDeadline := lastProgress.Add(tunnel.MaxProgressAllowance)
	if st := cs2.sess.Status(clock.Now()); !st.ForwardingAllowed ||
		!st.HostLeaseExpires.Equal(progressDeadline) || !st.ViewerLeaseExpires.Equal(progressDeadline) {
		t.Fatalf("leases before the progress cutoff = %+v, want both live through %v", st, progressDeadline)
	}
	clock.Advance(leaseStep)
	if st := cs2.sess.Status(clock.Now()); st.State != tunnel.StateExpired || st.Reason != tunnel.ReasonProgressTimeout {
		t.Fatalf("session after progress deadline = %+v, want expired due to progress timeout", st)
	}
	if r, _ := postStaffTunnel(t, h, prog2); r.State != staffTunnelUnavailableState {
		t.Fatalf("progress after deadline = %+v, want unavailable", r)
	}

	// E. No cross-attempt Stop: start A3, verify stop(A2) and stop(random) do not kill A3.
	if r := poll(gen, dev); r.State != "registered" {
		t.Fatalf("poll before A3 = %+v", r)
	}
	cs3 := openConnectedSession(gen, dev)
	// A2 is still within its 15s receipt window -> stop(A2) returns A2's cached stop_unconfirmed without harming A3.
	if r := stopCall(gen, dev, cs2.attempt); r.State != "stop_unconfirmed" {
		t.Fatalf("cached stop(A2) while A3 live = %+v, want stop_unconfirmed", r)
	}
	// Unknown attempt and stale-generation cross-attempt stop return unavailable without harming A3.
	if r := stopCall(gen, dev, strings.Repeat("cd", milepostAttemptBytes)); r.State != staffTunnelUnavailableState {
		t.Fatalf("random attempt stop = %+v, want unavailable", r)
	}
	if r := stopCall(gen+99, dev, strings.Repeat("ef", milepostAttemptBytes)); r.State != staffTunnelUnavailableState {
		t.Fatalf("stale generation cross-attempt stop = %+v, want unavailable", r)
	}
	prog3 := baseOpPayload(cfg.Scope, gen, "progress", RoleAdmin)
	prog3["binding"] = dev.bindingHex
	prog3["attempt"] = cs3.attempt
	if r, _ := postStaffTunnel(t, h, prog3); r.State != "authorized" {
		t.Fatalf("A3 progress after cross-attempt stops = %+v, want authorized", r)
	}

	// F. A new device cannot supersede an incumbent by opening or polling. Staff's
	// authenticated current generation revokes A3 and holds the old pin through its deadline.
	dev2 := newTestDeviceIdentity(t)
	gen2 := int64(2)
	if r := poll(gen2, dev2); r.State != staffTunnelUnavailableState {
		t.Fatalf("generation change poll = %+v, want unavailable", r)
	}
	if r, _ := postStaffTunnel(t, h, prog3); r.State != "authorized" {
		t.Fatalf("unissued replacement affected incumbent A3: %+v", r)
	}
	if r := status(gen2); r.State != staffTunnelUnavailableState {
		t.Fatalf("status at changed generation = %+v, want unavailable", r)
	}
	if r, _ := postStaffTunnel(t, h, prog3); r.State != staffTunnelUnavailableState {
		t.Fatalf("A3 progress after generation change = %+v, want unavailable", r)
	}
	// Both old and new polls/status are held out until the original 45s window expires.
	clock.Advance(10 * time.Second)
	if r := poll(gen, dev); r.State != staffTunnelUnavailableState {
		t.Fatalf("old gen poll during hold = %+v, want unavailable", r)
	}
	if r := poll(gen2, dev2); r.State != staffTunnelUnavailableState {
		t.Fatalf("new gen poll during hold = %+v, want unavailable", r)
	}
	if r := status(gen2); r.State != staffTunnelUnavailableState {
		t.Fatalf("status during superseded hold = %+v, want unavailable", r)
	}
	// Advance past the online deadline and let the detached session result reach
	// the handler before opening the replacement.
	clock.Advance(40 * time.Second)
	if r := status(gen2); r.State != "waiting" {
		t.Fatalf("status after hold expiry = %+v, want waiting", r)
	}
	if state := cs3.sess.Status(clock.Now()).State; state != tunnel.StateStopped && state != tunnel.StateExpired {
		t.Fatalf("superseded session still live after hold expiry: %s", state)
	}
	h.outcomeWG.Wait()
	if r := poll(gen2, dev2); r.State != "registered" {
		t.Fatalf("new gen poll after hold expiry = %+v, want registered", r)
	}
	if r := status(gen2); r.State != "ready" || r.Binding != dev2.bindingHex {
		t.Fatalf("status after new gen bind = %+v", r)
	}

	// G. Lost viewer lane followed by progress-before-Stop still yields truthful stop_confirmed when host confirms.
	cs5 := openConnectedSession(gen2, dev2)
	admitAndLease(cs5, clock.Now())

	// Viewer browser closes (lost viewer lane) -> session enters StateStopping.
	cs5.sess.Disconnect(tunnel.RoleViewer, tunnel.LaneControl, clock.Now())
	// Portal sends progress BEFORE stop!
	prog5 := baseOpPayload(cfg.Scope, gen2, "progress", RoleAdmin)
	prog5["binding"] = dev2.bindingHex
	prog5["attempt"] = cs5.attempt
	if r, _ := postStaffTunnel(t, h, prog5); r.State != staffTunnelUnavailableState {
		t.Fatalf("progress after lost viewer lane = %+v, want unavailable", r)
	}
	// Host confirms Stop while session is in StateStopping.
	stopWire5, ok := cs5.sess.StopNotification()
	if !ok {
		t.Fatal("expected StopNotification after viewer disconnect")
	}
	var env5 tunnel.Signed
	_ = json.Unmarshal(stopWire5, &env5)
	body5, _ := base64.RawURLEncoding.Strict().DecodeString(env5.Body)
	var notice5 tunnel.StopNotice
	_ = json.Unmarshal(body5, &notice5)
	confirm5 := cs5.hostKeys.signEnvelope(t, tunnel.StopConfirmation{
		Type:      tunnel.TypeStopped,
		Digest:    notice5.Digest,
		Challenge: notice5.Challenge,
	})
	if _, err := cs5.sess.ConfirmStop(confirm5, clock.Now()); err != nil {
		t.Fatalf("ConfirmStop after viewer disconnect: %v", err)
	}
	if r := stopCall(gen2, dev2, cs5.attempt); r.State != "stop_confirmed" {
		t.Fatalf("stop after lost viewer lane + progress-before-Stop = %+v, want stop_confirmed", r)
	}
}

func TestStaffTunnelIdleSweeperAndCleanShutdown(t *testing.T) {
	// 1. Background sweeper expires idle attempt and releases Broker slots without incoming HTTP calls.
	cfg1, _ := defaultTestConfig(t)
	clock1 := newTestTunnelClock()
	h1, err := newStaffTunnelHandler(cfg1, clock1.Now, clock1.Mono)
	if err != nil {
		t.Fatalf("newStaffTunnelHandler: %v", err)
	}
	dev1 := newTestDeviceIdentity(t)
	poll1 := testStaffTunnelPoll(t, h1, cfg1.Scope, 1, dev1)
	_, _ = postStaffTunnel(t, h1, poll1)
	conn1 := baseOpPayload(cfg1.Scope, 1, "connect", RoleAdmin)
	conn1["binding"] = dev1.bindingHex
	if r, _ := postStaffTunnel(t, h1, conn1); r.State != "pending" {
		t.Fatalf("connect = %+v", r)
	}

	// Advance past 60s ticket & 45s online lifetime and wait solely for background sweeper (no HTTP calls).
	clock1.Advance(65 * time.Second)
	sweepDeadline := time.Now().Add(2 * time.Second)
	swept := false
	for time.Now().Before(sweepDeadline) {
		h1.mu.Lock()
		idle := h1.online == nil && h1.attempt == nil
		h1.mu.Unlock()
		h1.broker.mu.Lock()
		brokerEmpty := len(h1.broker.tickets) == 0 && len(h1.broker.sessions) == 0
		h1.broker.mu.Unlock()
		if idle && brokerEmpty {
			swept = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !swept {
		t.Fatal("background sweeper did not expire idle online/attempt and release broker slots")
	}
	if err := h1.Shutdown(context.Background()); err != nil {
		t.Fatalf("h1.Shutdown: %v", err)
	}

	// 2. Shutdown closes admission immediately, allows bounded in-flight receipt within ctx, and leaves Relay open to caller.
	cfg2, relay2 := defaultTestConfig(t)
	h2, err := NewStaffTunnelHandler(cfg2)
	if err != nil {
		t.Fatalf("NewStaffTunnelHandler: %v", err)
	}
	dev2 := newTestDeviceIdentity(t)
	poll2 := testStaffTunnelPoll(t, h2, cfg2.Scope, 1, dev2)
	_, _ = postStaffTunnel(t, h2, poll2)

	conn2 := baseOpPayload(cfg2.Scope, 1, "connect", RoleAdmin)
	conn2["binding"] = dev2.bindingHex
	cResp2, _ := postStaffTunnel(t, h2, conn2)
	lResp2, _ := postStaffTunnel(t, h2, poll2)
	pp2 := baseOpPayload(cfg2.Scope, 1, "prove", RoleAdmin)
	pp2["public_key"] = dev2.pubHex
	pp2["attempt"] = cResp2.Attempt
	pp2["signature"] = dev2.signHexChallenge(t, lResp2.Challenge)
	pr2, _ := postStaffTunnel(t, h2, pp2)

	hk2 := newTestEndpointKeys(t)
	rh2 := baseOpPayload(cfg2.Scope, 1, "register_host", RoleAdmin)
	rh2["public_key"] = dev2.pubHex
	rh2["attempt"] = cResp2.Attempt
	rh2["session"] = pr2.Session
	rh2["kx"] = hk2.kxB64
	rh2["sign"] = hk2.signB64
	rh2["signature"] = dev2.signHostRegistration(t, pr2.Registration, hk2.kx, hk2.sign)
	hostBoot2, _ := postStaffTunnel(t, h2, rh2)

	vk2 := newTestEndpointKeys(t)
	vp2 := baseOpPayload(cfg2.Scope, 1, "viewer", RoleAdmin)
	vp2["binding"] = dev2.bindingHex
	vp2["attempt"] = cResp2.Attempt
	vp2["kx"] = vk2.kxB64
	vp2["sign"] = vk2.signB64
	viewerBoot2, _ := postStaffTunnel(t, h2, vp2)

	sess2 := relay2.Lookup(decodeSID(t, pr2.Session))
	now2 := time.Now()
	_ = sess2.Admit(tunnel.RoleHost, tunnel.LaneControl, hostBoot2.Bootstrap.Tickets.Control, now2)
	_ = sess2.Admit(tunnel.RoleHost, tunnel.LaneMedia, hostBoot2.Bootstrap.Tickets.Media, now2)
	_ = sess2.Admit(tunnel.RoleViewer, tunnel.LaneControl, viewerBoot2.Bootstrap.Tickets.Control, now2)
	_ = sess2.Admit(tunnel.RoleViewer, tunnel.LaneMedia, viewerBoot2.Bootstrap.Tickets.Media, now2)

	// Start an in-flight stop that blocks awaiting host ConfirmStop, then invoke Shutdown with short ctx timeout.
	stop2 := baseOpPayload(cfg2.Scope, 1, "stop", RoleAdmin)
	stop2["binding"] = dev2.bindingHex
	stop2["attempt"] = cResp2.Attempt
	inFlightStopCh := startStaffTunnelPost(t, context.Background(), h2, stop2)

	waitStopDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitStopDeadline) {
		if _, ok := sess2.StopNotification(); ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	shutdownErrCh := make(chan error, 1)
	go func() {
		shutdownErrCh <- h2.Shutdown(shortCtx)
	}()

	// Admission must close immediately while Shutdown is waiting on in-flight receipt.
	admDeadline := time.Now().Add(30 * time.Millisecond)
	closedImmediately := false
	for time.Now().Before(admDeadline) {
		if st, _ := postStaffTunnel(t, h2, baseOpPayload(cfg2.Scope, 1, "status", RoleAdmin)); st.State == staffTunnelUnavailableState {
			closedImmediately = true
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !closedImmediately {
		t.Fatal("Shutdown did not close admission immediately")
	}

	if err := awaitStaffTunnelValue(t, shutdownErrCh, "shutdown"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown(shortCtx) = %v, want DeadlineExceeded", err)
	}
	if got, _ := awaitStaffTunnelPost(t, inFlightStopCh, "in-flight Stop"); got.State != "stop_unconfirmed" {
		t.Fatalf("in-flight stop after unconfirmed Shutdown timeout = %+v, want stop_unconfirmed", got)
	}
	// Post-shutdown requests all refuse as unavailable, idempotent Shutdown returns nil, and Relay is still owned by caller.
	if r, _ := postStaffTunnel(t, h2, poll2); r.State != staffTunnelUnavailableState {
		t.Fatalf("poll after Shutdown = %+v, want unavailable", r)
	}
	if err := h2.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
	otherSess, err := cfg2.Authority.NewSession(tunnel.SessionConfig{
		Binding:      sha256.Sum256([]byte("caller-still-owns-relay")),
		Purpose:      tunnel.PurposeStaff,
		ViewerOrigin: cfg2.ViewerOrigin,
		HostOrigin:   cfg2.HostOrigin,
		HardExpiry:   time.Now().Add(5 * time.Minute),
	}, time.Now())
	if err != nil {
		t.Fatalf("NewSession post-Shutdown: %v", err)
	}
	if err := relay2.Add(otherSess); err != nil {
		t.Fatalf("Relay was prematurely closed by handler Shutdown: %v", err)
	}
}

func TestStaffTunnelLateConnectCleanupPreservesReplacement(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
	oldDevice, newDevice := newTestDeviceIdentity(t), newTestDeviceIdentity(t)

	oldStarted, releaseOld := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseOld) }) }
	defer unblock()

	oldFinished := make(chan Audit, 1)
	h.connectBroker = func(ctx context.Context, actor StaffID, dest Destination) (LaunchTicket, Audit) {
		access := ctx.Value(milepostAccessKey{}).(milepostAccess)
		if access.enrollment.Generation == 1 {
			close(oldStarted)
			<-releaseOld
			ticket, audit := h.broker.Connect(ctx, actor, dest)
			oldFinished <- audit
			return ticket, audit
		}
		return h.broker.Connect(ctx, actor, dest)
	}

	oldPoll := testStaffTunnelPoll(t, h, cfg.Scope, 1, oldDevice)
	if got, _ := postStaffTunnel(t, h, oldPoll); got.State != "registered" {
		t.Fatalf("old poll = %+v", got)
	}
	oldConnect := baseOpPayload(cfg.Scope, 1, "connect", RoleAdmin)
	oldConnect["binding"] = oldDevice.bindingHex
	oldPost := startStaffTunnelPost(t, context.Background(), h, oldConnect)
	awaitStaffTunnelValue(t, oldStarted, "first Connect to enter the broker boundary")
	if got, _ := postStaffTunnel(t, h, oldConnect); got.State != staffTunnelUnavailableState {
		t.Fatalf("overlapping duplicate Connect = %+v", got)
	}

	clock.Advance(milepostOnlineLifetime)
	oldStatus := baseOpPayload(cfg.Scope, 2, "registration_status", "")
	oldStatus["public_key"], oldStatus["lease"] = oldDevice.pubHex, oldPoll["lease"]
	oldStatus["nonce"], oldStatus["retired_generation"] = strings.Repeat("8b", staffTunnelKeyBytes), 1
	if got, _ := postStaffTunnel(t, h, oldStatus); got.State != "pending" {
		t.Fatalf("old registration behind destination barrier = %+v", got)
	}
	if got := openTestStaffTunnelLease(t, h, cfg.Scope, 2, newDevice); got.State != staffTunnelUnavailableState {
		t.Fatalf("replacement Open bypassed retirement barrier: %+v", got)
	}
	replacement := baseOpPayload(cfg.Scope, 2, "connect", RoleAdmin)
	replacement["binding"] = newDevice.bindingHex
	if got, _ := postStaffTunnel(t, h, replacement); got.State != staffTunnelUnavailableState {
		t.Fatalf("replacement Connect bypassed retirement barrier: %+v", got)
	}

	unblock()
	if audit := awaitStaffTunnelValue(t, oldFinished, "late successful broker Connect"); audit.Outcome != Allowed {
		t.Fatalf("late Connect did not create the ticket targeted by cleanup: %+v", audit)
	}
	if got, _ := awaitStaffTunnelPost(t, oldPost, "old Connect cleanup"); got.State != staffTunnelUnavailableState {
		t.Fatalf("old Connect exposed a pending attempt: %+v", got)
	}
	oldStatus["nonce"] = strings.Repeat("8c", staffTunnelKeyBytes)
	if got, _ := postStaffTunnel(t, h, oldStatus); got.State != "expired" {
		t.Fatalf("old registration after settled destination barrier = %+v", got)
	}
	replacementPoll := testStaffTunnelPoll(t, h, cfg.Scope, 2, newDevice)
	if got, _ := postStaffTunnel(t, h, replacementPoll); got.State != "registered" {
		t.Fatalf("replacement poll = %+v", got)
	}
	connected, _ := postStaffTunnel(t, h, replacement)
	launch, _ := postStaffTunnel(t, h, replacementPoll)
	if connected.State != "pending" || launch.State != "launch" || launch.Attempt != connected.Attempt {
		t.Fatalf("replacement lost its launch after old cleanup: Connect=%+v poll=%+v", connected, launch)
	}
	prove := baseOpPayload(cfg.Scope, 2, "prove", RoleAdmin)
	prove["public_key"] = newDevice.pubHex
	prove["attempt"] = connected.Attempt
	prove["signature"] = newDevice.signHexChallenge(t, launch.Challenge)
	if got, _ := postStaffTunnel(t, h, prove); got.State != "register_required" {
		t.Fatalf("replacement ticket did not redeem after old cleanup: %+v", got)
	}
}

func TestStaffTunnelCreationRaces(t *testing.T) {
	for _, event := range []string{"Stop", "registration expiry"} {
		t.Run(event, func(t *testing.T) {
			cfg, relay := defaultTestConfig(t)
			clock := newTestTunnelClock()
			h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h.Shutdown(context.Background()) })

			type creation struct {
				session *tunnel.Session
				err     error
			}
			created, releaseCreate := make(chan creation, 1), make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(releaseCreate) }) }
			defer unblock()
			authority := cfg.Authority
			h.createSession = func(cfg tunnel.SessionConfig, now time.Time) (*tunnel.Session, error) {
				sess, err := authority.NewSession(cfg, now)
				created <- creation{session: sess, err: err}
				<-releaseCreate
				return sess, err
			}

			dev := newTestDeviceIdentity(t)
			poll := testStaffTunnelPoll(t, h, cfg.Scope, 1, dev)
			if got, _ := postStaffTunnel(t, h, poll); got.State != "registered" {
				t.Fatalf("initial poll = %+v", got)
			}
			connect := baseOpPayload(cfg.Scope, 1, "connect", RoleAdmin)
			connect["binding"] = dev.bindingHex
			pending, _ := postStaffTunnel(t, h, connect)
			launch, _ := postStaffTunnel(t, h, poll)
			if pending.State != "pending" || launch.State != "launch" {
				t.Fatalf("launch setup failed: connect=%+v poll=%+v", pending, launch)
			}
			prove := baseOpPayload(cfg.Scope, 1, "prove", RoleAdmin)
			prove["public_key"] = dev.pubHex
			prove["attempt"] = pending.Attempt
			prove["signature"] = dev.signHexChallenge(t, launch.Challenge)
			provePost := startStaffTunnelPost(t, context.Background(), h, prove)
			result := awaitStaffTunnelValue(t, created, "authority to create session")
			if result.err != nil || result.session == nil {
				t.Fatalf("authority creation = %+v", result)
			}

			stop := baseOpPayload(cfg.Scope, 1, "stop", RoleAdmin)
			stop["binding"] = dev.bindingHex
			stop["attempt"] = pending.Attempt
			if event == "Stop" {
				if got, _ := awaitStaffTunnelPost(t, startStaffTunnelPost(t, context.Background(), h, stop), "Stop during creation"); got.State != "stop_unconfirmed" {
					t.Fatalf("Stop during creation = %+v, want stop_unconfirmed", got)
				}
			} else {
				clock.Advance(milepostOnlineLifetime)
				status := baseOpPayload(cfg.Scope, 1, "registration_status", "")
				status["public_key"], status["lease"] = dev.pubHex, poll["lease"]
				status["nonce"], status["retired_generation"] = strings.Repeat("94", staffTunnelKeyBytes), 1
				if got, _ := postStaffTunnel(t, h, status); got.State != "pending" {
					t.Fatalf("expiry proof while session creation was still running = %+v", got)
				}
				if got := openTestStaffTunnelLease(t, h, cfg.Scope, 1, dev); got.State != staffTunnelUnavailableState {
					t.Fatalf("replacement Open bypassed pending session creation: %+v", got)
				}
			}

			unblock()
			if got, raw := awaitStaffTunnelPost(t, provePost, "canceled or expired proof response"); got.State != staffTunnelUnavailableState {
				t.Fatalf("prove exposed a registration after %s: %+v", event, got)
			} else {
				assertExactJSONKeys(t, raw, "protocol", "state")
			}
			st := result.session.Status(clock.Now())
			if st.State != tunnel.StateStopped && st.State != tunnel.StateExpired {
				t.Fatalf("authority session was left live after %s: %+v", event, st)
			}
			if relay.Lookup(decodeSID(t, result.session.IDString())) != nil {
				t.Fatalf("unpublished session reached relay after %s", event)
			}
			if got, _ := postStaffTunnel(t, h, stop); got.State != "stop_unconfirmed" {
				t.Fatalf("Stop receipt after %s = %+v, want stop_unconfirmed", event, got)
			}
			h.broker.mu.Lock()
			brokerEmpty := len(h.broker.tickets) == 0 && len(h.broker.sessions) == 0
			h.broker.mu.Unlock()
			if !brokerEmpty {
				t.Fatalf("broker retained the canceled grant after %s", event)
			}
		})
	}
}

func TestStaffTunnelStaleOperationsPreserveReplacementEnrollment(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	h, err := newStaffTunnelHandler(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Shutdown(context.Background()) })
	oldDevice, newDevice := newTestDeviceIdentity(t), newTestDeviceIdentity(t)
	oldPoll := testStaffTunnelPoll(t, h, cfg.Scope, 1, oldDevice)
	if got, _ := postStaffTunnel(t, h, oldPoll); got.State != "registered" {
		t.Fatalf("old poll = %+v", got)
	}
	oldConnect := baseOpPayload(cfg.Scope, 1, "connect", RoleAdmin)
	oldConnect["binding"] = oldDevice.bindingHex
	oldAttempt, _ := postStaffTunnel(t, h, oldConnect)
	if oldAttempt.State != "pending" {
		t.Fatalf("old Connect = %+v", oldAttempt)
	}

	clock.Advance(ticketLifetime)
	newPoll := testStaffTunnelPoll(t, h, cfg.Scope, 2, newDevice)
	if got, _ := postStaffTunnel(t, h, newPoll); got.State != "registered" {
		t.Fatalf("replacement poll = %+v", got)
	}

	keys := newTestEndpointKeys(t)
	rawSID := [sessionIDBytes]byte{1}
	sid := base64.RawURLEncoding.EncodeToString(rawSID[:])
	signature := strings.Repeat("ab", deviceSigBytes)
	for _, op := range []string{"prove", "register_host", "progress", "viewer", "challenge_media", "renew_media", "stop"} {
		payload := baseOpPayload(cfg.Scope, 1, op, RoleAdmin)
		payload["attempt"] = oldAttempt.Attempt
		switch op {
		case "progress", "viewer", "stop":
			payload["binding"] = oldDevice.bindingHex
		default:
			payload["public_key"] = oldDevice.pubHex
		}
		switch op {
		case "register_host", "challenge_media", "renew_media":
			payload["session"] = sid
		}
		switch op {
		case "prove", "register_host", "renew_media":
			payload["signature"] = signature
		}
		if op == "register_host" || op == "viewer" {
			payload["kx"], payload["sign"] = keys.kxB64, keys.signB64
		}
		if got, _ := postStaffTunnel(t, h, payload); got.State != staffTunnelUnavailableState {
			t.Fatalf("stale %s response = %+v", op, got)
		}
		if got, _ := postStaffTunnel(t, h, baseOpPayload(cfg.Scope, 2, "status", RoleAdmin)); got.State != "ready" || got.Binding != newDevice.bindingHex {
			t.Fatalf("stale %s superseded idle replacement: %+v", op, got)
		}
	}

	connect := baseOpPayload(cfg.Scope, 2, "connect", RoleAdmin)
	connect["binding"] = newDevice.bindingHex
	newAttempt, _ := postStaffTunnel(t, h, connect)
	if newAttempt.State != "pending" {
		t.Fatalf("replacement Connect = %+v", newAttempt)
	}
	stop := baseOpPayload(cfg.Scope, 3, "stop", RoleTech)
	stop["attempt"], stop["binding"] = newAttempt.Attempt, newDevice.bindingHex
	if got, _ := postStaffTunnel(t, h, stop); got.State != staffTunnelUnavailableState {
		t.Fatalf("mismatched-role Stop = %+v", got)
	}
	stop["role"], stop["binding"] = string(RoleAdmin), oldDevice.bindingHex
	if got, _ := postStaffTunnel(t, h, stop); got.State != staffTunnelUnavailableState {
		t.Fatalf("mismatched-fingerprint Stop = %+v", got)
	}
	progress := baseOpPayload(cfg.Scope, 2, "progress", RoleAdmin)
	progress["attempt"], progress["binding"] = newAttempt.Attempt, newDevice.bindingHex
	if got, _ := postStaffTunnel(t, h, progress); got.State != "pending" {
		t.Fatalf("mismatched Stop disturbed current attempt: %+v", got)
	}
	stop["binding"] = newDevice.bindingHex
	if got, _ := postStaffTunnel(t, h, stop); got.State != staffTunnelUnavailableState {
		t.Fatalf("matched Stop with changed generation = %+v", got)
	}
	if got, _ := postStaffTunnel(t, h, progress); got.State != staffTunnelUnavailableState {
		t.Fatalf("matching generation change did not revoke attempt: %+v", got)
	}
}
