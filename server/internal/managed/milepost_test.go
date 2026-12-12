package managed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var testMilepostSecret = strings.Repeat("a1", milepostSecretBytes)

func testMilepostHandler(t *testing.T, clock *testClock) *milepostHandler {
	t.Helper()
	h, err := newMilepostHandler(testMilepostSecret, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func testMilepostBinding(key byte) string {
	fingerprint := testDeviceFingerprint(key)
	return hex.EncodeToString(fingerprint[:])
}

func testMilepostFields(op string, override map[string]any) map[string]any {
	dest := destination()
	fields := map[string]any{
		"op": op, "tenant_id": dest.TenantID, "client_id": dest.ClientID,
		"agent_id": dest.AgentID, "generation": enrolled(dest).Generation,
	}
	if op != "poll" {
		fields["user_id"] = operator
		fields["role"] = RoleTech
	}
	switch op {
	case "poll", "prove", "prove_media", "challenge_media", "renew_media":
		fields["public_key"] = hex.EncodeToString(testDevicePublicKey(testDeviceKey(1)))
	case "connect", "progress", "stop":
		fields["binding"] = testMilepostBinding(1)
	}
	maps.Copy(fields, override)
	return fields
}

func testMilepostRequest(method, path string, body []byte) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+testMilepostSecret)
	return request
}

func callMilepost(t *testing.T, h http.Handler, op string, override map[string]any) (int, milepostResponse) {
	t.Helper()
	body, err := json.Marshal(testMilepostFields(op, override))
	if err != nil {
		t.Errorf("marshal %s: %v", op, err)
		return 0, milepostResponse{}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, body))
	var result milepostResponse
	decoder := json.NewDecoder(rec.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		t.Errorf("decode %s: %v", op, err)
	}
	return rec.Code, result
}

func expectMilepost(t *testing.T, h http.Handler, op string, override map[string]any, want milepostResponse) {
	t.Helper()
	if status, got := callMilepost(t, h, op, override); status != http.StatusOK || got != want {
		t.Fatalf("%s returned HTTP %d with state %q, want HTTP 200 with state %q and exact response fields", op, status, got.State, want.State)
	}
}

func expectMilepostState(t *testing.T, h http.Handler, op string, override map[string]any, state string) {
	t.Helper()
	expectMilepost(t, h, op, override, milepostResponse{State: state})
}

func startMilepostAttempt(t *testing.T, h http.Handler) string {
	t.Helper()
	status, response := callMilepost(t, h, "connect", nil)
	var attempt [milepostAttemptBytes]byte
	if status != http.StatusOK || response != (milepostResponse{State: "pending", Attempt: response.Attempt}) ||
		!decodeMilepostHex(response.Attempt, attempt[:]) || attempt == [milepostAttemptBytes]byte{} {
		t.Fatalf("connect returned HTTP %d %+v", status, response)
	}
	return response.Attempt
}

func signMilepostChallenge(t *testing.T, h http.Handler, actor StaffID) string {
	t.Helper()
	status, response := callMilepost(t, h, "poll", nil)
	if status != http.StatusOK ||
		response != (milepostResponse{State: "challenge", StaffID: actor, Challenge: response.Challenge}) {
		t.Fatalf("poll returned HTTP %d %+v", status, response)
	}
	data, err := hex.DecodeString(response.Challenge)
	if err != nil || len(data) != 154 {
		t.Fatalf("invalid challenge transcript, length %d, err %v", len(data), err)
	}
	digest := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, testDeviceKey(1), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var raw [deviceSigBytes]byte
	r.FillBytes(raw[:deviceScalarBytes])
	s.FillBytes(raw[deviceScalarBytes:])
	return hex.EncodeToString(raw[:])
}

func TestMilepostHTTPRejectsUntrustedAndNoncanonicalRequests(t *testing.T) {
	h := testMilepostHandler(t, &testClock{})
	const statusBody = `{"op":"status","tenant_id":1,"client_id":2,"agent_id":3,"generation":7,"user_id":42,"role":"tech"}`
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"missing secret", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"wrong secret", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("b1", 32)) }, http.StatusUnauthorized},
		{"lowercase scheme", func(r *http.Request) { r.Header.Set("Authorization", "bearer "+testMilepostSecret) }, http.StatusUnauthorized},
		{"duplicate secret", func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testMilepostSecret) }, http.StatusUnauthorized},
		{"preflight", func(r *http.Request) { r.Method = http.MethodOptions }, http.StatusMethodNotAllowed},
		{"query", func(r *http.Request) { r.URL.RawQuery = "op=status" }, http.StatusNotFound},
		{"escaped path", func(r *http.Request) { r.URL.RawPath = "/v1/%6dilepost" }, http.StatusNotFound},
		{"media type", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		{"content encoding", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testMilepostRequest(http.MethodPost, milepostPath, []byte(statusBody))
			req.Header.Set("Origin", "https://example.invalid")
			tc.mutate(req)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Body.String() != "{\"state\":\"unavailable\"}\n" ||
				rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Location") != "" ||
				rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected boundary response HTTP %d %v %s", rec.Code, rec.Header(), rec.Body.String())
			}
		})
	}
	for _, body := range []string{
		`null`, `[]`, `{}`, statusBody + `{}`,
		strings.Replace(statusBody, `"agent_id":3`, `"agent_id":3,"agent_id":3`, 1),
		strings.Replace(statusBody, `"agent_id":3`, `"agent_id":3,"agent_\u0069d":3`, 1),
		strings.Replace(statusBody, `"agent_id"`, `"Agent_ID"`, 1),
		strings.Replace(statusBody, `"agent_id":3`, `"agent_id":3,"extra":true`, 1),
		strings.Replace(statusBody, `"role":"tech"`, `"role":"viewer"`, 1),
		strings.Replace(statusBody, `"role":"tech"`, `"role":null`, 1),
		`{"op":"poll","tenant_id":1,"client_id":2,"agent_id":3,"generation":7,"public_key":"04` + strings.Repeat("00", 64) + `"}`,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, []byte(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("malformed JSON returned HTTP %d: %s", rec.Code, body)
		}
	}
	for _, id := range []string{`"3"`, "0", "-1", "03", "3.0", "3e0", "9223372036854775808", "null"} {
		body := strings.Replace(statusBody, `"agent_id":3`, `"agent_id":`+id, 1)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, []byte(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("noncanonical ID %s returned HTTP %d", id, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, bytes.Repeat([]byte(" "), milepostBodyLimit+1)))
	if rec.Code != http.StatusRequestEntityTooLarge || len(h.online) != 0 {
		t.Fatalf("oversized request returned HTTP %d and left %d online registrations", rec.Code, len(h.online))
	}
	for _, secret := range []string{"", strings.Repeat("00", 32), strings.ToUpper(testMilepostSecret), testMilepostSecret + " "} {
		if handler, err := NewMilepostHandler(secret); handler != nil || err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
}

func TestMilepostProofUsesBrokerAndScopesAttempt(t *testing.T) {
	h := testMilepostHandler(t, &testClock{})
	expectMilepostState(t, h, "status", nil, "waiting")
	expectMilepostState(t, h, "connect", nil, "unavailable")
	expectMilepostState(t, h, "poll", nil, "registered")
	ready := milepostResponse{State: "ready", Binding: testMilepostBinding(1)}
	expectMilepost(t, h, "status", nil, ready)
	expectMilepostState(t, h, "connect", map[string]any{"binding": testMilepostBinding(2)}, "unavailable")
	attempt := startMilepostAttempt(t, h)
	expectMilepost(t, h, "status", nil, ready)
	expectMilepostState(t, h, "progress", map[string]any{"attempt": attempt}, "pending")
	expectMilepostState(t, h, "connect", nil, "unavailable")
	signature := signMilepostChallenge(t, h, operator)
	if status, _ := callMilepost(t, h, "prove", map[string]any{"signature": signature, "role": "revoked"}); status != http.StatusBadRequest {
		t.Fatalf("revoked role prove returned HTTP %d", status)
	}
	expectMilepostState(t, h, "prove", map[string]any{"signature": signature, "user_id": operator + 1}, "unavailable")
	expectMilepostState(t, h, "prove", map[string]any{"signature": signature, "agent_id": 4}, "unavailable")
	expectMilepostState(t, h, "prove", map[string]any{"signature": strings.Repeat("00", 64)}, "unavailable")
	if len(h.broker.tickets) != 1 || len(h.broker.sessions) != 0 {
		t.Fatal("invalid polls or proofs changed broker authorization")
	}
	expectMilepostState(t, h, "prove", map[string]any{"signature": signature, "role": RoleAdmin}, "authorized")
	if len(h.broker.tickets) != 0 || len(h.broker.sessions) != 1 {
		t.Fatal("managed proof did not redeem the underlying broker ticket exactly once")
	}
	expectMilepostState(t, h, "prove", map[string]any{"signature": signature}, "unavailable")
	expectMilepostState(t, h, "poll", nil, "registered")
	for _, op := range []string{"progress", "stop"} {
		expectMilepostState(t, h, op, map[string]any{"attempt": attempt, "user_id": operator + 1}, "unavailable")
		expectMilepostState(t, h, op, map[string]any{"attempt": attempt, "binding": testMilepostBinding(2)}, "unavailable")
		expectMilepostState(t, h, op, map[string]any{"attempt": attempt, "tenant_id": 2}, "unavailable")
	}
	expectMilepostState(t, h, "progress", map[string]any{"attempt": attempt}, "authorized")
	expectMilepostState(t, h, "stop", map[string]any{"attempt": attempt}, "stopped")
	if len(h.broker.sessions) != 0 {
		t.Fatal("scoped stop left broker session active")
	}
	next := startMilepostAttempt(t, h)
	if next == attempt {
		t.Fatal("connect reused attempt ID")
	}
	for _, op := range []string{"progress", "stop"} {
		expectMilepostState(t, h, op, map[string]any{"attempt": attempt}, "unavailable")
	}
	expectMilepostState(t, h, "prove", map[string]any{"signature": signature}, "unavailable")
	expectMilepostState(t, h, "progress", map[string]any{"attempt": next}, "pending")
	expectMilepostState(t, h, "stop", map[string]any{"attempt": next}, "stopped")
}

func TestMilepostOpaqueGenerationResetRevokesWithoutExtendingPin(t *testing.T) {
	for _, state := range []string{"pending", "authorized"} {
		t.Run(state, func(t *testing.T) {
			clock := &testClock{}
			h := testMilepostHandler(t, clock)
			expectMilepostState(t, h, "poll", nil, "registered")
			attempt := startMilepostAttempt(t, h)
			proof := signMilepostChallenge(t, h, operator)
			if state == "authorized" {
				expectMilepostState(t, h, "prove", map[string]any{"signature": proof}, "authorized")
			}
			clock.advance(44 * time.Second)
			otherKey := hex.EncodeToString(testDevicePublicKey(testDeviceKey(2)))
			expectMilepostState(t, h, "poll", map[string]any{"public_key": otherKey}, "unavailable")
			expectMilepostState(t, h, "progress", map[string]any{"attempt": attempt}, state)
			replacement := map[string]any{"generation": 5, "public_key": otherKey}
			expectMilepostState(t, h, "poll", replacement, "unavailable")
			expectMilepostState(t, h, "poll", nil, "unavailable")
			expectMilepostState(t, h, "prove", map[string]any{"signature": proof}, "unavailable")
			if len(h.broker.sessions) != 0 || len(h.broker.tickets) != 0 {
				t.Fatal("reset retained authorization in broker")
			}
			clock.advance(time.Second)
			expectMilepostState(t, h, "poll", replacement, "registered")
			expectMilepost(t, h, "status", map[string]any{"generation": 5},
				milepostResponse{State: "ready", Binding: testMilepostBinding(2)})
		})
	}
}

func TestMilepostDeadlinesRetireBrokerState(t *testing.T) {
	for _, state := range []string{"offline", "pending", "authorized"} {
		t.Run(state, func(t *testing.T) {
			clock := &testClock{}
			h := testMilepostHandler(t, clock)
			expectMilepostState(t, h, "poll", nil, "registered")
			attempt := startMilepostAttempt(t, h)
			signature := signMilepostChallenge(t, h, operator)
			if state != "pending" {
				expectMilepostState(t, h, "prove", map[string]any{"signature": signature}, "authorized")
			}
			if state == "offline" {
				clock.advance(milepostOnlineLifetime)
				expectMilepostState(t, h, "status", nil, "waiting")
			} else {
				clock.advance(30 * time.Second)
				_, response := callMilepost(t, h, "poll", nil)
				if response.State != "registered" && response.State != "challenge" {
					t.Fatalf("could not refresh registration: %+v", response)
				}
				clock.advance(29 * time.Second)
				expectMilepostState(t, h, "progress", map[string]any{"attempt": attempt}, state)
				clock.advance(time.Second)
			}
			expectMilepostState(t, h, "progress", map[string]any{"attempt": attempt}, "unavailable")
			expectMilepostState(t, h, "prove", map[string]any{"signature": signature}, "unavailable")
			if len(h.broker.sessions) != 0 || len(h.broker.tickets) != 0 {
				t.Fatal("expiry retained authorization in broker")
			}
		})
	}
}

func TestMilepostConcurrentHTTPConnectAndRedeem(t *testing.T) {
	h := testMilepostHandler(t, &testClock{})
	expectMilepostState(t, h, "poll", nil, "registered")
	exercise := func(op string, override map[string]any, expected string) {
		t.Helper()
		const workers = 12
		start := make(chan struct{})
		results := make(chan string, workers)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				<-start
				status, result := callMilepost(t, h, op, override)
				if status != http.StatusOK {
					t.Errorf("%s returned HTTP %d", op, status)
				}
				results <- result.State
			})
		}
		close(start)
		wg.Wait()
		close(results)
		accepted := 0
		for state := range results {
			switch state {
			case expected:
				accepted++
			case "unavailable":
			default:
				t.Errorf("%s returned state %s", op, state)
			}
		}
		if accepted != 1 {
			t.Fatalf("%s accepted %d concurrent calls", op, accepted)
		}
	}
	exercise("connect", nil, "pending")
	signature := signMilepostChallenge(t, h, operator)
	exercise("prove", map[string]any{"signature": signature}, "authorized")
}

func TestMilepostCurrentAuthorityRequiresTheCallAndBinding(t *testing.T) {
	clock := &testClock{}
	h := testMilepostHandler(t, clock)
	dest := destination()
	access := milepostAccess{actor: operator, role: RoleTech, enrollment: enrolled(dest)}
	ctx := context.WithValue(t.Context(), milepostAccessKey{}, access)
	if _, audit := h.broker.Connect(ctx, operator, dest); audit.Outcome != Allowed {
		t.Fatalf("current attestation denied: %s", audit.Outcome)
	}
	if _, audit := h.broker.Connect(t.Context(), operator, dest); audit.Outcome != AuthorityUnavailable {
		t.Fatalf("broker reused earlier attestation: %s", audit.Outcome)
	}
	if _, audit := h.broker.Connect(ctx, operator+1, dest); audit.Outcome != AuthorityUnavailable {
		t.Fatalf("broker accepted a different actor: %s", audit.Outcome)
	}
	dest.ClientID++
	if _, audit := h.broker.Connect(ctx, operator, dest); audit.Outcome != AuthorityUnavailable {
		t.Fatalf("broker accepted a different destination: %s", audit.Outcome)
	}
}
