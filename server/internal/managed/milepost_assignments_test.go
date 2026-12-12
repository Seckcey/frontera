package managed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var (
	testAssignmentAuthority  = strings.Repeat("a3", sha256.Size)
	otherAssignmentAuthority = strings.Repeat("c5", sha256.Size)
)

type testAssignmentMedia struct {
	id         string
	deadline   time.Time
	viewer     bool
	receipt    chan bool
	stopNotice chan struct{}
}

// Like the real transport, these methods are called under the adapter lock.
func (m *testAssignmentMedia) StartManagedMedia(id string, due time.Time) (string, <-chan bool, bool) {
	return m.start(id, due)
}

func (m *testAssignmentMedia) StartAssignedMedia(id string, due time.Time) (string, <-chan bool, bool) {
	return m.start(id, due)
}

func (m *testAssignmentMedia) start(id string, due time.Time) (string, <-chan bool, bool) {
	if m.id != "" {
		return "", nil, false
	}
	m.id, m.deadline, m.viewer = id, due, false
	m.receipt = make(chan bool, 1)
	return "synthetic-host", m.receipt, true
}

func (m *testAssignmentMedia) ClaimManagedViewer(id string) (string, bool) {
	if m.id != id || m.viewer {
		return "", false
	}
	m.viewer = true
	return "synthetic-viewer", true
}

func (m *testAssignmentMedia) RefreshManagedMedia(id string) bool { return m.id == id }
func (m *testAssignmentMedia) ManagedMediaActive(id string) bool  { return m.id == id && m.viewer }

func (m *testAssignmentMedia) ExtendManagedMedia(id string, due time.Time) bool {
	if !m.ManagedMediaActive(id) {
		return false
	}
	m.deadline = due
	return true
}

func (m *testAssignmentMedia) StopManagedMedia(id string) {
	if m.id == id {
		m.receipt <- m.viewer
		m.id = ""
		if m.stopNotice != nil {
			close(m.stopNotice)
			m.stopNotice = nil
		}
	}
}

func newTestAssignment(t *testing.T, clock *testClock) (*milepostHandler, *testAssignmentMedia) {
	t.Helper()
	media := &testAssignmentMedia{}
	raw, err := NewMilepostMediaHandlerWithAssignments(testMilepostSecret, media, MilepostScope{
		Destination: destination(), StaffID: operator,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := raw.(*milepostHandler)
	if clock != nil {
		h.now = clock.now
		h.broker = NewBroker(milepostAuthority{now: clock.now}, clock.now)
	}
	t.Cleanup(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, registered := range h.online {
			h.stop(registered)
		}
	})
	return h, media
}

func assignmentFields(op string, fields map[string]any) map[string]any {
	body := testMilepostFields("poll", nil)
	delete(body, "public_key")
	body["op"] = op
	if op == "wfh_poll" || op == "wfh_prove_media" || op == "wfh_challenge_media" || op == "wfh_renew_media" {
		body["public_key"] = hex.EncodeToString(testDevicePublicKey(testDeviceKey(1)))
	}
	if op != "wfh_poll" {
		body["authority"] = testAssignmentAuthority
	}
	maps.Copy(body, fields)
	return body
}

func callAssignment(t *testing.T, h http.Handler, op string, fields map[string]any) (int, milepostResponse) {
	t.Helper()
	body, err := json.Marshal(assignmentFields(op, fields))
	if err != nil {
		t.Errorf("marshal %s: %v", op, err)
		return 0, milepostResponse{}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, body))
	var response milepostResponse
	decoder := json.NewDecoder(rec.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		t.Errorf("decode %s: %v", op, err)
	}
	return rec.Code, response
}

func expectAssignment(t *testing.T, h http.Handler, op string, fields map[string]any, state string) {
	t.Helper()
	if status, got := callAssignment(t, h, op, fields); status != http.StatusOK || got != (milepostResponse{State: state}) {
		t.Fatalf("%s got HTTP %d state %q, want HTTP 200 state %q only", op, status, got.State, state)
	}
}

func beginAssignment(t *testing.T, h http.Handler, expiresAt int64) map[string]any {
	t.Helper()
	fields := map[string]any{"expires_at": expiresAt}
	status, response := callAssignment(t, h, "wfh_connect", fields)
	var attempt [milepostAttemptBytes]byte
	if status != http.StatusOK || response != (milepostResponse{State: "pending", Attempt: response.Attempt}) ||
		!decodeMilepostHex(response.Attempt, attempt[:]) || attempt == [milepostAttemptBytes]byte{} {
		t.Fatalf("connect got HTTP %d state %q", status, response.State)
	}
	fields["attempt"] = response.Attempt
	return fields
}

func assignmentProof(t *testing.T, h http.Handler, operation DeviceOperation, session string) string {
	t.Helper()
	op, state := "wfh_poll", "challenge"
	var fields map[string]any
	var rawSession [sessionIDBytes]byte
	if operation == RenewDeviceProof {
		op, state = "wfh_challenge_media", "renewal"
		fields = map[string]any{"session": session}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(session)
		if err != nil || len(decoded) != sessionIDBytes {
			t.Fatal("bad test session")
		}
		copy(rawSession[:], decoded)
	}
	status, response := callAssignment(t, h, op, fields)
	if status != http.StatusOK || response != (milepostResponse{
		State: state, Authority: testAssignmentAuthority, Challenge: response.Challenge,
	}) {
		t.Fatalf("%s got HTTP %d state %q without exactly its employee proof fields", op, status, response.State)
	}
	authority, err := hex.DecodeString(testAssignmentAuthority)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := enrolled(destination())
	want := append([]byte("frontera-employee-device-proof-v1\x00"), byte(operation))
	want = append(want, authority...)
	for _, value := range []uint64{uint64(enrollment.TenantID), uint64(enrollment.ClientID), uint64(enrollment.AgentID), enrollment.Generation} {
		want = binary.BigEndian.AppendUint64(want, value)
	}
	want = append(want, enrollment.DeviceKeyHash[:]...)
	want = append(want, rawSession[:]...)
	got, err := hex.DecodeString(response.Challenge)
	if err != nil || len(got) != len(want)+sha256.Size || !bytes.HasPrefix(got, want) ||
		bytes.Equal(got[len(want):], make([]byte, sha256.Size)) || strings.ToLower(response.Challenge) != response.Challenge {
		t.Fatal("employee proof did not bind the exact scope, key, operation, session and fresh nonce")
	}
	digest := sha256.Sum256(got)
	r, s, err := ecdsa.Sign(rand.Reader, testDeviceKey(1), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var signature [deviceSigBytes]byte
	r.FillBytes(signature[:deviceScalarBytes])
	s.FillBytes(signature[deviceScalarBytes:])
	return hex.EncodeToString(signature[:])
}

func authorizeAssignment(t *testing.T, h http.Handler) (string, string) {
	t.Helper()
	signature := assignmentProof(t, h, LaunchDeviceProof, "")
	status, response := callAssignment(t, h, "wfh_prove_media", map[string]any{"signature": signature})
	if status != http.StatusOK || !validMilepostSession(response.Session) ||
		response != (milepostResponse{State: "authorized", Session: response.Session, HostKey: "synthetic-host"}) {
		t.Fatalf("proof got HTTP %d state %q without exactly a host credential", status, response.State)
	}
	return response.Session, signature
}

func claimAssignment(t *testing.T, h http.Handler, fields map[string]any, session string) {
	t.Helper()
	if status, response := callAssignment(t, h, "wfh_viewer", fields); status != http.StatusOK ||
		response != (milepostResponse{State: "authorized", Session: session, ViewerKey: "synthetic-viewer"}) {
		t.Fatalf("viewer got HTTP %d state %q without exactly a viewer credential", status, response.State)
	}
}

func TestMilepostAssignmentLifecycleKeepsStaffAndEmployeeProofSeparate(t *testing.T) {
	clock := &testClock{}
	h, media := newTestAssignment(t, clock)
	expiresAt := clock.now().Add(25 * time.Second).Unix()
	expectMilepostState(t, h, "poll", nil, "registered")
	expectAssignment(t, h, "wfh_connect", map[string]any{"expires_at": expiresAt}, "unavailable")
	expectAssignment(t, h, "wfh_poll", map[string]any{
		"public_key": hex.EncodeToString(testDevicePublicKey(testDeviceKey(2))),
	}, "unavailable")
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	staff := startMilepostAttempt(t, h)
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	expectAssignment(t, h, "wfh_connect", map[string]any{"expires_at": expiresAt}, "unavailable")
	staffSignature := signMilepostChallenge(t, h, operator)
	expectMilepostState(t, h, "stop", map[string]any{"attempt": staff}, "stopped")

	attempt := beginAssignment(t, h, expiresAt)
	expectMilepostState(t, h, "connect", nil, "unavailable")
	expectMilepostState(t, h, "poll", nil, "registered")
	expectAssignment(t, h, "wfh_progress", attempt, "pending")
	expectAssignment(t, h, "wfh_viewer", attempt, "unavailable")
	expectAssignment(t, h, "wfh_prove_media", map[string]any{"signature": staffSignature}, "unavailable")
	employeeProof := assignmentProof(t, h, LaunchDeviceProof, "")
	expectMilepostState(t, h, "prove_media", map[string]any{"signature": employeeProof}, "unavailable")
	expectAssignment(t, h, "wfh_prove_media", map[string]any{
		"signature": employeeProof, "public_key": hex.EncodeToString(testDevicePublicKey(testDeviceKey(2))),
	}, "unavailable")
	expectAssignment(t, h, "wfh_prove_media", map[string]any{
		"signature": employeeProof, "authority": otherAssignmentAuthority,
	}, "unavailable")

	session, signature := authorizeAssignment(t, h)
	h.mu.Lock()
	joinDue, viewer := media.deadline, media.viewer
	h.mu.Unlock()
	if !joinDue.Equal(time.Unix(expiresAt, 0)) || viewer {
		t.Fatal("proof did not cap the transport at assignment expiry or authorized the viewer early")
	}
	expectAssignment(t, h, "wfh_prove_media", map[string]any{"signature": signature}, "unavailable")
	for name, value := range map[string]any{"authority": otherAssignmentAuthority, "expires_at": expiresAt + 1, "attempt": strings.Repeat("b2", 16)} {
		wrong := maps.Clone(attempt)
		wrong[name] = value
		expectAssignment(t, h, "wfh_progress", wrong, "unavailable")
		expectAssignment(t, h, "wfh_viewer", wrong, "unavailable")
		expectAssignment(t, h, "wfh_stop", wrong, "unavailable")
	}
	expectMilepostState(t, h, "stop", map[string]any{"attempt": attempt["attempt"]}, "unavailable")
	claimAssignment(t, h, attempt, session)
	expectAssignment(t, h, "wfh_viewer", attempt, "unavailable")
	clock.advance(3 * time.Second)
	expectAssignment(t, h, "wfh_progress", attempt, "authorized")
	wrongSession := [sessionIDBytes]byte{1}
	expectAssignment(t, h, "wfh_challenge_media", map[string]any{
		"session": base64.RawURLEncoding.EncodeToString(wrongSession[:]),
	}, "unavailable")
	renewal := map[string]any{"session": session, "signature": assignmentProof(t, h, RenewDeviceProof, session)}
	expectAssignment(t, h, "wfh_renew_media", renewal, "renewed")
	expectAssignment(t, h, "wfh_renew_media", renewal, "unavailable")
	h.mu.Lock()
	renewDue := media.deadline
	h.mu.Unlock()
	if !renewDue.Equal(time.Unix(expiresAt, 0)) {
		t.Fatal("device renewal extended past immutable assignment expiry")
	}
	expectAssignment(t, h, "wfh_stop", attempt, "stop_confirmed")
	expectAssignment(t, h, "wfh_progress", attempt, "unavailable")
	expectAssignment(t, h, "wfh_renew_media", renewal, "unavailable")
	startMilepostAttempt(t, h)
}

func TestMilepostAssignmentTimersAndDeviceBound(t *testing.T) {
	clock := &testClock{}
	h, media := newTestAssignment(t, clock)
	expiresAt := clock.now().Add(time.Hour).Unix()
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	first := beginAssignment(t, h, expiresAt)
	h.mu.Lock()
	online := h.online[destination()]
	old := online.attempt.assignment
	h.mu.Unlock()
	clock.advance(assignmentFreshness - time.Second)
	assignmentProof(t, h, LaunchDeviceProof, "")
	clock.advance(time.Second)
	expectAssignment(t, h, "wfh_progress", first, "unavailable")
	second := beginAssignment(t, h, expiresAt)
	h.expireAssignment(online, old)
	expectAssignment(t, h, "wfh_progress", second, "pending")
	session, _ := authorizeAssignment(t, h)
	claimAssignment(t, h, second, session)
	for i := 0; i < 8; i++ {
		clock.advance(5 * time.Second)
		expectAssignment(t, h, "wfh_poll", nil, "registered")
		expectAssignment(t, h, "wfh_progress", second, "authorized")
	}
	clock.advance(5 * time.Second)
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	expectAssignment(t, h, "wfh_progress", second, "unavailable")
	h.mu.Lock()
	stopped := media.id == ""
	h.mu.Unlock()
	if !stopped {
		t.Fatal("device polling extended an unsigned media deadline")
	}
	next := beginAssignment(t, h, expiresAt)
	authorizeAssignment(t, h)
	expectAssignment(t, h, "wfh_poll", map[string]any{"generation": 8}, "unavailable")
	expectAssignment(t, h, "wfh_viewer", next, "unavailable")
	expectMilepostState(t, h, "poll", nil, "unavailable")
	clock.advance(milepostOnlineLifetime)
	expectAssignment(t, h, "wfh_poll", map[string]any{"generation": 8}, "registered")
}

func TestMilepostAssignmentHardDeadlineCannotBeRenewed(t *testing.T) {
	clock := &testClock{}
	h, media := newTestAssignment(t, clock)
	hard := clock.now().Add(sessionLifetime)
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	attempt := beginAssignment(t, h, clock.now().Add(time.Hour).Unix())
	session, _ := authorizeAssignment(t, h)
	claimAssignment(t, h, attempt, session)
	const progressStep = 6 * time.Second
	for elapsed := progressStep; elapsed < sessionLifetime; elapsed += progressStep {
		clock.advance(progressStep)
		expectAssignment(t, h, "wfh_progress", attempt, "authorized")
		if elapsed%(42*time.Second) == 0 {
			expectAssignment(t, h, "wfh_renew_media", map[string]any{
				"session": session, "signature": assignmentProof(t, h, RenewDeviceProof, session),
			}, "renewed")
		}
	}
	h.mu.Lock()
	due := media.deadline
	h.mu.Unlock()
	if !due.Equal(hard) {
		t.Fatal("the transport did not retain the original 30-minute cutoff")
	}
	clock.advance(progressStep)
	expectAssignment(t, h, "wfh_progress", attempt, "unavailable")
	expectAssignment(t, h, "wfh_challenge_media", map[string]any{"session": session}, "unavailable")
}

func TestMilepostAssignmentExpiresWithoutAnotherRequest(t *testing.T) {
	h, media := newTestAssignment(t, nil)
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	fields := beginAssignment(t, h, h.now().Add(time.Minute).Unix())
	session, _ := authorizeAssignment(t, h)
	claimAssignment(t, h, fields, session)
	h.mu.Lock()
	notice := make(chan struct{})
	media.stopNotice = notice
	online := h.online[destination()]
	online.attempt.assignment.freshUntil = h.now().Add(20 * time.Millisecond)
	h.scheduleAssignment(online)
	h.mu.Unlock()
	select {
	case <-notice:
	case <-time.After(2 * time.Second):
		t.Fatal("the assignment lost freshness but left its transport running")
	}
	expectAssignment(t, h, "wfh_progress", fields, "unavailable")
}

func TestMilepostAssignmentScopeSchemaAndOwnershipRace(t *testing.T) {
	clock := &testClock{}
	h, _ := newTestAssignment(t, clock)
	pin := MilepostScope{Destination: destination(), StaffID: operator}
	if got, err := NewMilepostMediaHandlerWithAssignments(testMilepostSecret, &deadlineTestMedia{}, pin); got != nil || err == nil {
		t.Fatal("assignment support accepted a transport without an employee media capability")
	}
	plain, _ := NewMilepostHandler(testMilepostSecret)
	legacy, _ := NewMilepostMediaHandler(testMilepostSecret, &testAssignmentMedia{}, pin)
	for _, old := range []http.Handler{plain, legacy} {
		if status, _ := callAssignment(t, old, "wfh_poll", nil); status != http.StatusBadRequest {
			t.Fatal("legacy constructor enabled an employee operation")
		}
	}
	for _, bad := range []MilepostScope{{Destination: destination()}, {StaffID: operator}} {
		if got, err := NewMilepostMediaHandlerWithAssignments(testMilepostSecret, &testAssignmentMedia{}, bad); got != nil || err == nil {
			t.Fatal("assignment support accepted an unpinned destination or staff user")
		}
	}
	expectAssignment(t, h, "wfh_poll", map[string]any{"tenant_id": 2}, "unavailable")
	expectMilepostState(t, h, "status", map[string]any{"user_id": operator + 1}, "unavailable")
	expiresAt := clock.now().Add(time.Hour).Unix()
	for _, fields := range []map[string]any{
		nil, {"expires_at": -1}, {"expires_at": int64(maxAssignmentExpiry + 1)},
		{"expires_at": json.RawMessage("9223372036854775808")}, {"expires_at": "1800000001"},
		{"expires_at": expiresAt, "user_id": operator}, {"expires_at": expiresAt, "binding": testMilepostBinding(1)},
		{"expires_at": expiresAt, "authority": strings.ToUpper(testAssignmentAuthority)},
		{"expires_at": expiresAt, "authority": strings.Repeat("0", 64)},
	} {
		if status, _ := callAssignment(t, h, "wfh_connect", fields); status != http.StatusBadRequest {
			t.Fatal("accepted a missing, additional or malformed assignment field")
		}
	}
	body, err := json.Marshal(assignmentFields("wfh_connect", map[string]any{"expires_at": expiresAt}))
	if err != nil {
		t.Fatal(err)
	}
	body = append(body[:len(body)-1], []byte(`,"op":"wfh_connect"}`)...)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, body))
	if rec.Code != http.StatusBadRequest {
		t.Fatal("accepted a duplicate field")
	}
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	expectAssignment(t, h, "wfh_connect", map[string]any{"expires_at": clock.now().Unix()}, "unavailable")
	goNow := make(chan struct{})
	results := make(chan milepostResponse, 2)
	go func() {
		<-goNow
		_, response := callAssignment(t, h, "wfh_connect", map[string]any{"expires_at": expiresAt})
		results <- response
	}()
	go func() {
		<-goNow
		_, response := callMilepost(t, h, "connect", nil)
		results <- response
	}()
	close(goNow)
	states := map[string]int{}
	for range 2 {
		states[(<-results).State]++
	}
	if states["pending"] != 1 || states["unavailable"] != 1 {
		t.Fatal("staff and employee admitted simultaneous attempts")
	}
}

func TestMilepostAssignmentStopRevokesOnCanceledRequest(t *testing.T) {
	h, _ := newTestAssignment(t, nil)
	expectAssignment(t, h, "wfh_poll", nil, "registered")
	attempt := beginAssignment(t, h, h.now().Add(time.Minute).Unix())
	session, _ := authorizeAssignment(t, h)
	claimAssignment(t, h, attempt, session)
	body, err := json.Marshal(assignmentFields("wfh_stop", attempt))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, testMilepostRequest(http.MethodPost, milepostPath, body).WithContext(ctx))
	if rec.Code != http.StatusOK || rec.Body.String() != "{\"state\":\"stop_unconfirmed\"}\n" {
		t.Fatal("canceled Stop did not retire the attempt with an unconfirmed receipt")
	}
	expectAssignment(t, h, "wfh_progress", attempt, "unavailable")
}
