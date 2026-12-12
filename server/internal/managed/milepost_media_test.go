package managed

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMilepostMediaRenewalRequestSchema(t *testing.T) {
	clock := &testClock{}
	h := testMilepostHandler(t, clock)
	raw := [sessionIDBytes]byte{1}
	id := base64.RawURLEncoding.EncodeToString(raw[:])
	signature := strings.Repeat("ab", deviceSigBytes)
	for _, op := range []string{"challenge_media", "renew_media"} {
		fields := map[string]any{"session": id}
		if op == "renew_media" {
			fields["signature"] = signature
		}
		if status, response := callMilepost(t, h, op, fields); status != http.StatusBadRequest || response != (milepostResponse{State: "unavailable"}) {
			t.Fatal("proof-only handler accepted a media operation")
		}
	}

	h.media = &deadlineTestMedia{}
	fields := map[string]any{"session": id}
	expectMilepostState(t, h, "challenge_media", fields, "unavailable")
	expectMilepostState(t, h, "renew_media", map[string]any{"session": id, "signature": signature}, "unavailable")
	for _, invalid := range []any{
		nil, 1, "", strings.Repeat("A", 22), id[:21] + "B", id + "=", "+" + id[1:], id[:3] + "\n" + id[4:],
	} {
		if status, _ := callMilepost(t, h, "challenge_media", map[string]any{"session": invalid}); status != http.StatusBadRequest {
			t.Fatal("accepted a malformed or zero renewal session")
		}
	}
	for _, tc := range []struct {
		op     string
		fields map[string]any
	}{
		{"challenge_media", nil},
		{"challenge_media", map[string]any{"session": id, "signature": signature}},
		{"challenge_media", map[string]any{"session": id, "attempt": strings.Repeat("ab", 16)}},
		{"renew_media", fields},
		{"renew_media", map[string]any{"session": id, "signature": strings.ToUpper(signature)}},
		{"renew_media", map[string]any{"session": id, "signature": signature, "binding": testMilepostBinding(1)}},
	} {
		if status, _ := callMilepost(t, h, tc.op, tc.fields); status != http.StatusBadRequest {
			t.Fatalf("%s accepted a noncanonical field set", tc.op)
		}
	}
}

type deadlineTestMedia struct {
	id       string
	deadline time.Time
	active   bool
	stopped  bool
}

func (m *deadlineTestMedia) StartManagedMedia(id string, deadline time.Time) (string, bool) {
	m.id, m.deadline = id, deadline
	return "test-host-key", true
}

func (m *deadlineTestMedia) ClaimManagedViewer(string) (string, bool) { return "", false }

func (m *deadlineTestMedia) RefreshManagedMedia(id string) bool {
	return m.ManagedMediaActive(id)
}

func (m *deadlineTestMedia) ManagedMediaActive(id string) bool {
	return m.id == id && m.active && !m.stopped
}

func (m *deadlineTestMedia) ExtendManagedMedia(id string, deadline time.Time) bool {
	if !m.ManagedMediaActive(id) {
		return false
	}
	m.deadline = deadline
	return true
}

func (m *deadlineTestMedia) StopManagedMedia(id string) {
	if m.id == id {
		m.stopped = true
	}
}

func TestMilepostMediaRenewalCannotPassBrokerHardDeadline(t *testing.T) {
	clock := &testClock{}
	h := testMilepostHandler(t, clock)
	media := &deadlineTestMedia{}
	h.media = media

	expectMilepostState(t, h, "poll", nil, "registered")
	attempt := startMilepostAttempt(t, h)
	launchSignature := signMilepostChallenge(t, h, operator)
	status, response := callMilepost(t, h, "prove_media", map[string]any{"signature": launchSignature})
	current := h.broker.sessions[response.Session]
	if status != http.StatusOK || response.State != "authorized" || current == nil || response.Session != media.id ||
		current.grant.Binding.ID != media.id || !media.deadline.Equal(clock.now().Add(milepostOnlineLifetime)) {
		t.Fatal("media did not use the broker grant and initial registration cutoff")
	}
	hard := current.grant.Binding.HardDeadline
	media.active = true
	fields := map[string]any{"session": media.id}
	const interval = 40 * time.Second
	for range int(sessionLifetime/interval) - 1 {
		clock.advance(interval)
		challenge := current.grant.RenewalChallenge
		expectMilepost(t, h, "challenge_media", fields, milepostResponse{
			State: "renewal", StaffID: operator, Challenge: hex.EncodeToString(challenge.SigningBytes()),
		})
		proof := signDeviceProof(t, challenge, 1)
		expectMilepostState(t, h, "renew_media", map[string]any{
			"session": media.id, "signature": hex.EncodeToString(proof.Signature),
		}, "renewed")
		registration := h.online[destination()]
		deadline := earlier(clock.now().Add(milepostOnlineLifetime), hard)
		if !media.deadline.Equal(deadline) || !registration.attempt.authorizedUntil.Equal(deadline) ||
			!registration.expiresAt.Equal(clock.now().Add(milepostOnlineLifetime)) ||
			!current.grant.Binding.HardDeadline.Equal(hard) || current.grant.RenewalChallenge.Nonce == challenge.Nonce {
			t.Fatal("renewal did not move the registration and grant together under the permanent hard cutoff")
		}
	}
	if !media.deadline.Equal(hard) || !hard.Equal(clock.now().Add(interval)) {
		t.Fatal("test did not reach the immutable grant cutoff")
	}
	proof := signDeviceProof(t, current.grant.RenewalChallenge, 1)
	clock.advance(interval)
	expectMilepostState(t, h, "renew_media", map[string]any{
		"session": media.id, "signature": hex.EncodeToString(proof.Signature),
	}, "unavailable")
	expectMilepostState(t, h, "challenge_media", fields, "unavailable")
	expectMilepostState(t, h, "progress", map[string]any{"attempt": attempt}, "unavailable")
	if !media.stopped || len(h.broker.sessions) != 0 {
		t.Fatal("hard expiry did not retire the transport and broker grant")
	}
}
