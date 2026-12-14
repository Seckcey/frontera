package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

var managedTestSecret = strings.Repeat("a1", 32)

type managedTestLab struct {
	*lab
	deviceKey *ecdsa.PrivateKey
	publicKey string
	binding   string
}

func newManagedTestLab(t *testing.T) *managedTestLab {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	defer func() {
		if server.Config.Handler == nil {
			server.Close()
		}
	}()
	origin := &url.URL{Scheme: "http", Host: server.Listener.Addr().String()}
	app := newService(origin, netip.MustParseAddr("127.0.0.1"), t.TempDir(), nil)
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{technician: "Test technician", business: "Example client", device: "Front desk"},
	}
	broker, err := managed.NewMilepostMediaHandler(managedTestSecret, transport)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = managedFixtureRoutes(app, broker, http.NotFoundHandler())
	server.Start()
	server.Client().Timeout = 5 * time.Second
	ctx, cancel := context.WithCancel(t.Context())
	go app.maintain(ctx)
	t.Cleanup(func() {
		defer cancel()
		app.shutdown()
		server.Close()
		deadline, stop := context.WithTimeout(context.Background(), 4*time.Second)
		defer stop()
		app.waitForSockets(deadline)
	})
	return newManagedDeviceFixture(t, &lab{app: app, server: server})
}

func newManagedDeviceFixture(t *testing.T, connected *lab) *managedTestLab {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(publicKey.Bytes())
	return &managedTestLab{
		lab: connected, deviceKey: key,
		publicKey: hex.EncodeToString(publicKey.Bytes()), binding: hex.EncodeToString(hash[:]),
	}
}

func (h *managedTestLab) request(ctx context.Context, op string, extras map[string]any) (*http.Request, error) {
	fields := map[string]any{"op": op, "tenant_id": 11, "client_id": 21, "agent_id": 31, "generation": 1}
	if op != "poll" && !strings.HasPrefix(op, "wfh_") {
		fields["user_id"], fields["role"] = 42, "tech"
	}
	switch op {
	case "poll", "prove", "prove_media", "challenge_media", "renew_media", "wfh_poll", "wfh_prove_media":
		fields["public_key"] = h.publicKey
	case "connect", "progress", "stop", "viewer":
		fields["binding"] = h.binding
	}
	for key, value := range extras {
		fields[key] = value
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.server.URL+"/v1/milepost", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+managedTestSecret)
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func (h *managedTestLab) call(t *testing.T, op string, fields map[string]any) map[string]any {
	t.Helper()
	req, err := h.request(t.Context(), op, fields)
	if err != nil {
		t.Fatalf("could not prepare %s request", op)
	}
	result, err := h.sendRequest(req)
	if err != nil {
		t.Fatalf("%s HTTP request failed: %v", op, err)
	}
	return result
}

func (h *managedTestLab) sendRequest(req *http.Request) (map[string]any, error) {
	resp, err := h.server.Client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not complete broker request")
	}
	defer resp.Body.Close()
	var result map[string]any
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&result) != nil {
		return nil, fmt.Errorf("invalid broker response (HTTP %d)", resp.StatusCode)
	}
	return result, nil
}

type managedStopResult struct {
	reply map[string]any
	err   error
}

func (h *managedTestLab) stopAsync(t *testing.T, scope map[string]any) <-chan managedStopResult {
	t.Helper()
	req, err := h.request(t.Context(), "stop", scope)
	if err != nil {
		t.Fatal("could not prepare stop request")
	}
	done := make(chan managedStopResult, 1)
	go func() {
		reply, err := h.sendRequest(req)
		done <- managedStopResult{reply: reply, err: err}
	}()
	return done
}

func wantManagedStop(t *testing.T, done <-chan managedStopResult, want string) {
	t.Helper()
	select {
	case result := <-done:
		if result.err != nil || len(result.reply) != 1 || result.reply["state"] != want {
			t.Fatalf("stop returned state %q, want %q with no other fields (error %v)", result.reply["state"], want, result.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return")
	}
}

func (h *managedTestLab) wantState(t *testing.T, op, want string, fields map[string]any) {
	t.Helper()
	if result := h.call(t, op, fields); len(result) != 1 || result["state"] != want {
		t.Fatalf("%s did not return state %q alone", op, want)
	}
}

func (h *managedTestLab) connectAndSign(t *testing.T) (string, string) {
	t.Helper()
	h.wantState(t, "poll", "registered", nil)
	connect := h.call(t, "connect", nil)
	attempt, ok := connect["attempt"].(string)
	if !ok || connect["state"] != "pending" {
		t.Fatal("could not start managed attempt")
	}
	poll := h.call(t, "poll", nil)
	challenge, ok := poll["challenge"].(string)
	if !ok || poll["state"] != "challenge" {
		t.Fatal("could not read device challenge")
	}
	return attempt, h.signChallenge(t, challenge)
}

func (h *managedTestLab) signChallenge(t *testing.T, challenge string) string {
	t.Helper()
	raw, err := hex.DecodeString(challenge)
	if err != nil || len(raw) != 154 {
		t.Fatal("invalid device challenge encoding")
	}
	digest := sha256.Sum256(raw)
	r, s, err := ecdsa.Sign(rand.Reader, h.deviceKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return hex.EncodeToString(signature[:])
}

func (h *managedTestLab) renewalChallenge(t *testing.T, id string) string {
	t.Helper()
	response := h.call(t, "challenge_media", map[string]any{"session": id})
	challenge, ok := response["challenge"].(string)
	if !ok || len(response) != 3 || response["state"] != "renewal" || response["user_id"] != float64(42) {
		t.Fatal("did not receive the exact scoped renewal challenge")
	}
	raw, err := hex.DecodeString(challenge)
	const domain = "frontera-managed-device-proof-v1\x00"
	sessionBytes, idErr := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) != 154 || challenge != hex.EncodeToString(raw) ||
		string(raw[:len(domain)]) != domain || raw[len(domain)] != byte(managed.RenewDeviceProof) ||
		idErr != nil || !bytes.Equal(raw[106:122], sessionBytes) {
		t.Fatal("renewal challenge did not bind the signaling session to operation 2")
	}
	return challenge
}

func managedKeyResponse(t *testing.T, response map[string]any, field string) (string, string) {
	t.Helper()
	id, _ := response["session"].(string)
	key, _ := response[field].(string)
	rawID, idErr := base64.RawURLEncoding.Strict().DecodeString(id)
	rawKey, keyErr := base64.RawURLEncoding.Strict().DecodeString(key)
	if len(response) != 3 || response["state"] != "authorized" ||
		idErr != nil || len(rawID) != 16 || keyErr != nil || len(rawKey) != 32 {
		t.Fatalf("expected authorized session and only the %s credential", field)
	}
	return id, key
}

func TestManagedMilepostCredentialsRequireProofAndExactStaff(t *testing.T) {
	h := newManagedTestLab(t)
	request, err := h.request(t.Context(), "poll", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Del("Authorization")
	resp, err := h.server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("private adapter accepted an unauthenticated request")
	}

	attempt, _ := h.connectAndSign(t)
	scope := map[string]any{"attempt": attempt}
	h.wantState(t, "stop", "stopped", scope)

	attempt, signature := h.connectAndSign(t)
	scope = map[string]any{"attempt": attempt}
	h.wantState(t, "viewer", "unavailable", scope)
	h.wantState(t, "prove", "authorized", map[string]any{"signature": signature})
	h.wantState(t, "viewer", "unavailable", scope)
	h.wantState(t, "stop", "stopped", scope)

	registration := time.Now()
	attempt, signature = h.connectAndSign(t)
	scope = map[string]any{"attempt": attempt}
	h.wantState(t, "prove_media", "unavailable", map[string]any{"signature": strings.Repeat("00", 64)})
	h.wantState(t, "prove_media", "unavailable", map[string]any{"signature": signature, "role": "admin"})
	proof := map[string]any{"signature": signature}
	approvedAt := time.Now()
	id, hostKey := managedKeyResponse(t, h.call(t, "prove_media", proof), "host_key")
	h.wantState(t, "prove_media", "unavailable", proof)
	h.wantState(t, "challenge_media", "unavailable", map[string]any{"session": id})
	h.wantState(t, "renew_media", "unavailable", map[string]any{"session": id, "signature": signature})
	for _, mismatch := range []map[string]any{
		{"attempt": strings.Repeat("a1", 16)}, {"user_id": 41}, {"role": "admin"},
		{"binding": strings.Repeat("b1", 32)}, {"tenant_id": 12}, {"client_id": 22}, {"agent_id": 32},
	} {
		fields := map[string]any{"attempt": attempt}
		for key, value := range mismatch {
			fields[key] = value
		}
		h.wantState(t, "viewer", "unavailable", fields)
	}
	h.app.mu.Lock()
	current := h.app.sessions[id]
	deadline, firstJoin := current.lifetime, current.joinDeadline
	h.app.mu.Unlock()
	if deadline.Before(registration) || deadline.After(approvedAt.Add(45*time.Second)) || firstJoin.After(approvedAt.Add(13*time.Second)) {
		t.Fatal("session exceeded its proof-time registration or join deadline")
	}
	h.wantState(t, "poll", "registered", nil)
	h.wantState(t, "progress", "authorized", scope)
	viewerID, viewerKey := managedKeyResponse(t, h.call(t, "viewer", scope), "viewer_key")
	if viewerID != id || viewerKey == hostKey {
		t.Fatal("viewer invitation did not use its own credential for the proved session")
	}
	h.wantState(t, "viewer", "unavailable", scope)
	h.wantState(t, "progress", "unavailable", map[string]any{"attempt": attempt, "role": "admin"})
	h.wantState(t, "progress", "authorized", scope)
	h.app.mu.Lock()
	unchanged := current.lifetime.Equal(deadline) && current.joinDeadline.Equal(firstJoin)
	h.app.mu.Unlock()
	if !unchanged {
		t.Fatal("poll or progress extended an immutable deadline")
	}
	h.wantState(t, "poll", "unavailable", map[string]any{"generation": 2})
	h.wantState(t, "progress", "unavailable", scope)
	for role, key := range map[string]string{"host": hostKey, "viewer": viewerKey} {
		peer := h.connect(t, h.server.URL)
		send(t, peer, joinData(id, role, key))
		receive(t, peer, "error")
		expectClose(t, peer)
	}
}

func (h *managedTestLab) pairMedia(t *testing.T) (string, map[string]any, *websocket.Conn, *websocket.Conn) {
	t.Helper()
	attempt, signature := h.connectAndSign(t)
	scope := map[string]any{"attempt": attempt}
	id, hostKey := managedKeyResponse(t, h.call(t, "prove_media", map[string]any{"signature": signature}), "host_key")
	_, viewerKey := managedKeyResponse(t, h.call(t, "viewer", scope), "viewer_key")
	for role, wrongKey := range map[string]string{"host": viewerKey, "viewer": hostKey} {
		peer := h.connect(t, h.server.URL)
		send(t, peer, joinData(id, role, wrongKey))
		receive(t, peer, "error")
		expectClose(t, peer)
	}
	host := h.connect(t, h.server.URL)
	viewer := h.connect(t, h.server.URL)
	send(t, host, joinData(id, "host", hostKey))
	send(t, viewer, joinData(id, "viewer", viewerKey))
	for role, peer := range map[string]*websocket.Conn{"host": host, "viewer": viewer} {
		joined := receive(t, peer, "joined")
		if joined.ID != id || joined.Role != role || joined.Device != "Front desk" || joined.Business != "Example client" ||
			joined.Technician != "Test technician" || joined.Relay || joined.ICEServers == nil || len(joined.ICEServers) != 0 {
			t.Fatal("unexpected managed signaling identity")
		}
		receive(t, peer, "ready")
	}
	h.startOffer(t, host, viewer)
	send(t, host, map[string]string{"type": "answer", "sdp": sdp("cd")})
	receive(t, viewer, "answer")
	for _, peer := range []*websocket.Conn{host, viewer} {
		lease := receive(t, peer, "lease")
		if lease.ID != id || lease.TTLMillis <= 0 || lease.TTLMillis > managedStaffTTL.Milliseconds() || lease.Seq != 1 {
			t.Fatal("initial lease exceeded current staff authority")
		}
	}
	return id, scope, host, viewer
}

func TestManagedMediaRenewalMovesOnlyTheSignedDeviceBound(t *testing.T) {
	h := newManagedTestLab(t)
	id, scope, host, viewer := h.pairMedia(t)
	h.app.mu.Lock()
	current := h.app.sessions[id]
	initialDeadline := current.lifetime
	h.app.mu.Unlock()

	h.wantState(t, "poll", "registered", nil)
	h.wantState(t, "progress", "authorized", scope)
	for _, peer := range []*websocket.Conn{host, viewer} {
		receive(t, peer, "lease")
	}
	h.app.mu.Lock()
	deadline, join, staff, lease, seq := current.lifetime, current.joinDeadline, current.managed.staffDeadline, current.leaseDeadline, current.seq
	h.app.mu.Unlock()
	if !deadline.Equal(initialDeadline) {
		t.Fatal("ordinary poll or progress moved the signed device bound")
	}
	challenge := h.renewalChallenge(t, id)
	signature := h.signChallenge(t, challenge)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublicKey, err := otherKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, mismatch := range []map[string]any{
		{"session": randomToken(16)}, {"role": "admin"}, {"user_id": 41}, {"tenant_id": 12},
		{"client_id": 22}, {"agent_id": 32}, {"public_key": hex.EncodeToString(otherPublicKey)},
	} {
		fields := map[string]any{"session": id}
		for key, value := range mismatch {
			fields[key] = value
		}
		h.wantState(t, "challenge_media", "unavailable", fields)
		fields["signature"] = signature
		h.wantState(t, "renew_media", "unavailable", fields)
	}
	h.wantState(t, "renew_media", "unavailable", map[string]any{"session": id, "signature": strings.Repeat("00", 64)})
	if h.renewalChallenge(t, id) != challenge {
		t.Fatal("challenge read or invalid renewal rotated the nonce")
	}
	h.app.mu.Lock()
	unchanged := current.lifetime.Equal(deadline) && current.joinDeadline.Equal(join) &&
		current.managed.staffDeadline.Equal(staff) && current.leaseDeadline.Equal(lease) && current.seq == seq
	h.app.mu.Unlock()
	if !unchanged {
		t.Fatal("challenge or rejected proof changed a media deadline")
	}

	proof := map[string]any{"session": id, "signature": signature}
	before := time.Now()
	h.wantState(t, "renew_media", "renewed", proof)
	after := time.Now()
	h.app.mu.Lock()
	renewedDeadline := current.lifetime
	unchanged = current.joinDeadline.Equal(join) && current.managed.staffDeadline.Equal(staff) &&
		current.leaseDeadline.Equal(lease) && current.seq == seq
	h.app.mu.Unlock()
	if renewedDeadline.Before(deadline) || renewedDeadline.Before(before.Add(45*time.Second)) || renewedDeadline.After(after.Add(45*time.Second)) {
		t.Fatal("valid proof did not extend the signed device bound to its new registration cutoff")
	}
	if !unchanged {
		t.Fatal("device renewal moved the join or staff deadline or issued a media lease")
	}
	if h.renewalChallenge(t, id) == challenge {
		t.Fatal("successful proof did not rotate the nonce")
	}
	h.wantState(t, "renew_media", "unavailable", proof)
	h.wantState(t, "viewer", "unavailable", scope)
	h.wantState(t, "progress", "authorized", scope)
	for _, peer := range []*websocket.Conn{host, viewer} {
		if grant := receive(t, peer, "lease"); grant.Seq != seq+1 || grant.TTLMillis <= 0 || grant.TTLMillis > managedStaffTTL.Milliseconds() {
			t.Fatal("only staff progress can issue the next short lease")
		}
	}
}

func TestManagedMediaStopInvalidatesBothDirections(t *testing.T) {
	for _, reason := range []string{"authorization_ended", "viewer_stopped", "host_stopped"} {
		t.Run(reason, func(t *testing.T) {
			h := newManagedTestLab(t)
			id, scope, host, viewer := h.pairMedia(t)
			req := map[string]any{"session": id, "signature": h.signChallenge(t, h.renewalChallenge(t, id))}
			var done <-chan managedStopResult
			switch reason {
			case "authorization_ended":
				h.wantState(t, "stop", "unavailable", map[string]any{"attempt": scope["attempt"], "role": "admin"})
				done = h.stopAsync(t, scope)
			case "viewer_stopped":
				send(t, viewer, map[string]string{"type": "stop"})
			case "host_stopped":
				send(t, host, map[string]string{"type": "stop"})
			}
			for _, peer := range []*websocket.Conn{host, viewer} {
				if stop := receive(t, peer, "stop"); stop.Reason != reason {
					t.Fatalf("stop reason %q, want %q", stop.Reason, reason)
				}
			}
			// Stop-first: reads while the host acknowledgment is pending cannot take
			// this request's receipt. Socket-initiated orderings in which progress
			// sees the ended media first are covered by
			// TestManagedMediaStopKeepsHostReceiptAfterProgressSeesEndedMedia.
			if done != nil {
				h.wantState(t, "challenge_media", "unavailable", map[string]any{"session": id})
				h.wantState(t, "renew_media", "unavailable", req)
				h.wantState(t, "progress", "unavailable", scope)
				h.wantState(t, "viewer", "unavailable", scope)
				h.wantState(t, "poll", "registered", nil)
				select {
				case <-done:
					t.Fatal("stop returned before the host acknowledged")
				default:
				}
			}
			send(t, host, map[string]string{"type": "stopped"})
			verifyEnded(t, host, true, reason)
			verifyEnded(t, viewer, true, reason)
			if done == nil {
				h.wantState(t, "stop", "stop_confirmed", scope)
			} else {
				wantManagedStop(t, done, "stop_confirmed")
			}
			h.wantState(t, "stop", "unavailable", scope)
			h.wantState(t, "challenge_media", "unavailable", map[string]any{"session": id})
			h.wantState(t, "renew_media", "unavailable", req)
			h.wantState(t, "progress", "unavailable", scope)
			h.wantState(t, "viewer", "unavailable", scope)
		})
	}
}

// TestManagedMediaStopKeepsHostReceiptAfterProgressSeesEndedMedia is a
// regression for progress observing socket-ended media before the portal Stop
// for that same attempt. Progress still revokes at once, but the matching Stop
// must report the host's own receipt and never infer one from the viewer or a
// local event. Stop-first keeps its exclusive receipt.
func TestManagedMediaStopKeepsHostReceiptAfterProgressSeesEndedMedia(t *testing.T) {
	for _, tc := range []struct {
		name, initiator, order, want string
	}{
		{"viewer_before_ack", "viewer", "before_ack", "stop_confirmed"},
		{"viewer_after_ack", "viewer", "after_ack", "stop_confirmed"},
		{"host_before_ack", "host", "before_ack", "stop_confirmed"},
		{"host_after_ack", "host", "after_ack", "stop_confirmed"},
		{"viewer_without_host_ack", "viewer", "host_lost", "stop_unconfirmed"},
		{"stop_first", "portal", "before_ack", "stop_confirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newManagedTestLab(t)
			id, scope, host, viewer := h.pairMedia(t)
			renewal := map[string]any{"session": id, "signature": h.signChallenge(t, h.renewalChallenge(t, id))}
			reason := "authorization_ended"
			var done <-chan managedStopResult
			switch tc.initiator {
			case "portal":
				done = h.stopAsync(t, scope)
			case "viewer":
				reason = "viewer_stopped"
				send(t, viewer, map[string]string{"type": "stop"})
			case "host":
				reason = "host_stopped"
				send(t, host, map[string]string{"type": "stop"})
			}
			for _, peer := range []*websocket.Conn{host, viewer} {
				if stop := receive(t, peer, "stop"); stop.Reason != reason {
					t.Fatalf("stop reason %q, want %q", stop.Reason, reason)
				}
			}
			if tc.order == "after_ack" {
				send(t, host, map[string]string{"type": "stopped"})
				verifyEnded(t, host, true, reason)
				verifyEnded(t, viewer, true, reason)
			}
			h.wantState(t, "progress", "unavailable", scope)
			h.wantState(t, "progress", "unavailable", scope)
			h.wantState(t, "viewer", "unavailable", scope)
			h.wantState(t, "challenge_media", "unavailable", map[string]any{"session": id})
			h.wantState(t, "renew_media", "unavailable", renewal)
			for _, mismatch := range []map[string]any{
				{"attempt": strings.Repeat("a1", 16)}, {"user_id": 41}, {"role": "admin"}, {"binding": strings.Repeat("b1", 32)},
			} {
				fields := map[string]any{"attempt": scope["attempt"]}
				for key, value := range mismatch {
					fields[key] = value
				}
				h.wantState(t, "stop", "unavailable", fields)
			}
			h.wantState(t, "poll", "registered", nil)
			if done == nil {
				done = h.stopAsync(t, scope)
			}
			switch tc.order {
			case "before_ack":
				send(t, host, map[string]string{"type": "stopped"})
				verifyEnded(t, host, true, reason)
				verifyEnded(t, viewer, true, reason)
			case "host_lost":
				_ = host.CloseNow()
				verifyEnded(t, viewer, false, reason)
			}
			wantManagedStop(t, done, tc.want)
			h.wantState(t, "stop", "unavailable", scope)
			h.wantState(t, "progress", "unavailable", scope)
		})
	}
}

func TestManagedMediaStopWithoutJoinedHostIsUnconfirmed(t *testing.T) {
	h := newManagedTestLab(t)
	attempt, signature := h.connectAndSign(t)
	id, hostKey := managedKeyResponse(t, h.call(t, "prove_media", map[string]any{"signature": signature}), "host_key")
	scope := map[string]any{"attempt": attempt}
	_, viewerKey := managedKeyResponse(t, h.call(t, "viewer", scope), "viewer_key")
	h.wantState(t, "stop", "stop_unconfirmed", scope)
	h.wantState(t, "stop", "unavailable", scope)
	for role, key := range map[string]string{"host": hostKey, "viewer": viewerKey} {
		peer := h.connect(t, h.server.URL)
		send(t, peer, joinData(id, role, key))
		receive(t, peer, "error")
		expectClose(t, peer)
	}
}

func TestManagedMediaStopRejectsMissingAndInvalidHostReceipts(t *testing.T) {
	for _, failure := range []string{"timeout", "late_receipt", "host_disconnect", "viewer_receipt", "invalid_host_receipt"} {
		t.Run(failure, func(t *testing.T) {
			h := newManagedTestLab(t)
			id, scope, host, viewer := h.pairMedia(t)
			if failure == "timeout" {
				h.app.mu.Lock()
				h.app.timing.receipt = 200 * time.Millisecond
				h.app.mu.Unlock()
			}
			done := h.stopAsync(t, scope)
			receive(t, host, "stop")
			receive(t, viewer, "stop")
			switch failure {
			case "timeout":
				verifyEnded(t, host, false, "authorization_ended")
			case "late_receipt":
				h.app.mu.Lock()
				if current := h.app.sessions[id]; current != nil {
					current.stopDeadline = time.Now()
				}
				h.app.mu.Unlock()
				// Whether read by the server or overtaken by its expiry tick, this
				// receipt is already outside the session's allowed deadline.
				_ = transmit(host, map[string]string{"type": "stopped"})
			case "host_disconnect":
				_ = host.CloseNow()
			case "viewer_receipt":
				send(t, viewer, map[string]string{"type": "stopped"})
				receive(t, viewer, "error")
				expectClose(t, viewer)
				select {
				case <-done:
					t.Fatal("a viewer receipt completed the stop observer")
				default:
				}
				_ = host.CloseNow()
			case "invalid_host_receipt":
				send(t, host, map[string]any{"type": "stopped", "confirmed": false})
				receive(t, host, "error")
				expectClose(t, host)
			}
			if failure != "viewer_receipt" {
				verifyEnded(t, viewer, false, "authorization_ended")
			}
			wantManagedStop(t, done, "stop_unconfirmed")
			h.wantState(t, "stop", "unavailable", scope)
		})
	}
}

func TestManagedMediaStopCannotUseAnotherSessionsReceipt(t *testing.T) {
	h := newManagedTestLab(t)
	_, scope, host, viewer := h.pairMedia(t)
	transport := managedMediaTransport{app: h.app}
	id := randomToken(16)
	key, _, ok := transport.StartManagedMedia(id, time.Now().Add(20*time.Second))
	if !ok {
		t.Fatal("could not start the unrelated synthetic session")
	}
	otherHost := h.connect(t, h.server.URL)
	send(t, otherHost, joinData(id, "host", key))
	receive(t, otherHost, "joined")

	done := h.stopAsync(t, scope)
	receive(t, host, "stop")
	receive(t, viewer, "stop")
	send(t, otherHost, map[string]string{"type": "stop"})
	receive(t, otherHost, "stop")
	send(t, otherHost, map[string]string{"type": "stopped"})
	verifyEnded(t, otherHost, true, "host_stopped")

	_ = host.CloseNow()
	verifyEnded(t, viewer, false, "authorization_ended")
	wantManagedStop(t, done, "stop_unconfirmed")
}

func TestManagedMediaExpiresWithoutStaffProgress(t *testing.T) {
	h := newManagedTestLab(t)
	id, scope, host, viewer := h.pairMedia(t)
	h.wantState(t, "progress", "authorized", scope)
	for _, peer := range []*websocket.Conn{host, viewer} {
		if lease := receive(t, peer, "lease"); lease.Seq != 2 || lease.TTLMillis <= 0 || lease.TTLMillis > managedStaffTTL.Milliseconds() {
			t.Fatal("fresh progress did not issue a bounded renewal")
		}
	}
	signed := map[string]any{"session": id, "signature": h.signChallenge(t, h.renewalChallenge(t, id))}
	h.wantState(t, "renew_media", "renewed", signed)
	signed["signature"] = h.signChallenge(t, h.renewalChallenge(t, id))
	ctx, cancel := context.WithTimeout(t.Context(), managedStaffTTL+2*time.Second)
	defer cancel()
	for _, peer := range []*websocket.Conn{host, viewer} {
		var event labEvent
		if err := wsjson.Read(ctx, peer, &event); err != nil || event.Type != "stop" || event.Reason != "expired" {
			t.Fatal("signaling did not expire both peers on lost progress")
		}
	}
	h.wantState(t, "challenge_media", "unavailable", map[string]any{"session": id})
	h.wantState(t, "renew_media", "unavailable", signed)
	h.wantState(t, "progress", "unavailable", scope)
	send(t, host, map[string]string{"type": "stopped"})
	verifyEnded(t, host, true, "expired")
	verifyEnded(t, viewer, true, "expired")
}

func TestManagedMediaProgressAndDisconnectDoNotDeadlock(t *testing.T) {
	h := newManagedTestLab(t)
	_, scope, host, viewer := h.pairMedia(t)
	request, err := h.request(t.Context(), "progress", scope)
	if err != nil {
		t.Fatal(err)
	}
	progress := make(chan error, 1)
	go func() {
		response, err := h.server.Client().Do(request)
		if err == nil {
			response.Body.Close()
		}
		progress <- err
	}()
	_ = viewer.CloseNow()
	select {
	case err := <-progress:
		if err != nil {
			t.Fatal("concurrent progress failed to finish")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent progress stalled")
	}
	stop := receive(t, host, "")
	if stop.Type == "lease" {
		stop = receive(t, host, "stop")
	}
	if stop.Type != "stop" || stop.Reason != "viewer_disconnected" {
		t.Fatal("disconnect did not stop the host")
	}
	h.wantState(t, "progress", "unavailable", scope)
	send(t, host, map[string]string{"type": "stopped"})
	verifyEnded(t, host, true, "viewer_disconnected")
}

func TestManagedMediaRenewalAndShutdownDoNotResurrect(t *testing.T) {
	h := newManagedTestLab(t)
	id, scope, host, viewer := h.pairMedia(t)
	signed := map[string]any{"session": id, "signature": h.signChallenge(t, h.renewalChallenge(t, id))}
	request, err := h.request(t.Context(), "renew_media", signed)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan bool, 1)
	go func() {
		response, err := h.server.Client().Do(request)
		if err != nil {
			result <- false
			return
		}
		defer response.Body.Close()
		var reply map[string]any
		result <- response.StatusCode == http.StatusOK && json.NewDecoder(response.Body).Decode(&reply) == nil &&
			len(reply) == 1 && (reply["state"] == "renewed" || reply["state"] == "unavailable")
	}()
	h.app.shutdown()
	select {
	case valid := <-result:
		if !valid {
			t.Fatal("in-flight renewal did not reach a valid terminal result")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight renewal stalled against shutdown")
	}
	for _, peer := range []*websocket.Conn{host, viewer} {
		if stop := receive(t, peer, "stop"); stop.Reason != "service_shutdown" {
			t.Fatal("renewal interfered with the shutdown reason")
		}
	}
	h.wantState(t, "challenge_media", "unavailable", map[string]any{"session": id})
	h.wantState(t, "renew_media", "unavailable", signed)
	h.wantState(t, "progress", "unavailable", scope)
	send(t, host, map[string]string{"type": "stopped"})
	verifyEnded(t, host, true, "service_shutdown")
	verifyEnded(t, viewer, true, "service_shutdown")
}
