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
	server.Client().Timeout = 2 * time.Second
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
		lab: &lab{app: app, server: server}, deviceKey: key,
		publicKey: hex.EncodeToString(publicKey.Bytes()), binding: hex.EncodeToString(hash[:]),
	}
}

func (h *managedTestLab) request(ctx context.Context, op string, extras map[string]any) (*http.Request, error) {
	fields := map[string]any{"op": op, "tenant_id": 11, "client_id": 21, "agent_id": 31, "generation": 1}
	if op != "poll" {
		fields["user_id"], fields["role"] = 42, "tech"
	}
	switch op {
	case "poll", "prove", "prove_media":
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
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatalf("%s HTTP request failed", op)
	}
	defer resp.Body.Close()
	var result map[string]any
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&result) != nil {
		t.Fatalf("%s returned invalid response, HTTP %d", op, resp.StatusCode)
	}
	return result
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
	raw, err := hex.DecodeString(challenge)
	if err != nil {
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
	return attempt, hex.EncodeToString(signature[:])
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

	attempt, signature := h.connectAndSign(t)
	scope := map[string]any{"attempt": attempt}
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

func (h *managedTestLab) pairMedia(t *testing.T) (map[string]any, *websocket.Conn, *websocket.Conn) {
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
	return scope, host, viewer
}

func TestManagedMediaStopInvalidatesBothDirections(t *testing.T) {
	for _, reason := range []string{"authorization_ended", "viewer_stopped", "host_stopped"} {
		t.Run(reason, func(t *testing.T) {
			h := newManagedTestLab(t)
			scope, host, viewer := h.pairMedia(t)
			switch reason {
			case "authorization_ended":
				h.wantState(t, "stop", "stopped", scope)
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
			h.wantState(t, "progress", "unavailable", scope)
			h.wantState(t, "viewer", "unavailable", scope)
			send(t, host, map[string]string{"type": "stopped"})
			verifyEnded(t, host, true, reason)
			verifyEnded(t, viewer, true, reason)
		})
	}
}

func TestManagedMediaExpiresWithoutStaffProgress(t *testing.T) {
	h := newManagedTestLab(t)
	scope, host, viewer := h.pairMedia(t)
	h.wantState(t, "progress", "authorized", scope)
	for _, peer := range []*websocket.Conn{host, viewer} {
		if lease := receive(t, peer, "lease"); lease.Seq != 2 || lease.TTLMillis <= 0 || lease.TTLMillis > managedStaffTTL.Milliseconds() {
			t.Fatal("fresh progress did not issue a bounded renewal")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), managedStaffTTL+2*time.Second)
	defer cancel()
	for _, peer := range []*websocket.Conn{host, viewer} {
		var event labEvent
		if err := wsjson.Read(ctx, peer, &event); err != nil || event.Type != "stop" || event.Reason != "expired" {
			t.Fatal("signaling did not expire both peers on lost progress")
		}
	}
	h.wantState(t, "progress", "unavailable", scope)
	send(t, host, map[string]string{"type": "stopped"})
	verifyEnded(t, host, true, "expired")
	verifyEnded(t, viewer, true, "expired")
}

func TestManagedMediaProgressAndDisconnectDoNotDeadlock(t *testing.T) {
	h := newManagedTestLab(t)
	scope, host, viewer := h.pairMedia(t)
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
