package managed

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
	"github.com/coder/websocket"
)

func fleetDeviceCount(f *DynamicFleet) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.devices)
}

func TestDynamicFleet(t *testing.T) {
	w := newConsoleWorld(t)
	f, err := newDynamicFleet(w.cfg, w.clock.Now, w.clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Shutdown(context.Background())
	w.cfg.Scope.Destination.AgentID += 100
	w.cfg.Scope.Destination.ClientID++
	w.cfg.Scope.StaffID++
	dest := w.cfg.Scope.Destination
	post := func(p map[string]any, want string) staffTunnelResponse {
		t.Helper()
		got, _ := postStaffTunnel(t, f, p)
		if got.State != want {
			t.Fatalf("%s = %s, want %s", p["op"], got.State, want)
		}
		return got
	}
	open := w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate})
	wrong := maps.Clone(open)
	wrong["tenant_id"] = dest.TenantID + 1
	post(wrong, "unavailable")
	post(w.payload("status", nil), "waiting")
	if fleetDeviceCount(f) != 0 {
		t.Fatal("allocated before registration")
	}
	w.lease = post(open, "opened").Lease
	post(w.pollPayload("desktop", 5, 1), "registered")
	wrong = maps.Clone(open)
	wrong["client_id"] = dest.ClientID + 1
	post(wrong, "unavailable")
	key := sha256.Sum256([]byte("frontera-wake-v1\n" + w.lease))
	if bad, _ := f.subscribe(dest.AgentID, []byte("bad")); bad != nil {
		t.Fatal("weak wake key")
	}
	wake, release := f.subscribe(dest.AgentID, key[:])
	if wake == nil {
		t.Fatal("no wake")
	}
	defer release()
	if again, _ := f.subscribe(dest.AgentID, key[:]); again != nil {
		t.Fatal("duplicate waiter")
	}
	w.clock.Advance(10 * time.Second)
	raw, _ := json.Marshal(w.payload("status", nil))
	req, ok := parseStaffTunnelRequest(raw)
	if !ok {
		t.Fatal("status")
	}
	result := make(chan staffTunnelResponse, 1)
	go func() { result <- f.route(context.Background(), req) }()
	select {
	case <-wake.demand:
	case <-time.After(time.Second):
		t.Fatal("no immediate demand")
	}
	post(w.pollPayload("desktop", 5, 2), "registered")
	if (<-result).State != "ready" {
		t.Fatal("fresh poll did not satisfy status")
	}
	connect := w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5})
	attempt := post(connect, "pending").Attempt
	post(connect, "unavailable")
	launch := post(w.pollPayload("desktop", 5, 3), "launch")
	if launch.StaffID != w.cfg.Scope.StaffID || launch.Role != RoleTech {
		t.Fatal("wrong actor")
	}
	prove := w.payload("prove", map[string]any{"attempt": attempt, "public_key": w.dev.pubHex, "signature": w.dev.signHexChallenge(t, launch.Challenge)})
	wrong = maps.Clone(prove)
	wrong["user_id"] = w.cfg.Scope.StaffID + 1
	post(wrong, "unavailable")
	proved := post(prove, "register_required")
	host := newTestEndpointKeys(t)
	post(w.payload("register_host", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session,
		"kx": host.kxB64, "sign": host.signB64, "signature": w.dev.signHostRegistration(t, proved.Registration, host.kx, host.sign)}), "connected")
	w.working = attempt
	post(w.pollPayload("active", 5, 4), "registered")
	viewer := newTestEndpointKeys(t)
	post(w.payload("viewer", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt, "kx": viewer.kxB64, "sign": viewer.signB64}), "connected")
	renewal := w.payload("challenge_media", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session})
	post(renewal, "renewal")
	revoke := map[string]any{"protocol": staffTunnelProtocol, "op": "revoke", "tenant_id": dest.TenantID, "client_id": dest.ClientID + 1}
	post(revoke, "revoked")
	if len(f.cfg.slots) != 1 {
		t.Fatal("other client affected")
	}
	revoke["client_id"], revoke["agent_id"] = dest.ClientID, dest.AgentID
	post(revoke, "revoked")
	post(w.pollPayload("desktop", 5, 5), "unavailable")
	post(renewal, "unavailable")
	if len(f.cfg.slots) != 0 {
		t.Fatal("session slot leaked")
	}
	delete(revoke, "agent_id")
	delete(revoke, "client_id")
	post(revoke, "revoked")
	w.clock.Advance(time.Minute)
	f.sweepOnce(true)
	f.sweepOnce(true)
	if fleetDeviceCount(f) != 0 {
		t.Fatal("idle handler retained")
	}
	if !f.Ready() {
		t.Fatal("not ready")
	}
	for range fleetSessions {
		f.cfg.slots <- struct{}{}
	}
	if f.Ready() {
		t.Fatal("ready at saturation")
	}
	if err := f.Shutdown(context.Background()); err != nil || f.Ready() {
		t.Fatal("shutdown")
	}
	post(open, "unavailable")
}

func TestRevokeHasExactScope(t *testing.T) {
	for _, extra := range []string{`,"agent_id":1`, `,"client_id":0`, `,"client_id":null`, `,"role":"tech"`, `,"tenant_id":2`, `,"client_id":1,"agent_id":-1`} {
		if _, ok := parseStaffTunnelRequest([]byte(`{"op":"revoke","protocol":"frontera-staff-tunnel-v2","tenant_id":1` + extra + "}")); ok {
			t.Fatal(extra)
		}
	}
}

func TestFleetWakeSocket(t *testing.T) {
	w := newConsoleWorld(t)
	f, err := newDynamicFleet(w.cfg, w.clock.Now, w.clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Shutdown(context.Background())
	opened, _ := postStaffTunnel(t, f, w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate}))
	w.lease = opened.Lease
	postStaffTunnel(t, f, w.pollPayload("desktop", 5, 1))
	srv := httptest.NewUnstartedServer(nil)
	host := srv.Listener.Addr().String()
	srv.Config.Handler = f.HostHandler(http.NotFoundHandler(), host)
	srv.Start()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dial := func(origin string) (*websocket.Conn, error) {
		conn, _, err := websocket.Dial(ctx, "ws://"+host+tunnel.PathWake, &websocket.DialOptions{
			HTTPClient: srv.Client(), HTTPHeader: http.Header{"Origin": {origin}}, CompressionMode: websocket.CompressionDisabled})
		return conn, err
	}
	if other, err := dial(w.cfg.ViewerOrigin); err == nil {
		other.CloseNow()
		t.Fatal("viewer on host path")
	}
	conn, err := dial(w.cfg.HostOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	frame := make([]byte, 40)
	id := w.cfg.Scope.Destination.AgentID
	binary.BigEndian.PutUint64(frame, uint64(id))
	key := sha256.Sum256([]byte("frontera-wake-v1\n" + w.lease))
	copy(frame[8:], key[:])
	if err := conn.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatal(err)
	}
	for {
		f.mu.Lock()
		h := f.devices[id]
		h.mu.Lock()
		waiting := h.wake != nil
		h.mu.Unlock()
		f.mu.Unlock()
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("no subscription")
		case <-time.After(time.Millisecond):
		}
	}
	got, _ := postStaffTunnel(t, f, w.payload("status", nil))
	if got.State != "ready" {
		t.Fatal(got.State)
	}
	kind, msg, err := conn.Read(ctx)
	if err != nil || kind != websocket.MessageText || string(msg) != "poll" {
		t.Fatal("wake hint", err)
	}
	postStaffTunnel(t, f, w.pollPayload("desktop", 5, 2))
}

func TestFleetCapacityAndRecovery(t *testing.T) {
	cfg, _ := defaultTestConfig(t)
	clock := newTestTunnelClock()
	f, err := newDynamicFleet(cfg, clock.Now, clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Shutdown(context.Background())
	dev := newTestDeviceIdentity(t)
	for i := 0; i <= fleetDevices; i++ {
		scope := cfg.Scope
		scope.Destination.AgentID += int64(i)
		scope.StaffID += StaffID(i)
		open := baseOpPayload(scope, 1, "registration_open", "")
		open["nonce"], open["public_key"] = dev.bindingHex, dev.pubHex
		got, _ := postStaffTunnel(t, f, open)
		if i == fleetDevices {
			if got.State != "unavailable" || f.Ready() {
				t.Fatal("admitted over capacity")
			}
			break
		}
		if got.State != "opened" {
			t.Fatal("open", i, got.State)
		}
		poll := baseOpPayload(scope, 1, "poll", "")
		poll["lease"], poll["public_key"] = got.Lease, dev.pubHex
		if got, _ := postStaffTunnel(t, f, poll); got.State != "registered" {
			t.Fatal("poll", i)
		}
		if i <= fleetSessions {
			connect := baseOpPayload(scope, 1, "connect", RoleAdmin)
			connect["binding"] = dev.bindingHex
			expected := "pending"
			if i == fleetSessions {
				expected = "unavailable"
			}
			if got, _ := postStaffTunnel(t, f, connect); got.State != expected {
				t.Fatal("capacity", i, got.State)
			}
		}
	}
	clock.Advance(2 * time.Minute)
	f.sweepOnce(true)
	f.sweepOnce(true)
	if !f.Ready() || fleetDeviceCount(f) != 0 || len(f.cfg.slots) != 0 {
		t.Fatal("expired fleet never reclaimed")
	}
}
