package managed

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	open := w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate, "fleet": true})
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
	if bad, _ := f.subscribe(dest.AgentID, []byte("bad")); bad != nil {
		t.Fatal("invalid key replaced the authenticated waiter")
	}
	select {
	case <-wake.cancel:
		t.Fatal("invalid key cancelled the existing socket")
	default:
	}
	next, releaseNext := f.subscribe(dest.AgentID, key[:])
	if next == nil || next == wake {
		t.Fatal("stale socket blocked authenticated replacement")
	}
	defer releaseNext()
	select {
	case <-wake.cancel:
	default:
		t.Fatal("two linked waiters")
	}
	release() // Late cleanup of the old connection must not remove its successor.
	wake = next
	w.clock.Advance(65 * time.Second)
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
	linked, unlink := f.subscribe(dest.AgentID, key[:])
	if linked == nil {
		t.Fatal("cannot subscribe before Connect")
	}
	defer unlink()
	attempt := post(connect, "pending").Attempt
	select {
	case <-linked.demand:
	default:
		t.Error("Connect did not wake linked PC")
	}
	late, releaseLate := f.subscribe(dest.AgentID, key[:])
	if late == nil {
		t.Fatal("cannot subscribe during launch")
	}
	defer releaseLate()
	select {
	case <-late.demand:
	default:
		t.Fatal("launch missed new subscription")
	}
	other := maps.Clone(connect)
	other["user_id"] = w.cfg.Scope.StaffID + 1
	post(other, "unavailable")
	post(connect, "unavailable")
	first := post(w.pollPayload("desktop", 5, 3), "launch")
	if first.StaffID != w.cfg.Scope.StaffID || first.Attempt != attempt {
		t.Fatal("first technician lost the admitted launch")
	}
	stop := w.payload("stop", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt})
	foreignStop := maps.Clone(stop)
	foreignStop["user_id"] = other["user_id"]
	post(foreignStop, "unavailable")
	post(stop, "stopped")
	// After cancellation a second technician must be able to use that same
	// registration, with fresh proof and no authority for the first attempt.
	w.cfg.Scope.StaffID++
	post(w.pollPayload("desktop", 5, 4), "registered")
	attempt = post(other, "pending").Attempt
	post(connect, "unavailable")
	launch := post(w.pollPayload("desktop", 5, 5), "launch")
	if launch.Attempt == first.Attempt || launch.Challenge == first.Challenge {
		t.Fatal("second technician inherited an earlier launch")
	}
	if launch.StaffID != w.cfg.Scope.StaffID || launch.Role != RoleTech {
		t.Fatal("wrong actor")
	}
	prove := w.payload("prove", map[string]any{"attempt": attempt, "public_key": w.dev.pubHex, "signature": w.dev.signHexChallenge(t, launch.Challenge)})
	wrong = maps.Clone(prove)
	wrong["user_id"] = w.cfg.Scope.StaffID + 1
	post(wrong, "unavailable")
	proved := post(prove, "register_required")
	if proved.Registration.HardExpiryMs != tunnel.RenewableExpiryMs {
		t.Fatal("fleet session capped")
	}
	host := newTestEndpointKeys(t)
	post(w.payload("register_host", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session,
		"kx": host.kxB64, "sign": host.signB64, "signature": w.dev.signHostRegistration(t, proved.Registration, host.kx, host.sign)}), "connected")
	w.working = attempt
	post(w.pollPayload("active", 5, 6), "registered")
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
	post(w.pollPayload("desktop", 5, 7), "unavailable")
	post(renewal, "unavailable")
	if len(f.cfg.slots) != 0 {
		t.Fatal("session slot leaked")
	}
	delete(revoke, "agent_id")
	delete(revoke, "client_id")
	post(revoke, "revoked")
	w.clock.Advance(time.Minute)
	// Stop delivers its outcome asynchronously. Eviction is forbidden until
	// the outcome reader settles, even when the test clock has advanced.
	deadline := time.Now().Add(3 * time.Second)
	for fleetDeviceCount(f) != 0 && time.Now().Before(deadline) {
		f.sweepOnce(true)
		time.Sleep(time.Millisecond)
	}
	if fleetDeviceCount(f) != 0 {
		t.Fatal("idle handler retained")
	}
	if !f.Ready() {
		t.Fatal("not ready")
	}
	for range fleetSessions {
		f.cfg.slots <- struct{}{}
	}
	if !f.Ready() {
		t.Fatal("capacity is not a readiness failure")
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
	opened, _ := postStaffTunnel(t, f, w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate, "fleet": true}))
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

func TestIdleFallbackAndPilotIsolation(t *testing.T) {
	for _, fleet := range []bool{false, true} {
		w := newConsoleWorld(t)
		f, err := newDynamicFleet(w.cfg, w.clock.Now, w.clock.Mono)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Shutdown(context.Background())
		post := func(p map[string]any, want string) staffTunnelResponse {
			t.Helper()
			got, _ := postStaffTunnel(t, f, p)
			if got.State != want {
				t.Fatalf("fleet=%v %s = %q, want %q", fleet, p["op"], got.State, want)
			}
			return got
		}
		open := w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex,
			"nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate})
		if fleet {
			open["fleet"] = true
		}
		w.lease = post(open, "opened").Lease
		post(w.pollPayload("desktop", 5, 1), "registered")
		key := sha256.Sum256([]byte("frontera-wake-v1\n" + w.lease))
		wake, release := f.subscribe(w.cfg.Scope.Destination.AgentID, key[:])
		if !fleet {
			if wake != nil {
				t.Fatal("fixed pilot subscribed for fleet hints")
			}
			w.clock.Advance(45 * time.Second)
			post(w.pollPayload("desktop", 5, 2), "unavailable")
			continue
		}
		if wake == nil {
			t.Fatal("missing fleet hint")
		}
		release()
		// Losing the hint leaves the lease in place but never permits a
		// stale desktop report to qualify the PC for an incoming connection.
		for i, seconds := range []int{45, 55} {
			w.clock.Advance(time.Duration(seconds) * time.Second)
			stale := post(w.payload("status", nil), "waiting")
			if stale.ConsoleState != "checking" || stale.Binding != "" {
				t.Fatal("stale report admitted after wake loss")
			}
			post(w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5}), "unavailable")
			post(w.pollPayload("desktop", 5, int64(i+2)), "registered")
			post(w.payload("status", nil), "ready")
		}
		w.clock.Advance(150 * time.Second)
		post(w.pollPayload("desktop", 5, 4), "unavailable")
	}
}

func TestFleetCapacityAndRecovery(t *testing.T) {
	t.Run("pilot", func(t *testing.T) { testFleetCapacity(t, false) })
	t.Run("fleet", func(t *testing.T) { testFleetCapacity(t, true) })
}

func testFleetCapacity(t *testing.T, fleet bool) {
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
		if fleet {
			scope.StaffID += StaffID(i)
		}
		open := baseOpPayload(scope, 1, "registration_open", "")
		if fleet {
			open["fleet"], open["candidate_sha256"], open["payload"] = true, dev.bindingHex, tunnel.PayloadConsoleV2
		}
		open["nonce"], open["public_key"] = dev.bindingHex, dev.pubHex
		got, _ := postStaffTunnel(t, f, open)
		if i == fleetDevices {
			if got.State != "unavailable" || !f.Ready() {
				t.Fatal("admitted over capacity")
			}
			break
		}
		if got.State != "opened" {
			t.Fatal("open", i, got.State)
		}
		poll := baseOpPayload(scope, 1, "poll", "")
		poll["lease"], poll["public_key"] = got.Lease, dev.pubHex
		if fleet {
			poll["payload"], poll["console_state"], poll["admission_revision"], poll["report_seq"] = open["payload"], "desktop", 1, 1
		}
		if got, _ := postStaffTunnel(t, f, poll); got.State != "registered" {
			t.Fatal("poll", i)
		}
		if i <= fleetSessions {
			connect := baseOpPayload(scope, 1, "connect", RoleAdmin)
			connect["binding"] = dev.bindingHex
			if fleet {
				connect["payload"], connect["admission_revision"] = open["payload"], 1
			}
			expected := "pending"
			if i == fleetSessions {
				expected = "unavailable"
			}
			if got, _ := postStaffTunnel(t, f, connect); got.State != expected {
				t.Fatal("capacity", i, got.State)
			}
		}
	}
	if fleet {
		clock.Advance(fleetOnlineLifetime)
	} else {
		clock.Advance(2 * time.Minute)
	}
	f.sweepOnce(true)
	f.sweepOnce(true)
	if !f.Ready() || fleetDeviceCount(f) != 0 || len(f.cfg.slots) != 0 {
		t.Fatal("expired fleet never reclaimed")
	}
}

func TestWakeMissingSourceUsesGlobalLimit(t *testing.T) {
	f := &DynamicFleet{handshakes: make(map[netip.Addr]int)}
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	ip, ok := wakeSource(req)
	if !ok {
		t.Fatal("missing optional source")
	}
	for i := range fleetHandshakes {
		if !f.reserveWake(ip) {
			t.Fatalf("missing source capped at %d", i)
		}
	}
	if f.reserveWake(ip) || len(f.handshakes) != 0 {
		t.Fatal("incorrect global accounting")
	}
	for range fleetHandshakes {
		f.releaseWake(ip)
	}
	if f.pending != 0 || len(f.handshakes) != 0 {
		t.Fatal("capacity leak")
	}
	req.RemoteAddr = "192.0.2.1:1234"
	if _, ok := wakeSource(req); ok {
		t.Fatal("non-proxy accepted")
	}
}

func TestWakeReadDeadline(t *testing.T) {
	w := newConsoleWorld(t)
	f, err := newDynamicFleet(w.cfg, w.clock.Now, w.clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Shutdown(context.Background())
	srv := httptest.NewUnstartedServer(nil)
	host := srv.Listener.Addr().String()
	done := make(chan struct{})
	handler := f.HostHandler(http.NotFoundHandler(), host)
	srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		defer close(done)
		handler.ServeHTTP(rw, r)
	})
	srv.Start()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws://"+host+tunnel.PathWake, &websocket.DialOptions{
		HTTPClient: srv.Client(), HTTPHeader: http.Header{"Origin": {w.cfg.HostOrigin}}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if _, _, err = c.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("silent handshake held past one-second read budget")
	}
	// The client can see EOF before the server runs its deferred release.
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("handler did not finish within deadline")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending != 0 {
		t.Fatal("handshake slot not released")
	}
}

func TestConnectWithWakeBlocked(t *testing.T) {
	for _, mode := range []string{"pilot", "legacy-bridge", "hint", "expired", "click", "early-click", "slow-open", "late-viewer", "fast-echo", "page", "abandoned", "bridge-downgrade"} {
		t.Run(mode, func(t *testing.T) {
			w := newConsoleWorld(t)
			f, err := newDynamicFleet(w.cfg, w.clock.Now, w.clock.Mono)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Shutdown(context.Background())
			post := func(p map[string]any, want string) map[string]any {
				t.Helper()
				r, raw := postStaffTunnel(t, f, p)
				if r.State != want {
					t.Fatalf("%s = %s, want %s", p["op"], r.State, want)
				}
				return raw
			}
			open := w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex,
				"nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate})
			if mode != "pilot" {
				open["fleet"] = true
			}
			w.lease = post(open, "opened")["lease"].(string)
			first := w.pollPayload("desktop", 5, 1)
			click := mode == "click" || mode == "early-click" || mode == "slow-open" || mode == "late-viewer"
			if click || mode == "bridge-downgrade" {
				first["wake_hint"] = true
			}
			post(first, "registered")
			delay := 4 * time.Second
			if mode == "click" {
				delay = 23250 * time.Millisecond
			} else if mode == "early-click" {
				delay = 250 * time.Millisecond
			}
			w.clock.Advance(delay)
			post(w.payload("status", nil), "waiting")
			poll := w.pollPayload("desktop", 5, 2)
			if click {
				// No wake socket. Keep checking from the click until a scheduled report.
				for delay < 55*time.Second {
					post(w.payload("status", nil), "waiting")
					w.clock.Advance(time.Second)
					delay += time.Second
				}
				poll["wake_hint"] = true
				if post(poll, "registered")["wake_pending"] != true {
					t.Fatal("no fast follow-up")
				}
			} else if mode == "page" {
				poll["wake_hint"] = true
				if post(poll, "registered")["wake_pending"] != true {
					t.Fatal("missing initial wake")
				}
				post(w.payload("status", nil), "ready")
				fastThrough := 3
				for second := 1; second <= fastThrough && second <= 68; second++ {
					w.clock.Advance(time.Second)
					poll["report_seq"] = second + 2
					if post(poll, "registered")["wake_pending"] == true {
						fastThrough = second + 3
					}
				}
				if fastThrough != 4 {
					t.Fatalf("page alone caused %d fast polls, want 4", fastThrough)
				}
				return
			} else if mode == "fast-echo" || mode == "abandoned" {
				poll["wake_hint"] = true
				if post(poll, "registered")["wake_pending"] != true {
					t.Fatal("missing demand")
				}
				if mode == "abandoned" {
					post(w.payload("status", map[string]any{"prepare": true}), "ready")
					w.clock.Advance(65 * time.Second)
				} else {
					w.clock.Advance(time.Second)
				}
				poll["report_seq"] = 3
				if post(poll, "registered")["wake_pending"] != false {
					t.Fatal("poll renewed demand on its own")
				}
				if mode == "abandoned" {
					post(w.payload("status", nil), "waiting")
				} else {
					w.clock.Advance(1999 * time.Millisecond)
					post(w.payload("status", nil), "ready")
				}
				return
			} else if mode == "hint" || mode == "expired" {
				poll["wake_hint"] = true
				w.clock.Advance(51 * time.Second)
				if mode == "expired" {
					w.clock.Advance(9 * time.Second)
				}
				post(w.pollPayload("desktop", 5, 1), "unavailable")
				if post(poll, "registered")["wake_pending"] != (mode == "hint") {
					t.Fatal("missing or expired demand")
				}
			} else {
				if mode != "pilot" {
					w.clock.Advance(51 * time.Second)
				}
				if len(post(poll, "registered")) != 5 {
					t.Fatal("legacy reply changed")
				}
			}
			seq := 3
			if mode == "expired" {
				post(w.payload("status", nil), "waiting")
				w.clock.Advance(50 * time.Second)
				poll["report_seq"] = seq
				if post(poll, "registered")["wake_pending"] != true {
					t.Fatal("renewed demand not answered")
				}
				seq++
			}
			var checkFields map[string]any
			if click {
				checkFields = map[string]any{"prepare": true}
			}
			post(w.payload("status", checkFields), "ready")
			if click {
				// Blocked socket. Simulate the Agent's three-second timer from
				// each positive reply. Only Open and viewer Connect recheck status.
				openAt, viewerAt := 327*time.Millisecond, 1849*time.Millisecond
				switch mode {
				case "slow-open":
					openAt, viewerAt = 2321*time.Millisecond, 3750*time.Millisecond
				case "late-viewer":
					openAt, viewerAt = 871*time.Millisecond, 60400*time.Millisecond
				}
				elapsed, fastUntil := time.Duration(0), 3*time.Second
				next := time.Second
				for _, at := range []time.Duration{openAt, viewerAt} {
					for next <= at {
						w.clock.Advance(next - elapsed)
						elapsed = next
						poll["report_seq"] = seq
						seq++
						if post(poll, "registered")["wake_pending"] == true {
							fastUntil = elapsed + 3*time.Second
						}
						if elapsed >= fastUntil {
							t.Fatalf("PC went idle at %v before viewer Connect", elapsed)
						}
						next += time.Second
					}
					w.clock.Advance(at - elapsed)
					elapsed = at
					post(w.payload("status", checkFields), "ready")
					checkFields = nil // Viewer Connect rechecks without preparing.
				}
			}
			connect := w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5})
			if mode == "pilot" {
				other := maps.Clone(connect)
				other["user_id"] = w.cfg.Scope.StaffID + 1
				post(other, "unavailable")
			}
			attempt := post(connect, "pending")["attempt"]
			w.clock.Advance(time.Second)
			poll["report_seq"] = seq
			launch := post(poll, "launch")
			if launch["attempt"] != attempt {
				t.Fatal("lost launch")
			}
			prove := w.payload("prove", map[string]any{"attempt": attempt, "public_key": w.dev.pubHex, "signature": w.dev.signHexChallenge(t, launch["challenge"].(string))})
			proved, _ := postStaffTunnel(t, f, prove)
			if proved.State != "register_required" || proved.Registration == nil {
				t.Fatal("missing host registration")
			}
			host := newTestEndpointKeys(t)
			post(w.payload("register_host", map[string]any{"public_key": w.dev.pubHex, "attempt": attempt, "session": proved.Session,
				"kx": host.kxB64, "sign": host.signB64, "signature": w.dev.signHostRegistration(t, proved.Registration, host.kx, host.sign)}), "connected")
			viewer := newTestEndpointKeys(t)
			post(w.payload("viewer", map[string]any{"binding": w.dev.bindingHex, "attempt": attempt,
				"kx": viewer.kxB64, "sign": viewer.signB64}), "connected")
		})
	}
}

func TestWakePressureBySource(t *testing.T) {
	f := &DynamicFleet{handshakes: make(map[netip.Addr]int)}
	src := netip.MustParseAddr("192.0.2.1")
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Frontera-Wake-Source", "::ffff:192.0.2.1")
	if ip, ok := wakeSource(req); !ok || ip != src {
		t.Fatal("mapped source")
	}
	req.Header.Add("X-Frontera-Wake-Source", "192.0.2.2")
	if _, ok := wakeSource(req); ok {
		t.Fatal("ambiguous source")
	}
	var all []netip.Addr
	for i := 0; i < fleetHandshakes; i++ {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i/fleetHandshakesPerSource + 1)})
		if !f.reserveWake(ip) {
			t.Fatal("rejected healthy source", i)
		}
		all = append(all, ip)
		if i+1 == fleetHandshakesPerSource && f.reserveWake(src) {
			t.Fatal("one source exceeded its limit")
		}
	}
	if f.reserveWake(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("over global limit")
	}
	for _, ip := range all {
		f.releaseWake(ip)
	}
	if len(f.handshakes) != 0 || f.pending != 0 || !f.reserveWake(src) {
		t.Fatal("leaked source capacity")
	}
	f.releaseWake(src)
}

func TestWakeIPv6SharesOnePrefix(t *testing.T) {
	f := &DynamicFleet{handshakes: make(map[netip.Addr]int)}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[::1]:1234"
	source := func(address string) netip.Addr {
		t.Helper()
		r.Header.Set("X-Frontera-Wake-Source", address)
		ip, ok := wakeSource(r)
		if !ok {
			t.Fatal("invalid wake source")
		}
		return ip
	}
	for i := range fleetHandshakesPerSource {
		addr := netip.MustParseAddr("2001:db8:12:34::").As16()
		addr[15] = byte(i + 1)
		if !f.reserveWake(source(netip.AddrFrom16(addr).String())) {
			t.Fatal("rejected before the limit")
		}
	}
	same := source("2001:db8:12:34:ffff:ffff:ffff:ffff")
	other := source("2001:db8:12:35::1")
	if f.reserveWake(same) || !f.reserveWake(other) {
		t.Fatal("IPv6 limit must cover exactly one /64")
	}
	f.releaseWake(other)
	for range fleetHandshakesPerSource {
		f.releaseWake(same)
	}
	if f.pending != 0 || len(f.handshakes) != 0 {
		t.Fatal("IPv6 prefix not reclaimed")
	}
	if source("::ffff:192.0.2.1") == source("::ffff:192.0.2.2") {
		t.Fatal("mapped IPv4 addresses must remain distinct")
	}
}

func TestFleetWithdrawalDuringConnect(t *testing.T) {
	w := newConsoleWorld(t)
	f, err := newDynamicFleet(w.cfg, w.clock.Now, w.clock.Mono)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Shutdown(context.Background())
	post := func(p map[string]any) staffTunnelResponse {
		t.Helper()
		result, _ := postStaffTunnel(t, f, p)
		return result
	}
	dest := w.cfg.Scope.Destination
	open := w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("23", 32), "candidate_sha256": w.candidate, "fleet": true})
	w.lease = post(open).Lease
	if post(w.pollPayload("desktop", 5, 1)).State != "registered" {
		t.Fatal("registration")
	}
	f.mu.Lock()
	h := f.devices[dest.AgentID].StaffTunnelHandler
	f.mu.Unlock()
	issued, resume := make(chan struct{}), make(chan struct{})
	h.connectBroker = func(ctx context.Context, actor StaffID, dest Destination) (LaunchTicket, Audit) {
		ticket, audit := h.broker.Connect(ctx, actor, dest)
		close(issued)
		<-resume
		return ticket, audit
	}
	connect := w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5})
	raw, _ := json.Marshal(connect)
	req, ok := parseStaffTunnelRequest(raw)
	if !ok {
		t.Fatal("connect")
	}
	reply := make(chan staffTunnelResponse, 1)
	go func() { reply <- f.route(context.Background(), req) }()
	select {
	case <-issued:
	case <-time.After(3 * time.Second):
		close(resume)
		t.Fatal("broker not reached")
	}
	revoke := map[string]any{"protocol": staffTunnelProtocol, "op": "revoke", "tenant_id": dest.TenantID}
	withdrawal := post(revoke)
	close(resume)
	if withdrawal.State != "revoked" || (<-reply).State != "unavailable" || len(f.cfg.slots) != 0 {
		t.Fatal("withdrawn connect survived or leaked a slot")
	}
	if post(w.pollPayload("desktop", 5, 2)).State != "unavailable" {
		t.Fatal("old lease survived")
	}

	// A transfer must not inherit the previous client's route, even while a
	// registration races withdrawal. A new enrollment can register once retired.
	moved := maps.Clone(open)
	moved["client_id"] = dest.ClientID + 1
	moved["generation"] = w.gen + 1
	moved["nonce"] = strings.Repeat("32", 32)
	if post(moved).State != "unavailable" {
		t.Fatal("route inherited by new client")
	}
	w.clock.Advance(3 * time.Minute)
	f.sweepOnce(true)
	f.sweepOnce(true)
	if post(moved).State != "opened" || post(open).State != "unavailable" {
		t.Fatal("transfer fence")
	}
	raw, _ = json.Marshal(moved)
	registration, ok := parseStaffTunnelRequest(raw)
	if !ok {
		t.Fatal("registration")
	}
	start := make(chan struct{})
	go func() { <-start; reply <- f.route(context.Background(), registration) }()
	close(start)
	if post(revoke).State != "revoked" {
		t.Fatal("revoke")
	}
	<-reply
	if post(moved).State != "unavailable" {
		t.Fatal("revoked registration nonce reopened")
	}
}

func TestFleetSlotsOnStopExpiryAndShutdown(t *testing.T) {
	for _, end := range []string{"stop", "expiry", "shutdown"} {
		t.Run(end, func(t *testing.T) {
			w := newConsoleWorld(t)
			f, err := newDynamicFleet(w.cfg, w.clock.Now, w.clock.Mono)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Shutdown(context.Background())
			post := func(p map[string]any, state string) staffTunnelResponse {
				t.Helper()
				got, _ := postStaffTunnel(t, f, p)
				if got.State != state {
					t.Fatalf("%v = %s, want %s", p["op"], got.State, state)
				}
				return got
			}
			open := w.payload("registration_open", map[string]any{"public_key": w.dev.pubHex, "nonce": strings.Repeat("34", 32), "candidate_sha256": w.candidate, "fleet": true})
			w.lease = post(open, "opened").Lease
			post(w.pollPayload("desktop", 5, 1), "registered")
			active := post(w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5}), "pending")
			if len(f.cfg.slots) != 1 {
				t.Fatal("slot not claimed")
			}
			switch end {
			case "stop":
				post(w.payload("stop", map[string]any{"binding": w.dev.bindingHex, "attempt": active.Attempt}), "stopped")
			case "expiry":
				w.clock.Advance(ticketLifetime + time.Second)
				f.sweepOnce(false)
			case "shutdown":
				if err = f.Shutdown(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if len(f.cfg.slots) != 0 {
				t.Fatal("slot leaked")
			}
		})
	}
}

func TestFleetContinuesOnlyWithFreshGrants(t *testing.T) {
	clock := &testClock{}
	removed := false
	b := brokerWithSnapshot(clock, func(s *Snapshot) {
		if removed {
			s.Staff.Membership = StateInactive
		}
	})
	ticket := connect(t, b, operator, destination())
	grant, audit := b.redeem(t.Context(), operator, ticket.Token, true, signDeviceProof(t, ticket.Challenge, 1))
	for i := 0; i < 24*120+1; i++ {
		if audit.Outcome != Allowed || grant.Binding.HardDeadline.UnixMilli() != tunnel.RenewableExpiryMs ||
			!grant.ExpiresAt.Equal(clock.now().Add(time.Minute)) {
			t.Fatalf("grant %d: outcome %v, expires %s", i, audit.Outcome, grant.ExpiresAt)
		}
		clock.advance(30 * time.Second)
		grant, audit = renew(t, b, operator, grant)
	}
	if audit.Outcome != Allowed {
		t.Fatal("active staff could not renew through a full day")
	}
	removed = true
	if _, audit := renew(t, b, operator, grant); audit.Outcome == Allowed {
		t.Fatal("removed staff renewed a fleet grant")
	}
}
