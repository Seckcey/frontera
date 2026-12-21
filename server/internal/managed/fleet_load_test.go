//go:build fleetload

package managed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
	"github.com/coder/websocket"
)

// The private side uses the authenticated HTTP handler in-process. The wake,
// control and media paths use real loopback sockets and production timeouts.
type fleetLoad struct {
	t            *testing.T
	cfg          StaffTunnelConfig
	fleet        *DynamicFleet
	host, viewer *httptest.Server
}

func newFleetLoad(t *testing.T) *fleetLoad {
	cfg, _ := defaultTestConfig(t)
	f, err := NewDynamicFleet(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Shutdown(context.Background()) })
	l := &fleetLoad{t: t, cfg: cfg, fleet: f}
	for _, role := range []tunnel.Role{tunnel.RoleHost, tunnel.RoleViewer} {
		host, origin := l.target(role)
		h, err := tunnel.NewHandler(tunnel.HandlerConfig{Relay: cfg.Relay, Role: role, Host: host, Origin: origin})
		if err != nil {
			t.Fatal(err)
		}
		if role == tunnel.RoleHost {
			l.host = httptest.NewServer(f.HostHandler(h, host))
			t.Cleanup(l.host.Close)
		} else {
			l.viewer = httptest.NewServer(h)
			t.Cleanup(l.viewer.Close)
		}
	}
	return l
}

func (l *fleetLoad) target(role tunnel.Role) (string, string) {
	if role == tunnel.RoleHost {
		return strings.TrimPrefix(l.cfg.HostSocketTarget, "wss://"), l.cfg.HostOrigin
	}
	return strings.TrimPrefix(l.cfg.ViewerOrigin, "https://"), l.cfg.ViewerOrigin
}

func (l *fleetLoad) dial(role tunnel.Role, path string) *websocket.Conn {
	host, origin := l.target(role)
	s := l.host
	if role == tunnel.RoleViewer {
		s = l.viewer
	}
	ctx, cancel := context.WithTimeout(l.t.Context(), 4*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+s.URL[4:]+path, &websocket.DialOptions{
		Host: host, HTTPClient: s.Client(), HTTPHeader: http.Header{"Origin": {origin}},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		l.t.Fatalf("dial %s: %v", path, err)
	}
	c.SetReadLimit(tunnel.MaxHostMediaBytes)
	l.t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

func (l *fleetLoad) write(c *websocket.Conn, kind websocket.MessageType, b []byte) {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(l.t.Context(), 3*time.Second)
	defer cancel()
	if err := c.Write(ctx, kind, b); err != nil {
		l.t.Fatal(err)
	}
}

func (l *fleetLoad) read(c *websocket.Conn, kind websocket.MessageType) []byte {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(l.t.Context(), 3*time.Second)
	defer cancel()
	got, b, err := c.Read(ctx)
	if err != nil || got != kind {
		l.t.Fatalf("expected frame %v, got %v: %v", kind, got, err)
	}
	return b
}

func (l *fleetLoad) message(c *websocket.Conn, signed bool, dest any) {
	l.t.Helper()
	raw := l.read(c, websocket.MessageText)
	if signed {
		body, err := tunnel.VerifySigned(l.cfg.Authority.PublicKey(), raw)
		if err != nil {
			l.t.Fatal(err)
		}
		raw = body
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		l.t.Fatal(err)
	}
}

func (l *fleetLoad) post(p map[string]any, want string) staffTunnelResponse {
	l.t.Helper()
	r, _ := postStaffTunnel(l.t, l.fleet, p)
	if r.State != want {
		l.t.Fatalf("%s: got %s, want %s", p["op"], r.State, want)
	}
	return r
}

func (l *fleetLoad) register(n int) *consoleWorld {
	w := &consoleWorld{t: l.t, cfg: l.cfg, dev: newTestDeviceIdentity(l.t), gen: 77, candidate: strings.Repeat("ab", 32)}
	w.cfg.Scope.Destination.AgentID += int64(n)
	w.cfg.Scope.StaffID += StaffID(n)
	w.lease = l.post(w.payload("registration_open", map[string]any{
		"public_key": w.dev.pubHex, "nonce": strings.Repeat("11", 32), "candidate_sha256": w.candidate, "fleet": true,
	}), "opened").Lease
	l.poll(w, "desktop", "registered")
	return w
}

func (l *fleetLoad) poll(w *consoleWorld, state, want string) staffTunnelResponse {
	w.seq++
	return l.post(w.pollPayload(state, 5, w.seq), want)
}

func (l *fleetLoad) subscribe(w *consoleWorld) *websocket.Conn {
	id := w.cfg.Scope.Destination.AgentID
	l.waitSubscription(id, false)
	c := l.dial(tunnel.RoleHost, tunnel.PathWake)
	key := sha256.Sum256([]byte("frontera-wake-v1\n" + w.lease))
	frame := binary.BigEndian.AppendUint64(nil, uint64(id))
	l.write(c, websocket.MessageBinary, append(frame, key[:]...))
	l.waitSubscription(id, true)
	return c
}

// The wire has no subscription ack. Wait for the previous socket to detach
// and the new one to attach before counting a PC as waiting again.
func (l *fleetLoad) waitSubscription(id int64, want bool) {
	for until := time.Now().Add(2 * time.Second); ; {
		l.fleet.mu.Lock()
		h := l.fleet.devices[id]
		if h == nil {
			l.fleet.mu.Unlock()
			l.t.Fatal("lost registration")
		}
		h.mu.Lock()
		waiting := h.wake != nil
		h.mu.Unlock()
		l.fleet.mu.Unlock()
		if waiting == want {
			return
		}
		if time.Now().After(until) {
			l.t.Fatalf("wake subscription did not reach attached=%t", want)
		}
		time.Sleep(time.Millisecond)
	}
}

func (l *fleetLoad) checkWaiting(want int) {
	l.fleet.mu.Lock()
	defer l.fleet.mu.Unlock()
	count := 0
	for _, d := range l.fleet.devices {
		d.mu.Lock()
		if d.wake != nil && !d.wake.requested {
			count++
		}
		d.mu.Unlock()
	}
	if count != want {
		l.t.Fatalf("waiting sockets=%d, want %d", count, want)
	}
}

type loadPeer struct {
	keys           testEndpointKeys
	control, media *websocket.Conn
	role           tunnel.Role
	nonce          string
	seq            uint64
}

type loadSession struct {
	pc           *consoleWorld
	sid, digest  string
	host, viewer loadPeer
}

func (l *fleetLoad) admit(p *loadPeer, boot *staffTunnelBootstrap) {
	if boot == nil || boot.HardExpiryMs != tunnel.RenewableExpiryMs {
		l.t.Fatal("missing fleet bootstrap")
	}
	lane := func(path, ticket string) *websocket.Conn {
		c := l.dial(p.role, path)
		b, err := json.Marshal(map[string]string{"sid": boot.SID, "ticket": ticket})
		if err != nil {
			l.t.Fatal(err)
		}
		l.write(c, websocket.MessageText, b)
		return c
	}
	p.control = lane(tunnel.PathControl, boot.Tickets.Control)
	p.media = lane(tunnel.PathMedia, boot.Tickets.Media)
}

func (l *fleetLoad) challenge(p *loadPeer) {
	var msg struct{ Type, Nonce string }
	l.message(p.control, false, &msg)
	if msg.Type != tunnel.TypeServerChallenge || msg.Nonce == "" {
		l.t.Fatal("missing challenge")
	}
	p.nonce = msg.Nonce
}

func (l *fleetLoad) leases(s *loadSession) {
	for _, p := range []*loadPeer{&s.viewer, &s.host} {
		p.seq++
		l.write(p.control, websocket.MessageText, p.keys.signEnvelope(l.t, tunnel.LeaseChallenge{
			Type: tunnel.TypeChallenge, Digest: s.digest, Role: p.role, Seq: p.seq, Nonce: p.nonce,
		}))
		var lease tunnel.Lease
		l.message(p.control, true, &lease)
		if lease.Type != tunnel.TypeLease || lease.Digest != s.digest || lease.Seq != p.seq || lease.Role != p.role || lease.Nonce != p.nonce || lease.TTLMs <= 0 {
			l.t.Fatal("invalid lease")
		}
		l.challenge(p)
	}
}

func (l *fleetLoad) start(n int) *loadSession {
	w := l.register(n)
	wake := l.subscribe(w)
	l.post(w.payload("status", nil), "ready")
	if string(l.read(wake, websocket.MessageText)) != "poll" {
		l.t.Fatal("missing wake")
	}
	l.poll(w, "desktop", "registered")
	_ = wake.CloseNow()
	w.working = l.post(w.payload("connect", map[string]any{"binding": w.dev.bindingHex, "admission_revision": 5}), "pending").Attempt
	launch := l.poll(w, "desktop", "launch")
	proved := l.post(w.payload("prove", map[string]any{
		"attempt": w.working, "public_key": w.dev.pubHex, "signature": w.dev.signHexChallenge(l.t, launch.Challenge),
	}), "register_required")
	if proved.Registration.HardExpiryMs != tunnel.RenewableExpiryMs {
		l.t.Fatal("missing fleet marker")
	}
	s := &loadSession{pc: w, sid: proved.Session,
		host:   loadPeer{role: tunnel.RoleHost, keys: newTestEndpointKeys(l.t)},
		viewer: loadPeer{role: tunnel.RoleViewer, keys: newTestEndpointKeys(l.t)}}
	h, v := s.host.keys, s.viewer.keys
	host := l.post(w.payload("register_host", map[string]any{
		"public_key": w.dev.pubHex, "attempt": w.working, "session": s.sid, "kx": h.kxB64, "sign": h.signB64,
		"signature": w.dev.signHostRegistration(l.t, proved.Registration, h.kx, h.sign),
	}), "connected")
	l.poll(w, "active", "registered")
	viewer := l.post(w.payload("viewer", map[string]any{
		"binding": w.dev.bindingHex, "attempt": w.working, "kx": v.kxB64, "sign": v.signB64,
	}), "connected")
	session := l.cfg.Relay.Lookup(decodeSID(l.t, s.sid))
	if session == nil {
		l.t.Fatal("session missing from relay")
	}
	digest, err := session.ManifestDigestString()
	if err != nil {
		l.t.Fatal(err)
	}
	s.digest = digest
	l.admit(&s.viewer, viewer.Bootstrap)
	l.admit(&s.host, host.Bootstrap)
	for _, p := range []*loadPeer{&s.viewer, &s.host} {
		var manifest tunnel.Manifest
		l.message(p.control, true, &manifest)
		if manifest.Type != tunnel.TypeManifest || manifest.SID != s.sid || manifest.HardExpiryMs != tunnel.RenewableExpiryMs || !manifest.Payload.Console() {
			l.t.Fatal("invalid fleet manifest")
		}
		l.challenge(p)
	}
	l.leases(s)
	for _, p := range []*loadPeer{&s.viewer, &s.host} {
		var msg struct{ Type string }
		l.message(p.control, false, &msg)
		if msg.Type != tunnel.TypeServerReady {
			l.t.Fatal("media not ready")
		}
	}
	return s
}

func (l *fleetLoad) renew(s *loadSession) {
	w := s.pc
	p := map[string]any{"public_key": w.dev.pubHex, "attempt": w.working, "session": s.sid}
	ch := l.post(w.payload("challenge_media", p), "renewal")
	p["signature"] = w.dev.signHexChallenge(l.t, ch.Challenge)
	l.post(w.payload("renew_media", p), "renewed")
}

func (l *fleetLoad) stop(s *loadSession) {
	l.write(s.viewer.control, websocket.MessageText, []byte("{\"type\":\"stop\"}"))
	var v, h tunnel.StopNotice
	l.message(s.viewer.control, true, &v)
	l.message(s.host.control, true, &h)
	if v != h || h.Type != tunnel.TypeStop || h.Digest != s.digest || h.Challenge == "" {
		l.t.Fatal("mismatched Stop notices")
	}
	l.write(s.host.control, websocket.MessageText, s.host.keys.signEnvelope(l.t, tunnel.StopConfirmation{
		Type: tunnel.TypeStopped, Digest: s.digest, Challenge: h.Challenge,
	}))
	for _, p := range []*loadPeer{&s.host, &s.viewer} {
		var ended tunnel.EndedNotice
		l.message(p.control, true, &ended)
		if ended.Type != tunnel.TypeEnded || ended.Digest != s.digest || !ended.Confirmed || ended.Reason != tunnel.ReasonStopConfirmed {
			l.t.Fatal("missing signed Stop receipt")
		}
	}
}

// TestFleetRelayLoad leaves ten separate sessions open across a complete idle
// cycle and beyond the initial grant. -short only changes the idle population.
func TestFleetRelayLoad(t *testing.T) {
	idle := 2000
	if testing.Short() {
		idle = 20
	}
	const active = 10
	started := time.Now()
	l := newFleetLoad(t)
	refresh := make(chan *consoleWorld, idle)
	for i := 0; i < idle-1; i++ {
		pc := l.register(i)
		c := l.subscribe(pc)
		go func() {
			kind, b, err := c.Read(t.Context())
			if err != nil || kind != websocket.MessageText || string(b) != "idle" {
				pc = nil
			}
			_ = c.CloseNow()
			refresh <- pc
		}()
		// Spread idle deadlines so a single test client does not serialize
		// thousands of new handshakes in the time of one media lease.
		time.Sleep(4 * time.Millisecond)
	}
	// Drop one of the idle sockets under load. Wait until the normal
	// fallback poll, measured from this PC's last authenticated report.
	lastPoll := time.Now()
	offline := l.register(idle - 1)
	drop := l.subscribe(offline)
	sessions := make([]*loadSession, active)
	for i := range sessions {
		sessions[i] = l.start(idle + i)
	}
	start := time.Now()
	l.checkWaiting(idle)
	_ = drop.CloseNow()
	l.waitSubscription(offline.cfg.Scope.Destination.AgentID, false)
	fallback := time.NewTimer(time.Until(lastPoll.Add(50 * time.Second)))
	defer fallback.Stop()
	t.Logf("idle=%d active=%d setup=%s", idle, active, start.Sub(started).Round(time.Millisecond))
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	frames := 0
	refreshed := 0
	renewals := 0
	nextLease := start
	nextGrant := start.Add(15 * time.Second)
	var longest time.Duration
	frame := make([]byte, 40*1024)
	for time.Since(start) < 65*time.Second || refreshed < idle {
		if time.Since(start) > 85*time.Second {
			t.Fatalf("only %d/%d idle refreshes", refreshed, idle)
		}
		select {
		case <-fallback.C:
			if time.Since(lastPoll) > 55*time.Second {
				t.Fatal("missed the fallback poll window")
			}
			stale := l.post(offline.payload("status", nil), "waiting")
			if stale.ConsoleState != "checking" || stale.Binding != "" {
				t.Fatal("stale PC was offered for connection")
			}
			l.poll(offline, "desktop", "registered")
			wake := l.subscribe(offline)
			l.post(offline.payload("status", nil), "ready")
			if string(l.read(wake, websocket.MessageText)) != "poll" {
				t.Fatal("no wake after recovery")
			}
			l.poll(offline, "desktop", "registered")
			_ = wake.CloseNow()
			l.subscribe(offline)
			refreshed++
		case pc := <-refresh:
			if pc == nil {
				t.Fatal("lost idle subscription")
			}
			l.poll(pc, "desktop", "registered")
			l.subscribe(pc)
			refreshed++
		case <-tick.C:
			if !l.fleet.Ready() || len(l.fleet.cfg.slots) != active || fleetDeviceCount(l.fleet) != idle+active {
				t.Fatal("lost readiness, registration or active session")
			}
			now := time.Now()
			if !now.Before(nextLease) {
				for _, s := range sessions {
					l.leases(s)
					w := s.pc
					l.poll(w, "active", "registered")
					l.post(w.payload("progress", map[string]any{"binding": w.dev.bindingHex, "attempt": w.working}), "authorized")
					if !now.Before(nextGrant) {
						l.renew(s)
						renewals++
					}
				}
				nextLease = now.Add(time.Second)
				if !now.Before(nextGrant) {
					nextGrant = now.Add(20 * time.Second)
				}
			}
			// Put one distinct frame in flight on every session before reading
			// any of them. A return frame exercises the opposite direction.
			sent := time.Now()
			for i, s := range sessions {
				binary.BigEndian.PutUint64(frame, uint64(frames+i))
				l.write(s.host.media, websocket.MessageBinary, frame)
			}
			for i, s := range sessions {
				binary.BigEndian.PutUint64(frame, uint64(frames+i))
				if !bytes.Equal(l.read(s.viewer.media, websocket.MessageBinary), frame) {
					t.Fatal("host frame mismatch")
				}
				l.write(s.viewer.media, websocket.MessageBinary, frame[:32])
			}
			for i, s := range sessions {
				binary.BigEndian.PutUint64(frame, uint64(frames+i))
				if !bytes.Equal(l.read(s.host.media, websocket.MessageBinary), frame[:32]) {
					t.Fatal("return frame mismatch")
				}
			}
			longest = max(longest, time.Since(sent))
			frames += active
		}
	}
	l.checkWaiting(idle)
	if frames < 300*active || renewals < 3*active {
		t.Fatal("missed media or grant cycles", frames, renewals)
	}
	for _, s := range sessions {
		l.stop(s)
	}
	until := time.Now().Add(3 * time.Second)
	for len(l.fleet.cfg.slots) > 0 && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(l.fleet.cfg.slots) != 0 || !l.fleet.Ready() {
		t.Fatal("relay did not recover session capacity")
	}
	t.Logf("idle refreshes=%d (one via fallback) grant renewals=%d media round trips=%d longest batch=%s confirmed stops=%d elapsed=%s",
		refreshed, renewals, frames, longest, active, time.Since(started).Round(time.Millisecond))
}
