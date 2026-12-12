package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func TestHTTPBoundaries(t *testing.T) {
	origin := &url.URL{Scheme: "https", Host: "192.168.5.10:8443"}
	app := newService(origin, netip.MustParseAddr("192.168.5.10"), t.TempDir(), nil)
	tests := []struct {
		name, origin, host, remote, path, contentType, body string
		extra                                               http.Header
		status                                              int
	}{
		{name: "local operator", status: 201},
		{name: "LAN operator on bound machine", remote: "192.168.5.10:5432", status: 201},
		{name: "remote address cannot use forged origin", remote: "192.168.5.20:5432", status: 403},
		{name: "remote address cannot use forwarded loopback", remote: "192.168.5.20:5432", extra: http.Header{"X-Forwarded-For": {"127.0.0.1"}}, status: 403},
		{name: "local proxy with forwarded", extra: http.Header{"Forwarded": {"for=192.168.5.20"}}, status: 403},
		{name: "local proxy with x-forwarded", extra: http.Header{"X-Forwarded-For": {"127.0.0.1"}}, status: 403},
		{name: "local Cloudflare proxy", extra: http.Header{"Cf-Connecting-Ip": {"192.168.5.20"}}, status: 403},
		{name: "empty forwarding header", extra: http.Header{"Via": {""}}, status: 403},
		{name: "host rebinding", host: "outside.invalid:8443", status: 403},
		{name: "missing origin", origin: "missing", status: 403},
		{name: "origin mismatch", origin: "https://outside.invalid", status: 403},
		{name: "different scheme", origin: "http://192.168.5.10:8443", status: 403},
		{name: "native origin cannot create", origin: nativeOrigin, status: 403},
		{name: "query grant denied", path: "/api/sessions?key=sample-query-key", status: 400},
		{name: "content type", contentType: "text/plain", status: 415},
		{name: "non-object JSON", body: `null`, status: 400},
		{name: "duplicates", body: `{"relay":true,"relay":false}`, status: 400},
		{name: "unknown identity field", body: `{"business":"any"}`, status: 400},
		{name: "null relay", body: `{"relay":null}`, status: 400},
		{name: "trailing JSON", body: `{} {}`, status: 400},
		{name: "oversized body", body: strings.Repeat(" ", 257) + `{}`, status: 400},
		{name: "unavailable relay", body: `{"relay":true}`, status: 503},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path, body := test.path, test.body
			if path == "" {
				path = "/api/sessions"
			}
			if body == "" {
				body = `{}`
			}
			req := httptest.NewRequest(http.MethodPost, origin.String()+path, strings.NewReader(body))
			req.URL.Scheme, req.URL.Host = "", ""
			req.RemoteAddr = "127.0.0.1:1234"
			req.Header.Set("Content-Type", "application/json")
			if test.origin != "missing" {
				req.Header.Set("Origin", origin.String())
			}
			if test.origin != "" && test.origin != "missing" {
				req.Header.Set("Origin", test.origin)
			}
			if test.host != "" {
				req.Host = test.host
			}
			if test.remote != "" {
				req.RemoteAddr = test.remote
			}
			if test.contentType != "" {
				req.Header.Set("Content-Type", test.contentType)
			}
			for name, values := range test.extra {
				req.Header[name] = values
			}
			resp := httptest.NewRecorder()
			app.ServeHTTP(resp, req)
			if resp.Code != test.status {
				t.Fatalf("status = %d, want %d, body = %s", resp.Code, test.status, resp.Body)
			}
			if resp.Header().Get("Cache-Control") != "no-store" || strings.Contains(resp.Body.String(), "sample-query-key") {
				t.Fatal("response policy leaked a query or permitted caching")
			}
		})
	}
}

func TestStaticAssetsAndCapabilities(t *testing.T) {
	origin := &url.URL{Scheme: "http", Host: "127.0.0.1:8181"}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<!doctype html><title>Test</title>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".private"), []byte("hidden fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	app := newService(origin, netip.MustParseAddr("127.0.0.1"), root, nil)
	for _, test := range []struct {
		path, wantBody string
		status         int
	}{
		{"/", "<title>Test</title>", 200},
		{"/.private", "404 page not found", 404},
		{"/extra/../index.html", "404 page not found", 404},
		{"/api/capabilities", `{"relay":false}`, 200},
	} {
		req := httptest.NewRequest(http.MethodGet, origin.String()+test.path, nil)
		req.URL.Scheme, req.URL.Host = "", ""
		req.RemoteAddr = "127.0.0.1:2222"
		resp := httptest.NewRecorder()
		app.ServeHTTP(resp, req)
		if resp.Code != test.status || !strings.Contains(resp.Body.String(), test.wantBody) {
			t.Fatalf("%s status = %d, body = %s", test.path, resp.Code, resp.Body)
		}
		if !strings.Contains(resp.Header().Get("Content-Security-Policy"), "script-src 'self'") ||
			resp.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing policy headers")
		}
	}
}

func TestListenConfiguration(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:8787", "[::]:8787", "203.0.113.4:8787", "localhost:8787", "192.168.0.8:8787"} {
		if _, err := validateListen(options{listen: listen}); err == nil {
			t.Fatalf("unsafe or ambiguous listen allowed: %s", listen)
		}
	}
	private := options{listen: "192.168.0.8:8443", origin: "https://frontera.example:8443", cert: "test.pem", key: "test.key"}
	ip, err := validateListen(private)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := browserOrigin(private.origin, "https", ip, "8443"); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"https://frontera.example:8443/", "https://frontera.example:2443", "https://*.example:8443", "https://FrOnTeRa.example:8443"} {
		if _, err := browserOrigin(origin, "https", ip, "8443"); err == nil {
			t.Fatalf("invalid origin allowed: %s", origin)
		}
	}
}

type lab struct {
	app    *service
	server *httptest.Server
}

func newLab(t *testing.T, secure bool, adjust func(*sessionTiming), relay *testRelay) *lab {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	scheme := "http"
	if secure {
		scheme = "https"
	}
	origin := &url.URL{Scheme: scheme, Host: server.Listener.Addr().String()}
	app := newService(origin, netip.MustParseAddr("127.0.0.1"), t.TempDir(), relay)
	if adjust != nil {
		adjust(&app.timing)
	}
	server.Config.Handler = app
	if secure {
		server.StartTLS()
	} else {
		server.Start()
	}
	ctx, cancel := context.WithCancel(context.Background())
	go app.maintain(ctx)
	t.Cleanup(func() {
		app.shutdown()
		server.Close()
		deadline, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		app.waitForSockets(deadline)
		cancel()
	})
	return &lab{app: app, server: server}
}

func (h *lab) invite(t *testing.T, body string) invitation {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/api/sessions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", h.server.URL)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var invite invitation
	if resp.StatusCode != http.StatusCreated || json.NewDecoder(resp.Body).Decode(&invite) != nil ||
		invite.ID == "" || invite.HostKey == "" || invite.ViewerKey == "" || invite.HostKey == invite.ViewerKey || invite.ICEServers == nil {
		t.Fatalf("invalid invitation response with status %d", resp.StatusCode)
	}
	return invite
}

func (h *lab) socket(t *testing.T, path, origin string) (*websocket.Conn, int) {
	t.Helper()
	headers := make(http.Header)
	if origin != "" {
		headers.Set("Origin", origin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	socket, resp, err := websocket.Dial(ctx, h.server.URL+path, &websocket.DialOptions{
		HTTPHeader: headers, HTTPClient: h.server.Client(),
	})
	if err != nil && resp == nil {
		t.Fatal(err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if socket != nil {
		t.Cleanup(func() { _ = socket.CloseNow() })
	}
	return socket, resp.StatusCode
}

func (h *lab) connect(t *testing.T, origin string) *websocket.Conn {
	t.Helper()
	socket, status := h.socket(t, "/ws", origin)
	if socket == nil {
		t.Fatalf("websocket upgrade failed with status %d", status)
	}
	return socket
}

type labEvent struct {
	Type              string      `json:"type"`
	ID                string      `json:"id"`
	Role              string      `json:"role"`
	Technician        string      `json:"technician"`
	Business          string      `json:"business"`
	Device            string      `json:"device"`
	Relay             bool        `json:"relay"`
	ICEServers        []iceServer `json:"iceServers"`
	SDP               string      `json:"sdp"`
	Seq               uint64      `json:"seq"`
	TTLMillis         int64       `json:"ttlMs"`
	OfferFingerprint  string      `json:"offerFingerprint"`
	AnswerFingerprint string      `json:"answerFingerprint"`
	Reason            string      `json:"reason"`
	Confirmed         *bool       `json:"confirmed"`
}

func transmit(socket *websocket.Conn, data any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return wsjson.Write(ctx, socket, data)
}

func send(t *testing.T, socket *websocket.Conn, data any) {
	t.Helper()
	if err := transmit(socket, data); err != nil {
		t.Fatal(err)
	}
}

func receive(t *testing.T, socket *websocket.Conn, kind string) labEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var event labEvent
	if err := wsjson.Read(ctx, socket, &event); err != nil {
		t.Fatalf("reading %s: %v", kind, err)
	}
	if kind != "" && event.Type != kind {
		t.Fatalf("received %s, want %s", event.Type, kind)
	}
	return event
}

func expectClose(t *testing.T, socket *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := socket.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("expected closed signaling socket, got %v", err)
	}
}

func joinData(id, role, key string) map[string]string {
	return map[string]string{"type": "join", "id": id, "role": role, "key": key}
}

func (h *lab) pair(t *testing.T, invite invitation) (*websocket.Conn, *websocket.Conn) {
	t.Helper()
	host := h.connect(t, nativeOrigin)
	viewer := h.connect(t, h.server.URL)
	send(t, host, joinData(invite.ID, "host", invite.HostKey))
	send(t, viewer, joinData(invite.ID, "viewer", invite.ViewerKey))
	for name, peer := range map[string]*websocket.Conn{"host": host, "viewer": viewer} {
		joined := receive(t, peer, "joined")
		if joined.Role != name || joined.ID != invite.ID || joined.Technician != "Alex Morgan" ||
			joined.Business != "8 West Lab" || joined.Device != "DEMO-PC" || joined.Relay != invite.Relay ||
			len(joined.ICEServers) != len(invite.ICEServers) || joined.ICEServers == nil {
			t.Fatal("unexpected joined identity or capability")
		}
		receive(t, peer, "ready")
	}
	return host, viewer
}

func sdp(octet string) string {
	return "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 " + pin(octet) + "\r\n"
}

func pin(octet string) string { return strings.Repeat(octet+":", 31) + octet }

func (h *lab) startOffer(t *testing.T, host, viewer *websocket.Conn) {
	t.Helper()
	send(t, viewer, map[string]string{"type": "offer", "sdp": sdp("ab")})
	if receive(t, host, "offer").SDP != sdp("ab") {
		t.Fatal("offer changed in transit")
	}
}

func TestWebsocketOriginAndOneUseRoles(t *testing.T) {
	h := newLab(t, true, nil, nil)
	for _, denied := range []struct {
		path, origin string
		status       int
	}{
		{"/ws", "", 403}, {"/ws", "https://outside.invalid", 403},
		{"/ws", "http://frontera-host.invalid", 403}, {"/ws?key=old-link", h.server.URL, 400},
	} {
		if conn, status := h.socket(t, denied.path, denied.origin); conn != nil || status != denied.status {
			t.Fatalf("rejected WebSocket status = %d, want %d", status, denied.status)
		}
	}
	invite := h.invite(t, `{}`)
	other := h.invite(t, `{}`)
	for _, key := range []string{invite.ViewerKey, other.HostKey} {
		invalid := h.connect(t, nativeOrigin)
		send(t, invalid, joinData(invite.ID, "host", key))
		receive(t, invalid, "error")
		expectClose(t, invalid)
	}
	hostA := h.connect(t, nativeOrigin)
	hostB := h.connect(t, nativeOrigin)
	results := make(chan error, 2)
	for _, socket := range []*websocket.Conn{hostA, hostB} {
		go func() { results <- transmit(socket, joinData(invite.ID, "host", invite.HostKey)) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	var winner, loser *websocket.Conn
	for _, socket := range []*websocket.Conn{hostA, hostB} {
		switch receive(t, socket, "").Type {
		case "joined":
			if winner != nil {
				t.Fatal("one-use grant joined twice")
			}
			winner = socket
		case "error":
			loser = socket
		}
	}
	if winner == nil || loser == nil {
		t.Fatal("expected one authenticated host")
	}
	expectClose(t, loser)
	viewer := h.connect(t, h.server.URL)
	send(t, viewer, joinData(invite.ID, "viewer", invite.ViewerKey))
	receive(t, viewer, "joined")
	receive(t, viewer, "ready")
	receive(t, winner, "ready")
}

func TestLeaseRenewalAndConcurrentStop(t *testing.T) {
	h := newLab(t, false, func(timing *sessionTiming) { timing.renew = 250 * time.Millisecond }, nil)
	invite := h.invite(t, `{}`)
	host, viewer := h.pair(t, invite)
	h.startOffer(t, host, viewer)
	send(t, host, map[string]string{"type": "answer", "sdp": sdp("cd")})
	if receive(t, viewer, "answer").SDP != sdp("cd") {
		t.Fatal("answer changed in transit")
	}
	for seq := uint64(1); seq <= 2; seq++ {
		for _, peer := range []*websocket.Conn{host, viewer} {
			lease := receive(t, peer, "lease")
			if lease.ID != invite.ID || lease.Seq != seq || lease.TTLMillis != 60000 ||
				lease.OfferFingerprint != pin("AB") || lease.AnswerFingerprint != pin("CD") {
				t.Fatalf("unexpected lease %d or fingerprint pins", lease.Seq)
			}
		}
	}
	results := make(chan error, 2)
	for _, peer := range []*websocket.Conn{host, viewer} {
		go func() { results <- transmit(peer, map[string]string{"type": "stop"}) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	hostStop := receive(t, host, "stop")
	viewerStop := receive(t, viewer, "stop")
	if hostStop.Reason != viewerStop.Reason || (hostStop.Reason != "host_stopped" && hostStop.Reason != "viewer_stopped") {
		t.Fatal("concurrent cancellation did not preserve the first reason")
	}
	send(t, host, map[string]string{"type": "stopped"})
	for _, peer := range []*websocket.Conn{host, viewer} {
		verifyEnded(t, peer, true, hostStop.Reason)
	}
	stale := h.connect(t, nativeOrigin)
	send(t, stale, joinData(invite.ID, "host", invite.HostKey))
	receive(t, stale, "error")
	expectClose(t, stale)
}

func verifyEnded(t *testing.T, peer *websocket.Conn, confirmed bool, reason string) {
	t.Helper()
	ended := receive(t, peer, "ended")
	if ended.Confirmed == nil || *ended.Confirmed != confirmed || ended.Reason != reason {
		t.Fatalf("wrong termination receipt: reason %s, expected %s with confirmation %t", ended.Reason, reason, confirmed)
	}
	expectClose(t, peer)
}

func TestInterruptionKeepsFirstTerminationReason(t *testing.T) {
	for _, scenario := range []struct {
		name, first, second, reason string
		hostFirst                   bool
	}{
		{name: "host interruption", first: "interrupt", hostFirst: true, reason: "interrupted"},
		{name: "viewer interruption then host stop", first: "interrupt", second: "stop", reason: "interrupted"},
		{name: "viewer stop then host interruption", first: "stop", second: "interrupt", reason: "viewer_stopped"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			h := newLab(t, false, nil, nil)
			host, viewer := h.pair(t, h.invite(t, `{}`))
			h.startOffer(t, host, viewer)
			send(t, host, map[string]string{"type": "answer", "sdp": sdp("cd")})
			receive(t, viewer, "answer")
			receive(t, viewer, "lease")
			receive(t, host, "lease")
			initiator := viewer
			if scenario.hostFirst {
				initiator = host
			}
			send(t, initiator, map[string]string{"type": scenario.first})
			for _, peer := range []*websocket.Conn{host, viewer} {
				if stop := receive(t, peer, "stop"); stop.Reason != scenario.reason {
					t.Fatalf("stop reason = %q, want %q", stop.Reason, scenario.reason)
				}
			}
			if scenario.second != "" {
				send(t, host, map[string]string{"type": scenario.second})
			}
			send(t, host, map[string]string{"type": "stopped"})
			verifyEnded(t, host, true, scenario.reason)
			verifyEnded(t, viewer, true, scenario.reason)
		})
	}
}

func TestDenialAndMissingHostReceipt(t *testing.T) {
	t.Run("host declines and acknowledges cleanup", func(t *testing.T) {
		h := newLab(t, false, nil, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		h.startOffer(t, host, viewer)
		send(t, host, map[string]string{"type": "decline"})
		receive(t, host, "stop")
		receive(t, viewer, "stop")
		send(t, host, map[string]string{"type": "stopped"})
		verifyEnded(t, host, true, "declined")
		verifyEnded(t, viewer, true, "declined")
	})
	t.Run("host disconnects", func(t *testing.T) {
		h := newLab(t, false, nil, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		_ = host.CloseNow()
		receive(t, viewer, "stop")
		verifyEnded(t, viewer, false, "host_disconnected")
	})
	t.Run("viewer disconnects and host acknowledges cleanup", func(t *testing.T) {
		h := newLab(t, false, nil, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		_ = viewer.CloseNow()
		receive(t, host, "stop")
		send(t, host, map[string]string{"type": "stopped"})
		verifyEnded(t, host, true, "viewer_disconnected")
	})
	t.Run("host stays connected but receipt times out", func(t *testing.T) {
		h := newLab(t, false, func(timing *sessionTiming) { timing.receipt = 150 * time.Millisecond }, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		send(t, viewer, map[string]string{"type": "stop"})
		receive(t, host, "stop")
		receive(t, viewer, "stop")
		verifyEnded(t, host, false, "viewer_stopped")
		verifyEnded(t, viewer, false, "viewer_stopped")
	})
	t.Run("viewer cannot acknowledge host cleanup", func(t *testing.T) {
		h := newLab(t, false, func(timing *sessionTiming) { timing.receipt = 150 * time.Millisecond }, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		send(t, viewer, map[string]string{"type": "stop"})
		receive(t, host, "stop")
		receive(t, viewer, "stop")
		send(t, viewer, map[string]string{"type": "stopped"})
		receive(t, viewer, "error")
		expectClose(t, viewer)
		verifyEnded(t, host, false, "viewer_stopped")
	})
}

func TestInvalidSequenceAndExpiry(t *testing.T) {
	t.Run("a client cannot set an interruption reason", func(t *testing.T) {
		h := newLab(t, false, nil, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		send(t, viewer, map[string]string{"type": "interrupt", "reason": "host_stopped"})
		receive(t, viewer, "error")
		expectClose(t, viewer)
		if stop := receive(t, host, "stop"); stop.Reason != "viewer_disconnected" {
			t.Fatalf("malformed interruption yielded reason %q", stop.Reason)
		}
		send(t, host, map[string]string{"type": "stopped"})
		verifyEnded(t, host, true, "viewer_disconnected")
	})
	t.Run("a viewer cannot answer", func(t *testing.T) {
		h := newLab(t, false, nil, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		h.startOffer(t, host, viewer)
		send(t, viewer, map[string]string{"type": "answer", "sdp": sdp("cd")})
		receive(t, viewer, "error")
		expectClose(t, viewer)
		receive(t, host, "stop")
		send(t, host, map[string]string{"type": "stopped"})
		verifyEnded(t, host, true, "viewer_disconnected")
	})
	t.Run("a host cannot acknowledge cleanup before stopping", func(t *testing.T) {
		h := newLab(t, false, nil, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		send(t, host, map[string]string{"type": "stopped"})
		receive(t, host, "error")
		expectClose(t, host)
		receive(t, viewer, "stop")
		verifyEnded(t, viewer, false, "host_disconnected")
	})
	t.Run("reject an expired unused invitation", func(t *testing.T) {
		h := newLab(t, false, nil, nil)
		invite := h.invite(t, `{}`)
		h.app.mu.Lock()
		h.app.sessions[invite.ID].joinDeadline = time.Now().Add(-time.Second)
		h.app.mu.Unlock()
		host := h.connect(t, nativeOrigin)
		send(t, host, joinData(invite.ID, "host", invite.HostKey))
		receive(t, host, "error")
		expectClose(t, host)
	})
	t.Run("active server cannot resurrect expired lease", func(t *testing.T) {
		h := newLab(t, false, func(timing *sessionTiming) {
			timing.lease = 150 * time.Millisecond
			timing.renew = 5 * time.Second
		}, nil)
		host, viewer := h.pair(t, h.invite(t, `{}`))
		h.startOffer(t, host, viewer)
		send(t, host, map[string]string{"type": "answer", "sdp": sdp("cd")})
		receive(t, viewer, "answer")
		receive(t, viewer, "lease")
		receive(t, host, "lease")
		receive(t, viewer, "stop")
		receive(t, host, "stop")
		send(t, host, map[string]string{"type": "stopped"})
		verifyEnded(t, host, true, "expired")
		verifyEnded(t, viewer, true, "expired")
	})
}

func TestHardLifetimeCapsLease(t *testing.T) {
	s := newService(&url.URL{Scheme: "http", Host: "127.0.0.1"}, netip.MustParseAddr("127.0.0.1"), "", nil)
	now := time.Now()
	host := &peer{queue: make(chan any, 4)}
	session := &session{
		id: "test", phase: active, seats: [2]seat{{peer: host}}, lifetime: now.Add(1750*time.Millisecond + time.Microsecond),
	}
	s.sendLease(session, now)
	lease := (<-host.queue).(leaseMessage)
	if lease.TTLMillis != 1750 || session.leaseDeadline.After(session.lifetime) {
		t.Fatalf("lease TTL %d exceeded the lifetime", lease.TTLMillis)
	}
	s.checkExpiry(session, now.Add(1750*time.Millisecond))
	if session.phase != stopping || (<-host.queue).(signalMessage).Reason != "expired" {
		t.Fatal("lease did not trigger an expiry stop")
	}
}

func TestFingerprintValidation(t *testing.T) {
	const prefix = "a=fingerprint:sha-256 "
	valid := sdp("aB")
	for _, validSDP := range []string{valid, valid + prefix + pin("AB") + "\r\n", strings.ReplaceAll(valid, "\r\n", "\n")} {
		if p, err := fingerprint(validSDP); err != nil || p != pin("AB") {
			t.Fatal("valid SHA-256 fingerprint rejected")
		}
	}
	for _, bad := range []string{
		"", "v=0\r\n", valid + prefix + pin("CD") + "\r\n", valid + "a=fingerprint\r\n",
		strings.ReplaceAll(valid, "sha-256", "sha-1"), sdp("xB"), valid + "a=FiNgErPrInT:sha-256 " + pin("CD") + "\r\n",
		valid + "a=\tfingerprint:sha-256 " + pin("CD") + "\r\n", sdp("a") + "a=fingerprint:sha-256  " + pin("AB"),
	} {
		if _, err := fingerprint(bad); err == nil {
			t.Fatal("malformed or ambiguous fingerprint accepted")
		}
	}
}

func TestCreateQuota(t *testing.T) {
	h := newLab(t, false, nil, nil)
	for range 12 {
		h.invite(t, `{}`)
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/api/sessions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", h.server.URL)
	resp, err := h.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("creation quota response = %d, want 429", resp.StatusCode)
	}
}
