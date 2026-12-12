package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const (
	testViewerOrigin = "https://lab-node.lab-tailnet.ts.net:8443"
	testViewerLogin  = "viewer@example.invalid"
	testViewerIPv4   = "100.100.100.25"
	testViewerIPv6   = "fd7a:115c:a1e0::25"
)

func pairingOptions() options {
	return options{
		listen: "127.0.0.1:47163", viewerListen: "127.0.0.1:47164", viewerOrigin: testViewerOrigin,
		viewerIP: testViewerIPv4, viewerIP6: testViewerIPv6, viewerLogin: testViewerLogin,
		hostIP: "100.100.100.26", relayIP: "100.100.100.27",
	}
}

func TestValidatePrivatePairing(t *testing.T) {
	config, err := validatePairing(options{viewerLogin: testViewerLogin})
	if err != nil || config != nil {
		t.Fatal("the viewer login alone must leave local mode unchanged")
	}
	for _, change := range []struct {
		name string
		edit func(*options)
	}{
		{"test TURN still enabled", func(o *options) { o.testTURN = true }},
		{"custom primary origin", func(o *options) { o.origin = "http://127.0.0.1:47163" }},
		{"custom TLS", func(o *options) { o.cert, o.key = "fake.pem", "fake.key" }},
		{"primary implicit port", func(o *options) { o.listen = "127.0.0.1:0" }},
		{"viewer implicit port", func(o *options) { o.viewerListen = "127.0.0.1:0" }},
		{"viewer port absent", func(o *options) { o.viewerListen = "" }},
		{"viewer bind wildcard", func(o *options) { o.viewerListen = "0.0.0.0:47164" }},
		{"viewer bind on tailnet", func(o *options) { o.viewerListen = "100.100.100.27:47164" }},
		{"duplicate TCP port", func(o *options) { o.viewerListen = o.listen }},
		{"viewer origin missing", func(o *options) { o.viewerOrigin = "" }},
		{"viewer origin non-Tailscale", func(o *options) { o.viewerOrigin = "https://lab-node.example.invalid:8443" }},
		{"viewer origin includes a path", func(o *options) { o.viewerOrigin += "/" }},
		{"viewer origin includes a user", func(o *options) { o.viewerOrigin = "https://fake@lab-node.lab-tailnet.ts.net:8443" }},
		{"viewer origin on wrong port", func(o *options) { o.viewerOrigin = "https://lab-node.lab-tailnet.ts.net" }},
		{"viewer origin without HTTPS", func(o *options) { o.viewerOrigin = "http://lab-node.lab-tailnet.ts.net:8443" }},
		{"trailing DNS label", func(o *options) { o.viewerOrigin = "https://lab-node.lab-tailnet.ts.net.:8443" }},
		{"outside CGNAT source", func(o *options) { o.viewerIP = "100.128.0.1" }},
		{"mapped viewer IP", func(o *options) { o.viewerIP = "::ffff:100.100.100.25" }},
		{"viewer IPv6 outside Tailscale range", func(o *options) { o.viewerIP6 = "fd00::25" }},
		{"viewer IPv6 with a zone", func(o *options) { o.viewerIP6 += "%fake" }},
		{"missing host IP", func(o *options) { o.hostIP = "" }},
		{"relay IP not on tailnet", func(o *options) { o.relayIP = "127.0.0.1" }},
		{"login missing", func(o *options) { o.viewerLogin = "" }},
		{"ambiguous login", func(o *options) { o.viewerLogin += ", other@example.invalid" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			opt := pairingOptions()
			change.edit(&opt)
			if _, err := validatePairing(opt); err == nil {
				t.Fatal("invalid paired configuration was accepted")
			}
		})
	}
	opt := pairingOptions()
	config, err = validatePairing(opt)
	if err != nil || config.origin.String() != testViewerOrigin || config.viewerIP6.String() != testViewerIPv6 {
		t.Fatalf("valid paired configuration rejected: %v", err)
	}
	opt.hostIP, opt.viewerIP6 = opt.viewerIP, ""
	config, err = validatePairing(opt)
	if err != nil || config.hostIP != config.viewerIP || config.viewerIP6.IsValid() {
		t.Fatalf("valid IPv4 self-test configuration rejected: %v", err)
	}
}

func TestPairingViewerBindFailureClosesPrimary(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	available, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opt := pairingOptions()
	opt.listen = available.Addr().String()
	opt.viewerListen = occupied.Addr().String()
	if err := available.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := run(ctx, opt); err == nil || !strings.Contains(err.Error(), "listen for private viewer") {
		t.Fatalf("expected the occupied viewer listener to fail startup: %v", err)
	}
	primary, err := net.Listen("tcp4", opt.listen)
	if err != nil {
		t.Fatalf("failed startup retained the primary listener: %v", err)
	}
	_ = primary.Close()
}

type pairingLab struct {
	lab
	viewer *httptest.Server
}

func newPairingLab(t *testing.T) *pairingLab {
	t.Helper()
	primary := httptest.NewUnstartedServer(nil)
	secondary := httptest.NewUnstartedServer(nil)
	configOptions := pairingOptions()
	configOptions.listen = primary.Listener.Addr().String()
	configOptions.viewerListen = secondary.Listener.Addr().String()
	config, err := validatePairing(configOptions)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := startTestRelay()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.close)
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "index.html"), []byte("<!doctype html><title>Paired test</title>"), 0600); err != nil {
		t.Fatal(err)
	}
	origin := &url.URL{Scheme: "http", Host: primary.Listener.Addr().String()}
	app := newService(origin, pairedLoopback, web, relay)
	app.pairing = newPairingState(*config)
	primary.Config.Handler = app
	secondary.Config.Handler = http.HandlerFunc(app.servePrivateViewer)
	primary.Start()
	secondary.Start()
	ctx, cancel := context.WithCancel(context.Background())
	go app.maintain(ctx)
	t.Cleanup(func() {
		app.shutdown()
		primary.Close()
		secondary.Close()
		deadline, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		app.waitForSockets(deadline)
		cancel()
	})
	return &pairingLab{lab: lab{app: app, server: primary}, viewer: secondary}
}

func viewerHeaders(origin string) http.Header {
	h := make(http.Header)
	h.Set("Tailscale-User-Login", testViewerLogin)
	h.Set("X-Forwarded-For", testViewerIPv4)
	h.Set("X-Forwarded-Proto", "https")
	h.Set("X-Forwarded-Host", "lab-node.lab-tailnet.ts.net:8443")
	if origin != "" {
		h.Set("Origin", origin)
	}
	return h
}

func (h *pairingLab) viewerRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = h.app.pairing.config.origin.Host
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header = viewerHeaders(testViewerOrigin)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestPrivateViewerHTTPBoundaries(t *testing.T) {
	h := newPairingLab(t)
	for _, scenario := range []struct {
		name, method, path string
		mutate             func(*http.Request)
		want               int
	}{
		{name: "asset", method: "GET", path: "/", want: 200},
		{name: "forwarded IPv6", method: "GET", path: "/", want: 200, mutate: func(r *http.Request) { r.Header.Set("X-Forwarded-For", testViewerIPv6) }},
		{name: "capabilities", method: "GET", path: "/api/capabilities", want: 200},
		{name: "unknown route", method: "GET", path: "/api/unknown", want: 404},
		{name: "cannot create", method: "POST", path: "/api/sessions", want: 404},
		{name: "GET cannot claim", method: "GET", path: "/api/claim", want: 405},
		{name: "query credential denied", method: "POST", path: "/api/claim?code=0123456789", want: 400},
		{name: "nonlocal backend source", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.RemoteAddr = testViewerIPv4 + ":43210" }},
		{name: "wrong Host", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Host = h.viewer.Listener.Addr().String() }},
		{name: "wrong forwarded host", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "not-the-viewer.test") }},
		{name: "duplicate forwarded host", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Add("X-Forwarded-Host", r.Host) }},
		{name: "missing login", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Del("Tailscale-User-Login") }},
		{name: "wrong login", method: "GET", path: "/api/capabilities", want: 403, mutate: func(r *http.Request) { r.Header.Set("Tailscale-User-Login", "other@example.invalid") }},
		{name: "duplicate login", method: "POST", path: "/api/claim", want: 403, mutate: func(r *http.Request) { r.Header.Add("Tailscale-User-Login", testViewerLogin) }},
		{name: "funnel marker", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Set("Tailscale-Funnel-Request", "?1") }},
		{name: "missing device", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Del("X-Forwarded-For") }},
		{name: "wrong device", method: "GET", path: "/ws", want: 403, mutate: func(r *http.Request) { r.Header.Set("X-Forwarded-For", "100.100.100.90") }},
		{name: "duplicate forwarded-for", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Add("X-Forwarded-For", testViewerIPv4) }},
		{name: "forwarded-for chain", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Set("X-Forwarded-For", testViewerIPv4+", 127.0.0.1") }},
		{name: "missing proto", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Del("X-Forwarded-Proto") }},
		{name: "plaintext proto", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http") }},
		{name: "duplicate proto", method: "GET", path: "/", want: 403, mutate: func(r *http.Request) { r.Header.Add("X-Forwarded-Proto", "https") }},
		{name: "absolute target", method: "GET", path: testViewerOrigin + "/", want: 403},
		{name: "missing origin on claim", method: "POST", path: "/api/claim", want: 403, mutate: func(r *http.Request) { r.Header.Del("Origin") }},
		{name: "foreign origin on claim", method: "POST", path: "/api/claim", want: 403, mutate: func(r *http.Request) { r.Header.Set("Origin", "https://outside.invalid") }},
		{name: "duplicate origin on claim", method: "POST", path: "/api/claim", want: 403, mutate: func(r *http.Request) { r.Header.Add("Origin", testViewerOrigin) }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			req := h.viewerRequest(scenario.method, scenario.path, `{"code":"0123456789"}`)
			if scenario.mutate != nil {
				scenario.mutate(req)
			}
			w := httptest.NewRecorder()
			h.app.servePrivateViewer(w, req)
			if w.Code != scenario.want {
				t.Fatalf("status = %d, want %d", w.Code, scenario.want)
			}
			if w.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self' wss://lab-node.lab-tailnet.ts.net:8443;") ||
				strings.Contains(w.Body.String(), "0123456789") {
				t.Fatal("viewer response omitted the external policy or echoed the submitted code")
			}
		})
	}
}

func makeJSONRequest(t *testing.T, method, target, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func readLabResponse(t *testing.T, client *http.Client, req *http.Request, want int) []byte {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("%s returned %d, want %d", req.URL.Path, resp.StatusCode, want)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func (h *pairingLab) create(t *testing.T, body string, status int) []byte {
	t.Helper()
	req := makeJSONRequest(t, http.MethodPost, h.server.URL+"/api/sessions", body)
	req.Header.Set("Origin", h.server.URL)
	req.Header.Set("Content-Type", "application/json")
	return readLabResponse(t, h.server.Client(), req, status)
}

func (h *pairingLab) newInvite(t *testing.T) pairedInvitation {
	t.Helper()
	before := time.Now()
	body := h.create(t, `{"relay":true}`, http.StatusCreated)
	var result pairedInvitation
	keys, err := readObject(strings.NewReader(string(body)))
	if err != nil || len(keys) != 5 || json.Unmarshal(body, &result) != nil || !result.Relay ||
		result.ViewerOrigin != testViewerOrigin || len(result.ID) != tokenSize(16) || len(result.HostKey) != tokenSize(32) ||
		!validPairingCode(result.PairCode) {
		t.Fatal("invalid paired invitation response")
	}
	h.app.mu.Lock()
	current := h.app.sessions[result.ID]
	viewerIssued := current.seats[viewer].issued
	deadline := current.joinDeadline
	h.app.mu.Unlock()
	if viewerIssued || deadline.Before(before.Add(2*time.Minute)) || deadline.After(time.Now().Add(2*time.Minute)) {
		t.Fatal("paired session minted an early viewer grant or omitted the two-minute window")
	}
	return result
}

func (h *pairingLab) remoteRequest(t *testing.T, method, path, body string, status int) []byte {
	t.Helper()
	req := makeJSONRequest(t, method, h.viewer.URL+path, body)
	req.Header = viewerHeaders(testViewerOrigin)
	req.Host = h.app.pairing.config.origin.Host
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	return readLabResponse(t, h.viewer.Client(), req, status)
}

func (h *pairingLab) viewerSocket(t *testing.T, origin string, headers http.Header, status int) *websocket.Conn {
	t.Helper()
	if origin != "" {
		headers.Set("Origin", origin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, response, err := websocket.Dial(ctx, h.viewer.URL+"/ws", &websocket.DialOptions{
		HTTPHeader: headers, HTTPClient: h.viewer.Client(), Host: h.app.pairing.config.origin.Host,
	})
	if conn != nil {
		t.Cleanup(func() { _ = conn.CloseNow() })
	}
	if response == nil || response.StatusCode != status || (status == 101) != (conn != nil && err == nil) {
		t.Fatalf("viewer WebSocket did not return expected status %d", status)
	}
	if response.Body != nil {
		_ = response.Body.Close()
	}
	return conn
}

func TestPairedWebSocketLifecycle(t *testing.T) {
	h := newPairingLab(t)
	localCaps := makeJSONRequest(t, http.MethodGet, h.server.URL+"/api/capabilities", "")
	if data := readLabResponse(t, h.server.Client(), localCaps, 200); strings.TrimSpace(string(data)) !=
		`{"relay":true,"pairing":"operator","viewerOrigin":"`+testViewerOrigin+`"}` {
		t.Fatal("unexpected operator capabilities")
	}
	if data := h.remoteRequest(t, http.MethodGet, "/api/capabilities", "", 200); strings.TrimSpace(string(data)) != `{"relay":true,"pairing":"viewer"}` {
		t.Fatal("unexpected private viewer capabilities")
	}
	h.create(t, `{}`, 400)
	h.create(t, `{"relay":false}`, 400)
	blocked := makeJSONRequest(t, http.MethodPost, h.server.URL+"/api/claim", `{"code":"0123456789"}`)
	blocked.Header.Set("Content-Type", "application/json")
	blocked.Header.Set("Origin", h.server.URL)
	readLabResponse(t, h.server.Client(), blocked, 404)
	for _, proxyHeader := range []string{"Forwarded", "X-Forwarded-For", "Tailscale-User-Login", "Tailscale_User_Login"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		headers := http.Header{"Origin": {nativeOrigin}}
		headers.Set(proxyHeader, "synthetic")
		conn, response, err := websocket.Dial(ctx, h.server.URL+"/ws", &websocket.DialOptions{HTTPHeader: headers})
		cancel()
		if conn != nil {
			_ = conn.CloseNow()
		}
		if response == nil || response.StatusCode != 403 || err == nil {
			t.Fatalf("operator WebSocket accepted proxy header %s", proxyHeader)
		}
		if response.Body != nil {
			_ = response.Body.Close()
		}
	}
	h.viewerSocket(t, nativeOrigin, viewerHeaders(""), 403)
	h.viewerSocket(t, testViewerOrigin, http.Header{}, 403)
	invite := h.newInvite(t)
	early := h.viewerSocket(t, testViewerOrigin, viewerHeaders(""), 101)
	send(t, early, joinData(invite.ID, "viewer", randomToken(32)))
	receive(t, early, "error")
	expectClose(t, early)
	body := h.remoteRequest(t, http.MethodPost, "/api/claim", `{"code":"`+invite.PairCode+`"}`, 200)
	var claim viewerClaim
	keys, err := readObject(strings.NewReader(string(body)))
	if err != nil || len(keys) != 2 || json.Unmarshal(body, &claim) != nil || claim.ID != invite.ID ||
		len(claim.ViewerKey) != tokenSize(32) || claim.ViewerKey == invite.HostKey {
		t.Fatal("claim did not return precisely one viewer key and session ID")
	}
	h.remoteRequest(t, http.MethodPost, "/api/claim", `{"code":"`+invite.PairCode+`"}`, 404)
	wrongViewer := h.connect(t, h.server.URL)
	send(t, wrongViewer, joinData(invite.ID, "viewer", claim.ViewerKey))
	receive(t, wrongViewer, "error")
	expectClose(t, wrongViewer)
	wrongHost := h.viewerSocket(t, testViewerOrigin, viewerHeaders(""), 101)
	send(t, wrongHost, joinData(invite.ID, "host", invite.HostKey))
	receive(t, wrongHost, "error")
	expectClose(t, wrongHost)
	hostSocket := h.connect(t, nativeOrigin)
	viewerSocket := h.viewerSocket(t, testViewerOrigin, viewerHeaders(""), 101)
	send(t, hostSocket, joinData(invite.ID, "host", invite.HostKey))
	send(t, viewerSocket, joinData(invite.ID, "viewer", claim.ViewerKey))
	var joinedICE []iceServer
	for _, socket := range []*websocket.Conn{hostSocket, viewerSocket} {
		joined := receive(t, socket, "joined")
		if !joined.Relay || len(joined.ICEServers) != 1 || len(joined.ICEServers[0].URLs) != 1 ||
			!strings.HasPrefix(joined.ICEServers[0].URLs[0], "turn:127.0.0.1:") || joined.ID != invite.ID {
			t.Fatal("authenticated join did not provide the expected synthetic relay")
		}
		if joinedICE != nil && (joinedICE[0].Username != joined.ICEServers[0].Username ||
			joinedICE[0].Credential != joined.ICEServers[0].Credential) {
			t.Fatal("role joins disagreed on the session's synthetic relay grant")
		}
		joinedICE = joined.ICEServers
		receive(t, socket, "ready")
	}
	h.startOffer(t, hostSocket, viewerSocket)
	send(t, hostSocket, map[string]string{"type": "answer", "sdp": sdp("cd")})
	receive(t, viewerSocket, "answer")
	receive(t, viewerSocket, "lease")
	receive(t, hostSocket, "lease")
	send(t, viewerSocket, map[string]string{"type": "stop"})
	receive(t, hostSocket, "stop")
	receive(t, viewerSocket, "stop")
	send(t, hostSocket, map[string]string{"type": "stopped"})
	verifyEnded(t, hostSocket, true, "viewer_stopped")
	verifyEnded(t, viewerSocket, true, "viewer_stopped")
}

func TestPairingCodeValidationAndRate(t *testing.T) {
	h := newPairingLab(t)
	const code = "0123456789"
	req := h.viewerRequest(http.MethodPost, "/api/claim", `{"code":"`+code+`"}`)
	req.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	h.app.servePrivateViewer(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatal("claim accepted a non-JSON content type")
	}
	for i, invalid := range []string{
		`{"code":1234567890}`, `{"code":"012345678"}`, `{"code":" 0123456789"}`,
		`{"code":"0123456789","role":"host"}`, `{"code":"0123456789","code":"0123456789"}`,
		`{"code":"0123456789"}`,
	} {
		status := 400
		if i == 5 {
			status = 404
		}
		h.remoteRequest(t, http.MethodPost, "/api/claim", invalid, status)
	}
	w = httptest.NewRecorder()
	h.app.servePrivateViewer(w, h.viewerRequest(http.MethodPost, "/api/claim", `{"code":"`+code+`"}`))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatal("seventh claim attempt did not hit the shared quota")
	}
}

func TestPairingClaimRaceExpiryAndRevocation(t *testing.T) {
	h := newPairingLab(t)
	invite := h.newInvite(t)
	expired := h.newInvite(t)
	revoked := h.newInvite(t)
	if invite.PairCode == expired.PairCode || invite.PairCode == revoked.PairCode || expired.PairCode == revoked.PairCode {
		t.Fatal("concurrent session pair codes were not unique")
	}
	const leadingZeroCode = "0123456789"
	// Set a known leading-zero code in the fixture to exercise the full HTTP decode and claim.
	h.app.mu.Lock()
	current := h.app.sessions[invite.ID]
	delete(h.app.pairing.codes, current.pairCodeHash)
	current.pairCodeHash = sha256.Sum256([]byte(leadingZeroCode))
	h.app.pairing.codes[current.pairCodeHash] = pairingCode{sessionID: current.id, expires: current.joinDeadline}
	h.app.sessions[expired.ID].joinDeadline = time.Now().Add(-time.Second)
	h.app.mu.Unlock()

	start := make(chan struct{})
	results := make(chan int, 2)
	for range 2 {
		go func() {
			<-start
			w := httptest.NewRecorder()
			h.app.servePrivateViewer(w, h.viewerRequest(http.MethodPost, "/api/claim", `{"code":"`+leadingZeroCode+`"}`))
			results <- w.Code
		}()
	}
	close(start)
	first, second := <-results, <-results
	if !((first == 200 && second == 404) || (first == 404 && second == 200)) {
		t.Fatalf("racing claims got %d/%d, want one success and one unavailable", first, second)
	}
	h.remoteRequest(t, http.MethodPost, "/api/claim", `{"code":"`+expired.PairCode+`"}`, 404)
	hostSocket := h.connect(t, nativeOrigin)
	send(t, hostSocket, joinData(revoked.ID, "host", revoked.HostKey))
	receive(t, hostSocket, "joined")
	send(t, hostSocket, map[string]string{"type": "stop"})
	receive(t, hostSocket, "stop")
	h.remoteRequest(t, http.MethodPost, "/api/claim", `{"code":"`+revoked.PairCode+`"}`, 404)
	send(t, hostSocket, map[string]string{"type": "stopped"})
	verifyEnded(t, hostSocket, true, "host_stopped")
}
