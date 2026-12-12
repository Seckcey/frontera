package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/coder/websocket"
)

const pilotHostTestOrigin = "https://gateway.synthetic-pilot-test.ts.net:9443"

func pilotHostTestOptions() options {
	return options{pilot: pilotOptions{
		enabled: true, relay: pilotPrivateTURN, secretFile: "secret", scope: testPilotScope,
		adminListen: "127.0.0.1:4080", signalListen: "127.0.0.1:4081", viewerOrigin: "https://staff.pilot.invalid:8443",
		employeeSignalListen: "127.0.0.1:4082", employeeOrigin: "https://employee.pilot.invalid",
		hostSignalListen: "127.0.0.1:4083", hostOrigin: pilotHostTestOrigin,
		relayIP: "100.64.10.1", hostIP: "100.64.10.2", viewerIP: "100.64.10.3",
	}}
}

func TestPilotHostConfiguration(t *testing.T) {
	for _, origin := range []string{pilotHostTestOrigin, "https://g.synthetic-pilot-test.ts.net", "https://g.t.ts.net:65535"} {
		opt := pilotHostTestOptions()
		opt.pilot.hostOrigin = origin
		config, err := validatePilot(opt)
		if err != nil || config.hostOrigin == nil || config.hostOrigin.String() != origin ||
			config.hostSignalListen != opt.pilot.hostSignalListen {
			t.Fatal("the exact native Tailnet origin and loopback listener must be accepted")
		}
	}
	for _, tc := range []struct{ name, listen, origin string }{
		{"missing listener", "", pilotHostTestOrigin},
		{"missing origin", "127.0.0.1:4083", ""},
		{"IPv6", "[::1]:4083", pilotHostTestOrigin},
		{"wildcard", "0.0.0.0:4083", pilotHostTestOrigin},
		{"other loopback", "127.0.0.2:4083", pilotHostTestOrigin},
		{"dynamic port", "127.0.0.1:0", pilotHostTestOrigin},
		{"padded port", "127.0.0.1:04083", pilotHostTestOrigin},
		{"admin collision", "127.0.0.1:4080", pilotHostTestOrigin},
		{"staff collision", "127.0.0.1:4081", pilotHostTestOrigin},
		{"employee collision", "127.0.0.1:4082", pilotHostTestOrigin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := pilotHostTestOptions()
			opt.pilot.hostSignalListen, opt.pilot.hostOrigin = tc.listen, tc.origin
			if _, err := validatePilot(opt); err == nil {
				t.Fatal("invalid host listener binding was accepted")
			}
		})
	}

	for _, origin := range []string{
		"http://g.t.ts.net", "https://g.t.ts.net:443", "https://g.t.ts.net:0", "https://g.t.ts.net:09443",
		"https://g.t.ts.net:65536", "https://g.t.ts.net:", "https://g.t.ts.net/", "https://g.t.ts.net?",
		"https://g.t.ts.net#fragment", "https://user@g.t.ts.net", "https://G.t.ts.net", "https://g.t.ts.net.",
		"https://g.t.extra.ts.net", "https://g.ts.net", "https://-g.t.ts.net", "https://" + strings.Repeat("g", 64) + ".t.ts.net",
		"https://gateway.pilot.invalid", "https://100.64.10.1", nativeOrigin,
	} {
		t.Run(origin, func(t *testing.T) {
			opt := pilotHostTestOptions()
			opt.pilot.hostOrigin = origin
			if _, err := validatePilot(opt); err == nil {
				t.Fatal("origin outside the Windows pin contract was accepted")
			}
		})
	}
	for _, employee := range []bool{false, true} {
		opt := pilotHostTestOptions()
		if employee {
			opt.pilot.employeeOrigin = opt.pilot.hostOrigin
		} else {
			opt.pilot.viewerOrigin = opt.pilot.hostOrigin
		}
		if _, err := validatePilot(opt); err == nil {
			t.Fatal("the dedicated host origin matched a browser origin")
		}
	}
	opt := pilotHostTestOptions()
	opt.pilot.enabled = false
	if err := run(t.Context(), opt); err == nil || err.Error() != "pilot settings require -pilot" {
		t.Fatal("host options must require pilot mode")
	}
	for _, mode := range []string{"", pilotDirect, pilotLoopbackTURN} {
		opt := pilotHostTestOptions()
		opt.pilot.relay = mode
		opt.pilot.viewerOrigin = "http://" + opt.pilot.signalListen
		opt.pilot.employeeOrigin = "http://" + opt.pilot.employeeSignalListen
		opt.pilot.relayIP, opt.pilot.hostIP, opt.pilot.viewerIP = "", "", ""
		if _, err := validatePilot(opt); err == nil {
			t.Fatal("a dedicated host listener was accepted without private relay mode")
		}
		opt.pilot.hostSignalListen, opt.pilot.hostOrigin = "", ""
		if config, err := validatePilot(opt); err != nil || config.hostOrigin != nil || config.hostSignalListen != "" {
			t.Fatal("legacy configuration changed without the dedicated host options")
		}
	}
	opt = pilotHostTestOptions()
	opt.pilot.employeeSignalListen, opt.pilot.employeeOrigin = "", ""
	if config, err := validatePilot(opt); err != nil || config.hostOrigin == nil || config.employeeOrigin != nil {
		t.Fatal("staff-only private pilots must be able to use the dedicated host")
	}
	opt.pilot.hostSignalListen, opt.pilot.hostOrigin = "", ""
	if config, err := validatePilot(opt); err != nil || config.hostOrigin != nil || config.hostSignalListen != "" {
		t.Fatal("private pilots without host options must continue using combined staff signaling")
	}
	for _, name := range []string{"pilot-host-signal-listen", "pilot-host-origin"} {
		flags := flag.NewFlagSet("pilot", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		opt.pilot.addFlags(flags)
		if flags.Parse([]string{"-" + name + "="}) == nil {
			t.Fatal("an explicitly empty host flag silently fell back to the combined listener")
		}
	}
}

func reservePilotHostTestListeners(t *testing.T) (pilotConfig, []net.Listener) {
	t.Helper()
	opt := pilotHostTestOptions()
	var reserved []net.Listener
	for _, address := range []*string{&opt.pilot.adminListen, &opt.pilot.signalListen, &opt.pilot.employeeSignalListen, &opt.pilot.hostSignalListen} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal("could not reserve a loopback test listener")
		}
		t.Cleanup(func() { _ = listener.Close() })
		*address = listener.Addr().String()
		reserved = append(reserved, listener)
	}
	config, err := validatePilot(opt)
	if err != nil {
		t.Fatal(err)
	}
	return config, reserved
}

func TestPilotHostListenerRollback(t *testing.T) {
	config, reserved := reservePilotHostTestListeners(t)
	for _, listener := range reserved[:3] {
		_ = listener.Close()
	}
	listeners, err := bindPilotListeners(config)
	for _, listener := range listeners {
		_ = listener.Close()
	}
	if len(listeners) != 0 || err == nil || err.Error() != "cannot bind pilot host signaling listener" {
		t.Fatal("an occupied host port did not abort the entire listener group")
	}
	_ = reserved[3].Close()
	listeners, err = bindPilotListeners(config)
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	if err != nil || len(listeners) != len(reserved) {
		t.Fatal("listener rollback did not release the preceding sockets")
	}
	for i := range listeners {
		if listeners[i].Addr().String() != reserved[i].Addr().String() {
			t.Fatal("pilot listeners do not match the configured service order")
		}
	}
}

func TestPilotDedicatedHostRequestBoundary(t *testing.T) {
	config, err := validatePilot(pilotHostTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	app := newService(config.viewerOrigin, turnLoopback, "", nil)
	handler := pilotHostSignalHandler(app, config.hostOrigin)
	for _, tc := range []struct {
		name   string
		target string
		change func(*http.Request)
		want   int
	}{
		{name: "staff origin", change: func(r *http.Request) { r.Header.Set("Origin", config.viewerOrigin.String()) }, want: 403},
		{name: "employee origin", change: func(r *http.Request) { r.Header.Set("Origin", config.employeeOrigin.String()) }, want: 403},
		{name: "missing origin", change: func(r *http.Request) { r.Header.Del("Origin") }, want: 403},
		{name: "duplicated native origin", change: func(r *http.Request) { r.Header.Add("Origin", nativeOrigin) }, want: 403},
		{name: "case changed host", change: func(r *http.Request) { r.Host = strings.ToUpper(r.Host) }, want: 403},
		{name: "omitted external port", change: func(r *http.Request) { r.Host = config.hostOrigin.Hostname() }, want: 403},
		{name: "loopback host", change: func(r *http.Request) { r.Host = config.hostSignalListen }, want: 403},
		{name: "other loopback peer", change: func(r *http.Request) { r.RemoteAddr = "127.0.0.2:9000" }, want: 403},
		{name: "mapped loopback peer", change: func(r *http.Request) { r.RemoteAddr = "[::ffff:127.0.0.1]:9000" }, want: 403},
		{name: "direct TLS", change: func(r *http.Request) { r.TLS = &tls.ConnectionState{} }, want: 403},
		{name: "absolute target", target: pilotHostTestOrigin + "/ws", change: func(r *http.Request) { r.TLS = nil }, want: 403},
		{name: "escaped target", target: "/%77s", want: 403},
		{name: "empty query", target: "/ws?", want: 400},
		{name: "query", target: "/ws?test=1", want: 400},
		{name: "dot segment", target: "/./ws", want: 404},
		{name: "repeated separator", target: "//ws", want: 404},
		{name: "alternate path", target: "/ws/", want: 404},
		{name: "post", change: func(r *http.Request) { r.Method = http.MethodPost }, want: 404},
		{name: "head", change: func(r *http.Request) { r.Method = http.MethodHead }, want: 404},
		{name: "ready", target: "/ready", want: 404},
		{name: "viewer bootstrap", target: "/frontera/managed.js", want: 404},
		{name: "viewer asset", target: "/frontera/managed-relay.js", want: 404},
		{name: "admin API", target: "/v1/milepost", want: 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.target
			if target == "" {
				target = "/ws"
			}
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Host, req.RemoteAddr = config.hostOrigin.Host, "127.0.0.1:9000"
			req.Header.Set("Origin", nativeOrigin)
			if tc.change != nil {
				tc.change(req)
			}
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, req)
			if reply.Code != tc.want {
				t.Fatalf("got HTTP %d, want %d", reply.Code, tc.want)
			}
		})
	}
	for _, header := range []string{"Forwarded", "Via", "X-Forwarded-For", "X_Forwarded_Proto", "X-Real-IP", "Tailscale-User-Login"} {
		req := httptest.NewRequest(http.MethodGet, "/ws", nil)
		req.Host, req.RemoteAddr = config.hostOrigin.Host, "127.0.0.1:9000"
		req.Header.Set("Origin", nativeOrigin)
		req.Header.Set(header, "synthetic")
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, req)
		if reply.Code != http.StatusForbidden {
			t.Fatalf("the host handler accepted the %s forwarding header", header)
		}
	}
}

func signPilotHostAssignedChallenge(t *testing.T, device *managedTestLab, authority string) string {
	t.Helper()
	reply := device.call(t, "wfh_poll", nil)
	challenge, _ := reply["challenge"].(string)
	raw, err := hex.DecodeString(challenge)
	const domain = "frontera-employee-device-proof-v1\x00"
	if err != nil || len(raw) != len(domain)+145 || string(raw[:len(domain)]) != domain ||
		reply["state"] != "challenge" || reply["authority"] != authority {
		t.Fatal("could not obtain a challenge scoped to the synthetic employee")
	}
	digest := sha256.Sum256(raw)
	r, s, err := ecdsa.Sign(rand.Reader, device.deviceKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return hex.EncodeToString(signature[:])
}

func TestPilotDedicatedHostSharesOnlyTheEnrolledHostRole(t *testing.T) {
	config, listeners := reservePilotHostTestListeners(t)
	app := newService(config.viewerOrigin, turnLoopback, "", nil)
	transport := managedMediaTransport{app: app, identity: managedIdentity{
		technician: "Test technician", business: "Example client", device: "Front desk",
	}}
	adapter, err := managed.NewMilepostMediaHandlerWithAssignments(managedTestSecret, transport, config.scope)
	if err != nil {
		t.Fatal(err)
	}
	const admin, staff, employee, dedicatedHost = 0, 1, 2, 3
	var sites []*httptest.Server
	servers := pilotHTTPServers(config, app, adapter, nil, nil)
	if len(servers) != len(listeners) {
		t.Fatal("pilot server and listener groups differ")
	}
	for i, server := range servers {
		site := &httptest.Server{Config: server, Listener: listeners[i]}
		site.Start()
		t.Cleanup(site.Close)
		site.Client().Timeout = 5 * time.Second
		site.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		sites = append(sites, site)
	}
	t.Cleanup(func() {
		app.shutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		app.waitForSockets(ctx)
	})
	device := newManagedDeviceFixture(t, &lab{app: app, server: sites[admin]})

	dial := func(site int, host, origin string, want int) *websocket.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		conn, reply, err := websocket.Dial(ctx, sites[site].URL+"/ws", &websocket.DialOptions{
			Host: host, HTTPClient: sites[site].Client(), HTTPHeader: http.Header{"Origin": {origin}},
		})
		if conn != nil {
			t.Cleanup(func() { _ = conn.CloseNow() })
		}
		if reply == nil {
			t.Fatalf("could not reach the loopback signaling listener: %v", err)
		}
		if reply.Body != nil {
			_ = reply.Body.Close()
		}
		if reply.StatusCode != want || (conn != nil) != (want == http.StatusSwitchingProtocols) {
			t.Fatalf("got HTTP %d, want %d", reply.StatusCode, want)
		}
		return conn
	}
	dial(staff, config.viewerOrigin.Host, nativeOrigin, http.StatusForbidden)
	dial(employee, config.employeeOrigin.Host, nativeOrigin, http.StatusForbidden)
	dial(dedicatedHost, config.hostOrigin.Host, config.viewerOrigin.String(), http.StatusForbidden)
	dial(dedicatedHost, config.hostOrigin.Host, config.employeeOrigin.String(), http.StatusForbidden)
	dial(dedicatedHost, config.hostSignalListen, nativeOrigin, http.StatusForbidden)

	rejectJoin := func(conn *websocket.Conn, id, role, key string) {
		t.Helper()
		send(t, conn, joinData(id, role, key))
		receive(t, conn, "error")
		expectClose(t, conn)
	}
	checkSession := func(id, hostKey, viewerKey string, assigned bool, stop func() <-chan managedStopResult) {
		t.Helper()
		viewerSite, otherSite := staff, employee
		viewerOrigin, otherOrigin := config.viewerOrigin, config.employeeOrigin
		identity := transport.identity
		if assigned {
			viewerSite, otherSite = otherSite, viewerSite
			viewerOrigin, otherOrigin = otherOrigin, viewerOrigin
			identity = managedIdentity{technician: "Employee", business: "Work from home", device: "Assigned computer"}
		}
		openHost := func() *websocket.Conn {
			return dial(dedicatedHost, config.hostOrigin.Host, nativeOrigin, http.StatusSwitchingProtocols)
		}
		openViewer := func() *websocket.Conn {
			return dial(viewerSite, viewerOrigin.Host, viewerOrigin.String(), http.StatusSwitchingProtocols)
		}
		rejectJoin(openHost(), id, "viewer", viewerKey)
		rejectJoin(openViewer(), id, "host", hostKey)
		rejectJoin(dial(otherSite, otherOrigin.Host, otherOrigin.String(), http.StatusSwitchingProtocols), id, "viewer", viewerKey)

		host, viewer := openHost(), openViewer()
		send(t, host, joinData(id, "host", hostKey))
		send(t, viewer, joinData(id, "viewer", viewerKey))
		for role, peer := range map[string]*websocket.Conn{"host": host, "viewer": viewer} {
			joined := receive(t, peer, "joined")
			if joined.ID != id || joined.Role != role || joined.Technician != identity.technician ||
				joined.Business != identity.business || joined.Device != identity.device {
				t.Fatal("split signaling did not preserve the managed audience and role")
			}
			receive(t, peer, "ready")
		}
		send(t, viewer, map[string]string{"type": "offer", "sdp": sdp("ab")})
		receive(t, host, "offer")
		send(t, host, map[string]string{"type": "answer", "sdp": sdp("cd")})
		receive(t, viewer, "answer")
		for _, peer := range []*websocket.Conn{host, viewer} {
			if lease := receive(t, peer, "lease"); lease.ID != id || lease.Seq != 1 || lease.TTLMillis <= 0 {
				t.Fatal("the enrolled session did not receive its initial bound lease")
			}
		}
		stopped := stop()
		confirmPilotStop(t, host, viewer)
		wantManagedStop(t, stopped, "stop_confirmed")
		rejectJoin(openHost(), id, "host", hostKey)
	}

	attempt, signature := device.connectAndSign(t)
	id, hostKey := managedKeyResponse(t, device.call(t, "prove_media", map[string]any{"signature": signature}), "host_key")
	staffScope := map[string]any{"attempt": attempt}
	_, viewerKey := managedKeyResponse(t, device.call(t, "viewer", staffScope), "viewer_key")
	checkSession(id, hostKey, viewerKey, false, func() <-chan managedStopResult {
		return device.stopAsync(t, staffScope)
	})

	authority := strings.Repeat("b5", sha256.Size)
	assignedScope := map[string]any{"authority": authority, "expires_at": time.Now().Add(time.Minute).Unix()}
	device.wantState(t, "wfh_poll", "registered", nil)
	pending := device.call(t, "wfh_connect", assignedScope)
	attempt, ok := pending["attempt"].(string)
	if !ok || pending["state"] != "pending" {
		t.Fatal("could not register a synthetic employee attempt")
	}
	assignedScope["attempt"] = attempt
	signature = signPilotHostAssignedChallenge(t, device, authority)
	id, hostKey = managedKeyResponse(t, device.call(t, "wfh_prove_media", map[string]any{
		"authority": authority, "signature": signature,
	}), "host_key")
	_, viewerKey = managedKeyResponse(t, device.call(t, "wfh_viewer", assignedScope), "viewer_key")
	checkSession(id, hostKey, viewerKey, true, func() <-chan managedStopResult {
		req, err := device.request(t.Context(), "wfh_stop", assignedScope)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan managedStopResult, 1)
		go func() {
			reply, err := device.sendRequest(req)
			done <- managedStopResult{reply: reply, err: err}
		}()
		return done
	})
}

func TestPilotDedicatedHostThroughTerminatedTLS(t *testing.T) {
	config, err := validatePilot(pilotHostTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	app := newService(config.viewerOrigin, turnLoopback, "", nil)
	backend := httptest.NewServer(pilotHostSignalHandler(app, config.hostOrigin))
	t.Cleanup(backend.Close)

	// Reuse httptest's isolated client trust. The TLS listener copies plaintext
	// bytes to the backend without setting or rewriting any HTTP fields.
	trustSource := httptest.NewTLSServer(http.NotFoundHandler())
	tlsConfig, client := trustSource.TLS.Clone(), trustSource.Client()
	trustSource.Close()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		for range 2 {
			inbound, err := listener.Accept()
			if err != nil {
				return
			}
			outbound, err := net.DialTimeout("tcp4", backend.Listener.Addr().String(), time.Second)
			if err != nil {
				_ = inbound.Close()
				return
			}
			deadline := time.Now().Add(5 * time.Second)
			_ = inbound.SetDeadline(deadline)
			_ = outbound.SetDeadline(deadline)
			copied := make(chan struct{})
			go func() {
				_, _ = io.Copy(outbound, inbound)
				_ = outbound.Close()
				close(copied)
			}()
			_, _ = io.Copy(inbound, outbound)
			_ = inbound.Close()
			_ = outbound.Close()
			<-copied
		}
	}()
	t.Cleanup(func() {
		client.CloseIdleConnections()
		_ = listener.Close()
		select {
		case <-forwarded:
		case <-time.After(6 * time.Second):
			t.Error("the loopback TLS forwarder did not stop")
		}
	})

	dial := func(host string) (*websocket.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		return websocket.Dial(ctx, "wss://"+listener.Addr().String()+"/ws", &websocket.DialOptions{
			Host: host, HTTPClient: client, HTTPHeader: http.Header{"Origin": {nativeOrigin}},
		})
	}
	conn, response, err := dial(config.hostOrigin.Host)
	if err != nil || response == nil || response.StatusCode != http.StatusSwitchingProtocols || conn == nil {
		t.Fatalf("verified TLS did not forward the managed host upgrade: %v", err)
	}
	defer conn.CloseNow()
	send(t, conn, joinData("c3ludGhldGljLWpvaW4xMQ", "viewer", strings.Repeat("A", 42)+"E"))
	receive(t, conn, "error")
	expectClose(t, conn)

	denied, response, err := dial("wrong.synthetic-pilot-test.ts.net:9443")
	if denied != nil {
		_ = denied.CloseNow()
	}
	if response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
	if err == nil || denied != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("verified TLS allowed the wrong Host through the plaintext listener")
	}
}
