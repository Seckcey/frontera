package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/coder/websocket"
)

const testPilotScope = `{"tenant_id":11,"client_id":21,"agent_id":31,"staff_user_id":42}`

func TestPilotConfiguration(t *testing.T) {
	base := options{pilot: pilotOptions{
		enabled: true, adminListen: "127.0.0.1:4040", signalListen: "127.0.0.1:4041",
		secretFile: "secret", scope: testPilotScope, viewerOrigin: "http://127.0.0.1:4041",
	}}
	if cfg, err := validatePilot(base); err != nil || cfg.relay != pilotDirect || cfg.scope.StaffID != 42 || cfg.scope.Destination.AgentID != 31 {
		t.Fatal("valid direct loopback pilot was rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*options)
	}{
		{"same listeners", func(o *options) { o.pilot.signalListen = o.pilot.adminListen }},
		{"wildcard", func(o *options) { o.pilot.adminListen = "0.0.0.0:4040" }},
		{"alternate loopback", func(o *options) { o.pilot.adminListen = "127.0.0.2:4040" }},
		{"mapped loopback", func(o *options) { o.pilot.adminListen = "[::ffff:127.0.0.1]:4040" }},
		{"named listener", func(o *options) { o.pilot.signalListen = "localhost:4041" }},
		{"zero port", func(o *options) { o.pilot.signalListen = "127.0.0.1:0" }},
		{"noncanonical port", func(o *options) { o.pilot.signalListen = "127.0.0.1:04041" }},
		{"missing secret", func(o *options) { o.pilot.secretFile = "" }},
		{"unknown relay", func(o *options) { o.pilot.relay = "*" }},
		{"nonloopback direct", func(o *options) { o.pilot.viewerOrigin = "https://pilot.example.test" }},
		{"operator origin", func(o *options) { o.pilot.viewerOrigin = nativeOrigin }},
		{"viewer origin path", func(o *options) { o.pilot.viewerOrigin += "/" }},
		{"attended flags", func(o *options) { o.viewerListen = "127.0.0.1:4049" }},
		{"attended viewer env", func(o *options) { o.viewerLogin = "test-user" }},
		{"unused relay IP", func(o *options) { o.pilot.relayIP = "100.64.10.1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := base
			tc.mutate(&invalid)
			if _, err := validatePilot(invalid); err == nil {
				t.Fatal("invalid pilot configuration was accepted")
			}
		})
	}
	for _, raw := range []string{
		``, `null`, `{"tenant_id":11,"client_id":21,"agent_id":31,"user_id":42}`,
		`{"tenant_id":11,"client_id":21,"agent_id":31,"staff_user_id":42,"staff_user_id":43}`,
		`{"tenant_id":11,"client_id":21,"agent_id":31,"staff_user_id":0}`,
		`{"tenant_id":11,"client_id":21,"agent_id":31,"staff_user_id":"42"}`,
		`{"tenant_id":11,"client_id":21,"agent_id":31,"staff_user_id":4.2e1}`,
	} {
		if _, err := parsePilotScope(raw); err == nil {
			t.Fatal("invalid pilot scope was accepted")
		}
	}

	base.pilot.relay = pilotLoopbackTURN
	if cfg, err := validatePilot(base); err != nil || cfg.relay != pilotLoopbackTURN {
		t.Fatal("valid loopback test TURN pilot was rejected")
	}
	base.pilot.viewerOrigin = "https://pilot.example.test:8443"
	if _, err := validatePilot(base); err == nil {
		t.Fatal("loopback test TURN was accepted for a non-loopback viewer")
	}
	base.pilot.relay = pilotPrivateTURN
	base.pilot.relayIP, base.pilot.hostIP, base.pilot.viewerIP = "100.64.10.1", "100.64.10.2", "100.64.10.3"
	if cfg, err := validatePilot(base); err != nil || cfg.relay != pilotPrivateTURN || cfg.viewerOrigin.String() != base.pilot.viewerOrigin {
		t.Fatal("valid private pilot was rejected")
	}
	for _, origin := range []string{
		"http://pilot.example.test", "https://pilot..example.test", "https://*.example.test", "https://pilot.example.test/path",
		"https://user@pilot.example.test", "https://Pilot.example.test", "https://pilot.example.test:0443", "https://127.0.0.1",
		"https://pilot.example.test:443", "https://pilot.example.test?token=synthetic", nativeOrigin,
	} {
		invalid := base
		invalid.pilot.viewerOrigin = origin
		if _, err := validatePilot(invalid); err == nil {
			t.Fatal("invalid private pilot origin was accepted")
		}
	}
	base.pilot.viewerIP = base.pilot.hostIP
	if _, err := validatePilot(base); err == nil {
		t.Fatal("private pilot accepted the same host and viewer IP")
	}
}

func TestPilotAssetsExcludeSecretFilesAndAliases(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "private-token")
	if err := os.WriteFile(path, []byte(managedTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := pilotSecret{value: managedTestSecret, info: info}
	for _, mode := range []string{pilotDirect, pilotLoopbackTURN} {
		t.Run(mode, func(t *testing.T) {
			for _, kind := range []string{"safe", "copy", "hard link", "symbolic link"} {
				t.Run(kind, func(t *testing.T) {
					web := t.TempDir()
					viewer := "managed.js"
					if mode != pilotDirect {
						viewer = "managed-relay.js"
					}
					asset := filepath.Join(web, viewer)
					if err := os.WriteFile(filepath.Join(web, "managed.css"), []byte("body{}"), 0600); err != nil {
						t.Fatal(err)
					}
					var setupErr error
					switch kind {
					case "safe":
						setupErr = os.WriteFile(asset, []byte("export {};"), 0600)
					case "copy":
						setupErr = os.WriteFile(asset, []byte("const internal = '"+managedTestSecret+"';"), 0600)
					case "hard link":
						if err := os.Link(path, asset); err != nil {
							t.Skip("hard links are unavailable")
						}
					case "symbolic link":
						if err := os.Symlink(path, asset); err != nil {
							t.Skip("symbolic links are unavailable")
						}
					}
					if setupErr != nil {
						t.Fatal(setupErr)
					}
					const address = "127.0.0.1:4041"
					config := pilotConfig{signalListen: address, viewerOrigin: &url.URL{Scheme: "http", Host: address}, relay: mode}
					assets, err := readPilotAssets(web, secret, config)
					if kind == "safe" {
						if err != nil || string(assets["/frontera/"+viewer]) != "export {};" {
							t.Fatal("pilot did not snapshot its selected viewer asset")
						}
					} else if err == nil || assets != nil {
						t.Fatal("pilot exposed a secret asset or alias")
					}
				})
			}
		})
	}
}

func TestPilotViewerAssetsMatchConfiguredMode(t *testing.T) {
	const address = "127.0.0.1:4041"
	local := &url.URL{Scheme: "http", Host: address}
	private := &url.URL{Scheme: "https", Host: "pilot.example.test:8443"}
	web := t.TempDir()
	for name, body := range map[string]string{"managed.js": "direct bundle", "managed-relay.js": "relay bundle", "managed.css": "body{}"} {
		if err := os.WriteFile(filepath.Join(web, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	secret := pilotSecret{value: managedTestSecret}
	for _, tc := range []struct {
		name   string
		mode   string
		origin *url.URL
		ip     string
	}{
		{name: "direct local", mode: pilotDirect, origin: local},
		{name: "loopback relay", mode: pilotLoopbackTURN, origin: local, ip: "127.0.0.1"},
		{name: "private relay", mode: pilotPrivateTURN, origin: private, ip: "100.64.10.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relayIP, _ := netip.ParseAddr(tc.ip)
			config := pilotConfig{signalListen: address, viewerOrigin: tc.origin, relay: tc.mode, relayIP: relayIP}
			assets, err := readPilotAssets(web, secret, config)
			if err != nil {
				t.Fatal(err)
			}
			app := newService(tc.origin, turnLoopback, "", nil)
			handler := pilotSignalHandler(app, tc.origin, assets)
			get := func(path string, expected int) *httptest.ResponseRecorder {
				t.Helper()
				request := httptest.NewRequest(http.MethodGet, path, nil)
				request.Host, request.RemoteAddr = tc.origin.Host, "127.0.0.1:7890"
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != expected {
					t.Fatalf("pilot asset route returned HTTP %d, want %d", response.Code, expected)
				}
				return response
			}
			bootstrap := get("/frontera/managed.js", http.StatusOK)
			headers := bootstrap.Header()
			if headers.Get("Content-Type") != "text/javascript; charset=utf-8" || headers.Get("Cache-Control") != "no-store" ||
				headers.Get("Referrer-Policy") != "no-referrer" || headers.Get("Cross-Origin-Resource-Policy") != "same-origin" ||
				headers.Get("X-Content-Type-Options") != "nosniff" || headers.Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("pilot response lost its private asset policy")
			}
			if tc.mode == pilotDirect {
				if bootstrap.Body.String() != "direct bundle" {
					t.Fatal("direct pilot did not serve the direct bundle")
				}
				get("/frontera/managed-relay.js", http.StatusNotFound)
			} else {
				want := "import { bindManagedRelayViewer } from '/frontera/managed-relay.js';\n" +
					"export const startManagedViewer = bindManagedRelayViewer(...[\"" + tc.origin.String() + "\",\"" + tc.ip + "\"]);\n"
				if bootstrap.Body.String() != want || get("/frontera/managed-relay.js", http.StatusOK).Body.String() != "relay bundle" {
					t.Fatal("pilot did not bind the configured origin and IPv4 to its exact relay bundle")
				}
			}
			get("/frontera/managed.js?mode=direct", http.StatusBadRequest)
			get("/frontera/managed-host.js", http.StatusNotFound)
		})
	}
	for _, invalid := range []pilotConfig{
		{signalListen: address, viewerOrigin: private, relay: pilotDirect},
		{signalListen: address, viewerOrigin: private, relay: pilotLoopbackTURN},
		{signalListen: address, viewerOrigin: private, relay: pilotPrivateTURN, relayIP: turnLoopback},
		{signalListen: address, viewerOrigin: local, relay: "fallback"},
	} {
		if assets, err := readPilotAssets(web, secret, invalid); err == nil || assets != nil {
			t.Fatal("invalid pilot mode and origin selected a viewer bundle")
		}
	}
	if err := os.Remove(filepath.Join(web, "managed-relay.js")); err != nil {
		t.Fatal(err)
	}
	if assets, err := readPilotAssets(web, secret, pilotConfig{signalListen: address, viewerOrigin: local, relay: pilotLoopbackTURN}); err == nil || assets != nil {
		t.Fatal("missing relay bundle caused a direct fallback")
	}
}

func newPilotTestLab(t *testing.T, relay *testRelay) (*managedTestLab, *lab) {
	t.Helper()
	admin := httptest.NewUnstartedServer(nil)
	signal := httptest.NewUnstartedServer(nil)
	t.Cleanup(func() {
		admin.Close()
		signal.Close()
	})
	origin := &url.URL{Scheme: "http", Host: signal.Listener.Addr().String()}
	app := newService(origin, turnLoopback, "", relay)
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{device: "Front desk", business: "Example client", technician: "Test technician"},
	}
	pin := managed.MilepostScope{Destination: managed.Destination{TenantID: 11, ClientID: 21, AgentID: 31}, StaffID: 42}
	adapter, err := managed.NewMilepostMediaHandler(managedTestSecret, transport, pin)
	if err != nil {
		t.Fatal(err)
	}
	admin.Config.Handler = pilotAdminHandler(admin.Listener.Addr().String(), adapter)
	signal.Config.Handler = pilotSignalHandler(app, origin, map[string][]byte{
		"/frontera/managed.js": []byte("export {};"), "/frontera/managed.css": []byte("body{}"),
	})
	admin.Start()
	signal.Start()
	admin.Client().Timeout = 5 * time.Second
	signal.Client().Timeout = 2 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	go app.maintain(ctx)
	t.Cleanup(func() {
		defer cancel()
		app.shutdown()
		deadline, stop := context.WithTimeout(context.Background(), 4*time.Second)
		defer stop()
		app.waitForSockets(deadline)
	})
	return newManagedDeviceFixture(t, &lab{app: app, server: admin}), &lab{app: app, server: signal}
}

func pilotHTTP(t *testing.T, server *httptest.Server, request *http.Request, want int) string {
	t.Helper()
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal("pilot request failed")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != want || strings.Contains(string(body), managedTestSecret) {
		t.Fatalf("pilot returned HTTP %d, want %d with a private response", response.StatusCode, want)
	}
	return string(body)
}

func TestPilotAdminAndSignalingIsolation(t *testing.T) {
	admin, signal := newPilotTestLab(t, nil)
	for _, tc := range []struct {
		name, value string
		status      int
	}{
		{"Authorization", "", http.StatusUnauthorized},
		{"Origin", signal.server.URL, http.StatusForbidden},
		{"Forwarded", "for=127.0.0.1", http.StatusForbidden},
		{"X-Forwarded-For", "127.0.0.1", http.StatusForbidden},
		{"x_forwarded_proto", "https", http.StatusForbidden},
		{"Tailscale-User-Login", "test-user", http.StatusForbidden},
	} {
		req, err := admin.request(t.Context(), "poll", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(tc.name, tc.value)
		pilotHTTP(t, admin.server, req, tc.status)
	}
	for path, want := range map[string]int{
		"/ready": http.StatusOK, "/frontera/managed.js": http.StatusOK, "/frontera/managed.css": http.StatusOK,
		"/": http.StatusNotFound, "/v1/milepost": http.StatusNotFound, "/api/sessions": http.StatusNotFound,
		"/api/claim": http.StatusNotFound, "/frontera/lab-host": http.StatusNotFound, "/frontera/managed-host.js": http.StatusNotFound,
		"/frontera/%6danaged.js": http.StatusForbidden, "/frontera/managed.js?key=synthetic": http.StatusBadRequest,
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, signal.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+managedTestSecret)
		pilotHTTP(t, signal.server, req, want)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, signal.server.URL+"/ready", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "unrelated.invalid"
	pilotHTTP(t, signal.server, req, http.StatusForbidden)
	if socket, status := signal.socket(t, "/ws", "http://outside.invalid"); socket != nil || status != http.StatusForbidden {
		t.Fatal("pilot accepted a foreign WebSocket origin")
	}

	for _, target := range []map[string]any{{"tenant_id": 12}, {"client_id": 22}, {"agent_id": 32}} {
		admin.wantState(t, "poll", "unavailable", target)
		admin.wantState(t, "status", "unavailable", target)
	}
	attempt, signature := admin.connectAndSign(t)
	admin.wantState(t, "status", "unavailable", map[string]any{"user_id": 41, "generation": 2})
	admin.wantState(t, "connect", "unavailable", map[string]any{"user_id": 41})
	admin.wantState(t, "prove_media", "unavailable", map[string]any{"signature": signature, "user_id": 41})
	id, hostKey := managedKeyResponse(t, admin.call(t, "prove_media", map[string]any{"signature": signature}), "host_key")
	scope := map[string]any{"attempt": attempt}
	wrongUser := map[string]any{"attempt": attempt, "user_id": 41}
	for _, op := range []string{"viewer", "progress", "stop"} {
		admin.wantState(t, op, "unavailable", wrongUser)
	}
	_, viewerKey := managedKeyResponse(t, admin.call(t, "viewer", scope), "viewer_key")
	for _, crossed := range []struct{ origin, role, key string }{
		{signal.server.URL, "host", hostKey}, {nativeOrigin, "viewer", viewerKey},
	} {
		peer := signal.connect(t, crossed.origin)
		send(t, peer, joinData(id, crossed.role, crossed.key))
		receive(t, peer, "error")
		expectClose(t, peer)
	}
	host := signal.connect(t, nativeOrigin)
	viewer := signal.connect(t, signal.server.URL)
	send(t, host, joinData(id, "host", hostKey))
	send(t, viewer, joinData(id, "viewer", viewerKey))
	for _, peer := range []*websocket.Conn{host, viewer} {
		join := receive(t, peer, "joined")
		if join.ID != id || join.Device != "Front desk" || join.Business != "Example client" || join.Technician != "Test technician" ||
			join.Relay || join.ICEServers == nil || len(join.ICEServers) != 0 {
			t.Fatal("pilot direct join did not use exact synthetic direct identity")
		}
		receive(t, peer, "ready")
	}
	stop := admin.stopAsync(t, scope)
	confirmPilotStop(t, host, viewer)
	wantManagedStop(t, stop, "stop_confirmed")
}

func confirmPilotStop(t *testing.T, host, viewer *websocket.Conn) {
	t.Helper()
	for _, peer := range []*websocket.Conn{host, viewer} {
		if stop := receive(t, peer, "stop"); stop.Reason != "authorization_ended" {
			t.Fatal("pilot did not use the normal stop path")
		}
	}
	send(t, host, map[string]string{"type": "stopped"})
	verifyEnded(t, host, true, "authorization_ended")
	verifyEnded(t, viewer, true, "authorization_ended")
}

func managedRelaySDP(fingerprint string, address net.Addr) string {
	udp := address.(*net.UDPAddr)
	return sdp(fingerprint) + "a=candidate:1 1 udp 1 " + udp.IP.String() + " " + strconv.Itoa(udp.Port) + " typ relay\r\n"
}

func TestPilotRelayTrafficSurvivesOriginalSignedDeadlineAndStops(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises the original 45-second signed media cutoff")
	}
	t.Parallel()
	relay, hostIP, viewerIP := scopedLoopbackTURN(t, turnAllocationLifetime)
	admin, signal := newPilotTestLab(t, relay)
	attempt, signature := admin.connectAndSign(t)
	id, hostKey := managedKeyResponse(t, admin.call(t, "prove_media", map[string]any{"signature": signature}), "host_key")
	scope := map[string]any{"attempt": attempt}
	_, viewerKey := managedKeyResponse(t, admin.call(t, "viewer", scope), "viewer_key")
	host := signal.connect(t, nativeOrigin)
	viewer := signal.connect(t, signal.server.URL)
	send(t, host, joinData(id, "host", hostKey))
	send(t, viewer, joinData(id, "viewer", viewerKey))
	hostJoin, viewerJoin := receive(t, host, "joined"), receive(t, viewer, "joined")
	if !hostJoin.Relay || !viewerJoin.Relay || len(hostJoin.ICEServers) != 1 || len(viewerJoin.ICEServers) != 1 {
		t.Fatal("pilot relay join omitted its TURN server")
	}
	ice := hostJoin.ICEServers[0]
	if viewerJoin.ICEServers[0].Username != ice.Username || viewerJoin.ICEServers[0].Credential != ice.Credential {
		t.Fatal("the two session peers did not receive the same scoped relay credential")
	}
	receive(t, host, "ready")
	receive(t, viewer, "ready")
	firstClient, first, err := allocateScopedForTest(t, ice, turnLoopback, hostIP)
	if err != nil {
		t.Fatal("host allocation failed")
	}
	secondClient, second, err := allocateScopedForTest(t, ice, turnLoopback, viewerIP)
	if err != nil {
		t.Fatal("viewer allocation failed")
	}
	if firstClient.CreatePermission(second.LocalAddr()) != nil || secondClient.CreatePermission(first.LocalAddr()) != nil {
		t.Fatal("pilot TURN permissions failed")
	}
	offer := managedRelaySDP("ab", second.LocalAddr())
	signal.app.mu.Lock()
	current := signal.app.sessions[id]
	oldDeadline := current.lifetime
	allows := signal.app.allowsManagedSDP(current, offer)
	direct := "a=candidate:2 1 udp 1 127.0.0.1 5000 typ host\r\n"
	allowsDirect := signal.app.allowsManagedSDP(current, offer+direct) ||
		signal.app.allowsManagedSDP(current, offer+strings.Replace(direct, "candidate", "Candidate", 1)) ||
		signal.app.allowsManagedSDP(current, sdp("ab"))
	signal.app.mu.Unlock()
	if !allows || allowsDirect {
		t.Fatal("pilot relay accepted a direct SDP candidate or denied its own allocation")
	}
	send(t, viewer, map[string]string{"type": "offer", "sdp": offer})
	receive(t, host, "offer")
	send(t, host, map[string]string{"type": "answer", "sdp": managedRelaySDP("cd", first.LocalAddr())})
	receive(t, viewer, "answer")
	receive(t, host, "lease")
	receive(t, viewer, "lease")
	expectTURNPacket(t, first, second, "pilot before renewal")

	cutoff, cancel := context.WithTimeout(t.Context(), 52*time.Second)
	defer cancel()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	renewed := false
	for time.Now().Before(oldDeadline.Add(100 * time.Millisecond)) {
		select {
		case <-cutoff.Done():
			t.Fatal("pilot test did not cross the original device deadline")
		case <-tick.C:
			admin.wantState(t, "progress", "authorized", scope)
			receive(t, host, "lease")
			receive(t, viewer, "lease")
			if !renewed && time.Now().After(oldDeadline.Add(-20*time.Second)) {
				challenge := admin.renewalChallenge(t, id)
				admin.wantState(t, "renew_media", "renewed", map[string]any{"session": id, "signature": admin.signChallenge(t, challenge)})
				renewed = true
			}
		}
	}
	if !renewed {
		t.Fatal("pilot test did not renew the signed device grant")
	}
	expectTURNPacket(t, first, second, "same host allocation after the original cutoff")
	expectTURNPacket(t, second, first, "same viewer allocation after the original cutoff")
	stop := admin.stopAsync(t, scope)
	confirmPilotStop(t, host, viewer)
	wantManagedStop(t, stop, "stop_confirmed")
	for _, peers := range [][2]net.PacketConn{{first, second}, {second, first}} {
		if _, err := peers[0].WriteTo([]byte("traffic after stop"), peers[1].LocalAddr()); err == nil {
			expectNoPacket(t, peers[1])
		}
	}
	relay.mu.Lock()
	remaining, credentials := len(relay.ports), len(relay.creds)
	relay.mu.Unlock()
	if remaining != 0 || credentials != 0 {
		t.Fatal("pilot stop retained an allocation or credential")
	}
}

func TestPrivatePilotRejectsBadOriginsBeforeUpgrade(t *testing.T) {
	origin, err := privatePilotViewerOrigin("https://pilot.example.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	app := newService(origin, turnLoopback, "", nil)
	handler := pilotSignalHandler(app, origin, nil)
	for _, originHeader := range []string{"", "http://pilot.example.test:8443", "https://neighbor.example.test:8443"} {
		req := httptest.NewRequest(http.MethodGet, "/ws", nil)
		req.Host, req.RemoteAddr = origin.Host, "127.0.0.1:7890"
		if originHeader != "" {
			req.Header.Set("Origin", originHeader)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusForbidden {
			t.Fatal("pilot allowed a foreign or malformed origin before WebSocket upgrade")
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/ready", nil)
	req.Host, req.RemoteAddr = origin.Host, "127.0.0.1:7890"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	var ready map[string]bool
	if response.Code != http.StatusOK || json.NewDecoder(response.Body).Decode(&ready) != nil || len(ready) != 1 || !ready["ready"] {
		t.Fatal("pilot readiness returned more than the loopback health bit")
	}
}
