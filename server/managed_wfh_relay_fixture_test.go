package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/coder/websocket"
)

type managedWfhRelayOrigins struct {
	Staff    string `json:"staff"`
	Employee string `json:"employee"`
	Host     string `json:"host"`
}

func runManagedWfhRelayFixture(t *testing.T, dir, web string, portal *url.URL, secret string, scope managed.MilepostScope, stopPath string) {
	t.Helper()
	if !filepath.IsAbs(dir) {
		t.Fatal("assignment relay fixture needs an absolute temporary directory")
	}
	admin, origins, served := startManagedWfhRelayFixture(t, web, portal, secret, scope)
	data, err := json.Marshal(origins)
	if err != nil {
		t.Fatal(err)
	}
	defer publishManagedFixtureFile(t, filepath.Join(dir, "wfh-relay.json"), data)()
	defer publishManagedFixtureFile(t, filepath.Join(dir, "ready"), []byte(admin+"\n"))()
	waitManagedFixtureStop(t, stopPath, served)
}

func startManagedWfhRelayFixture(t *testing.T, web string, portal *url.URL, secret string, scope managed.MilepostScope) (string, managedWfhRelayOrigins, <-chan error) {
	t.Helper()
	const admin, staff, employee, host = 0, 1, 2, 3
	var listeners [4]net.Listener
	var origins [4]*url.URL
	for i := range listeners {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		origins[i] = &url.URL{Scheme: "http", Host: listener.Addr().String()}
		if origins[i].Host == portal.Host {
			t.Fatal("managed fixture and its PHP upstream need separate ports")
		}
		listeners[i] = listener
	}
	// The production host listener requires a private HTTPS origin.
	// This test binds the same handler to its own loopback port.
	config := pilotConfig{
		adminListen: origins[admin].Host, signalListen: origins[staff].Host, viewerOrigin: origins[staff],
		employeeSignalListen: origins[employee].Host, employeeOrigin: origins[employee],
		hostSignalListen: origins[host].Host, hostOrigin: origins[host], scope: scope, relay: pilotLoopbackTURN,
	}
	assets, err := readPilotAssets(web, pilotSecret{value: secret}, config)
	if err != nil {
		t.Fatal("assignment relay fixture could not load the packaged staff viewer assets")
	}
	employeeAssets, err := readPilotViewerAssets(web, pilotSecret{value: secret}, config, true)
	if err != nil {
		t.Fatal("assignment relay fixture could not load the packaged employee viewer assets")
	}
	relay, err := startTestRelay()
	if err != nil {
		t.Fatal("assignment relay fixture could not start its loopback TURN server")
	}
	t.Cleanup(relay.close)
	app := newService(config.viewerOrigin, turnLoopback, "", relay)
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{device: "Front desk", business: "Example client", technician: "Test technician"},
	}
	adapter, err := managed.NewMilepostMediaHandlerWithAssignments(secret, transport, scope)
	if err != nil {
		t.Fatal(err)
	}
	servers := pilotHTTPServers(config, app, adapter, assets, employeeAssets)
	if len(servers) != len(listeners) {
		t.Fatal("assignment relay fixture needs all four pilot servers")
	}
	proxy, closeProxy := managedFixtureProxy(portal)
	t.Cleanup(closeProxy)
	servers[employee].Handler = managedWfhEmployeeRoutes(config.employeeOrigin, servers[employee].Handler, proxy)

	ctx, cancel := context.WithCancel(t.Context())
	go app.maintain(ctx)
	t.Cleanup(func() {
		defer cancel()
		app.shutdown()
		for _, server := range servers {
			if err := server.Close(); err != nil {
				t.Error(err)
			}
		}
		deadline, stop := context.WithTimeout(context.Background(), 4*time.Second)
		defer stop()
		app.waitForSockets(deadline)
	})
	served := make(chan error, len(servers))
	for i, server := range servers {
		server.ReadHeaderTimeout = 2 * time.Second
		server.IdleTimeout = 5 * time.Second
		server.ErrorLog = log.New(io.Discard, "", 0)
		go func() { served <- server.Serve(listeners[i]) }()
	}
	return origins[admin].String(), managedWfhRelayOrigins{
		Staff: origins[staff].String(), Employee: origins[employee].String(), Host: origins[host].String(),
	}, served
}

func managedWfhEmployeeRoutes(origin *url.URL, signal, portal http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchSite := r.Header.Values("Sec-Fetch-Site")
		contentType := r.Header.Values("Content-Type")
		// A same-origin HTML form under no-referrer can have an opaque
		// Origin. Only the Safeharbor form endpoint can use this exception.
		nullFormOrigin := r.Method == http.MethodPost && r.RequestURI == "/portal/frontera.php" &&
			len(fetchSite) == 1 && fetchSite[0] == "same-origin" && allowsOrigin(r, "null") &&
			len(contentType) == 1 && contentType[0] == "application/x-www-form-urlencoded"
		if !pilotLoopbackRequest(r, origin.Host) || r.Method == http.MethodConnect ||
			(len(r.Header.Values("Origin")) != 0 && !allowsOrigin(r, origin.String()) && !nullFormOrigin) {
			http.Error(w, "invalid employee fixture request", http.StatusForbidden)
			return
		}
		requested := r.URL.Path
		isPortal := strings.HasPrefix(requested, "/portal/")
		if !isPortal && !strings.HasPrefix(requested, "/assets/") {
			signal.ServeHTTP(w, r)
			return
		}
		cleaned := path.Clean(requested)
		if strings.ContainsAny(requested, "\\:") || (requested != cleaned && requested != cleaned+"/") ||
			(r.Method != http.MethodGet && r.Method != http.MethodHead && !(isPortal && r.Method == http.MethodPost)) {
			http.NotFound(w, r)
			return
		}
		for _, segment := range strings.Split(requested, "/") {
			if strings.HasPrefix(segment, ".") || strings.HasSuffix(segment, ".") {
				http.NotFound(w, r)
				return
			}
		}
		// Navigations can omit Origin. Fetch Metadata still distinguishes
		// a cross-origin browser request from same-origin or direct navigation.
		if len(fetchSite) != 0 && (len(fetchSite) != 1 || (fetchSite[0] != "same-origin" && fetchSite[0] != "none")) {
			http.Error(w, "invalid employee fixture origin", http.StatusForbidden)
			return
		}
		portal.ServeHTTP(w, r)
	})
}

func TestManagedWfhRelayFixtureBoundaries(t *testing.T) {
	upstreamRequests := make(chan *http.Request, 16)
	php := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests <- r.Clone(context.Background())
		_, _ = io.WriteString(w, "synthetic portal")
	}))
	t.Cleanup(php.Close)
	portal, err := managedFixturePortalOrigin(php.URL)
	if err != nil {
		t.Fatal(err)
	}
	web := t.TempDir()
	for name, body := range map[string]string{"managed-relay.js": "export {};", "managed.css": "body{}"} {
		if err := os.WriteFile(filepath.Join(web, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	scope := managed.MilepostScope{
		Destination: managed.Destination{TenantID: 11, ClientID: 23, AgentID: 31}, StaffID: 42,
	}
	admin, origins, _ := startManagedWfhRelayFixture(t, web, portal, managedTestSecret, scope)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{
		Timeout: 2 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	check := func(method, uri, host string, headers http.Header, want int) string {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), method, uri, nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			request.Host = host
		}
		for name, values := range headers {
			request.Header[name] = values
		}
		reply, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		body, err := io.ReadAll(reply.Body)
		if err != nil || reply.StatusCode != want {
			t.Fatalf("%s %s got HTTP %d, want %d (read error %v)", method, request.URL.Path, reply.StatusCode, want, err)
		}
		return string(body)
	}

	const form = "application/x-www-form-urlencoded"
	for _, allowed := range []struct{ method, uri, origin, contentType string }{
		{http.MethodGet, "/portal/devices.php?view=fixture", origins.Employee, ""},
		{http.MethodPost, "/portal/frontera.php", origins.Employee, "application/json"},
		{http.MethodPost, "/portal/frontera.php", "null", form},
		{http.MethodGet, "/assets/js/portal-frontera.js?v=fixture", origins.Employee, ""},
	} {
		headers := http.Header{
			"Origin": {allowed.origin}, "Sec-Fetch-Site": {"same-origin"}, "X-Portal-Csrf": {"synthetic-csrf"},
			"X-Forwarded-Host": {"outside.invalid"}, "Authorization": {"Bearer synthetic"}, "X-Fixture-User": {"viewer"},
		}
		if allowed.contentType != "" {
			headers.Set("Content-Type", allowed.contentType)
		}
		if check(allowed.method, origins.Employee+allowed.uri, "", headers, http.StatusOK) != "synthetic portal" {
			t.Fatal("employee did not reach the fixed portal upstream")
		}
		select {
		case request := <-upstreamRequests:
			if request.Host != portal.Host || request.Method != allowed.method || request.URL.RequestURI() != allowed.uri ||
				request.Header.Get("Origin") != allowed.origin || request.Header.Get("Content-Type") != allowed.contentType ||
				request.Header.Get("X-Portal-CSRF") != "synthetic-csrf" || request.Header.Get("X-Fixture-User") != "viewer" ||
				request.Header.Get("X-Forwarded-Proto") != "https" || request.Header.Get("Authorization") != "" ||
				request.Header.Get("X-Forwarded-Host") != "" {
				t.Fatal("employee upstream headers or authority differ from the bounded fixture")
			}
		default:
			t.Fatal("fixed portal upstream received no request")
		}
	}
	opaqueSameOrigin := http.Header{"Origin": {"null"}, "Sec-Fetch-Site": {"same-origin"}, "Content-Type": {form}}
	for _, blocked := range []struct {
		method, uri, host string
		headers           http.Header
		status            int
	}{
		{http.MethodGet, "/api/frontera.php", "", nil, 404},
		{http.MethodGet, "/v1/milepost", "", nil, 404},
		{http.MethodGet, "/frontera.php", "", nil, 404},
		{http.MethodGet, "/portal/../api/frontera.php", "", nil, 404},
		{http.MethodGet, "/portal/%2e%2e/api/frontera.php", "", nil, 403},
		{http.MethodGet, "/portal//frontera.php", "", nil, 404},
		{http.MethodGet, "/portal/frontera.php.", "", nil, 404},
		{http.MethodGet, "/assets/.private", "", nil, 404},
		{http.MethodPost, "/assets/js/portal-frontera.js", "", nil, 404},
		{http.MethodGet, "/portal/devices.php", portal.Host, nil, 403},
		{http.MethodGet, "/portal/devices.php", "", http.Header{"Origin": {origins.Staff}}, 403},
		{http.MethodGet, "/portal/devices.php", "", http.Header{"Origin": {origins.Employee, origins.Employee}}, 403},
		{http.MethodGet, "/assets/js/portal-frontera.js", "", http.Header{"Sec-Fetch-Site": {"same-site"}}, 403},
		{http.MethodPost, "/portal/frontera.php", "", http.Header{"Origin": {"null"}, "Content-Type": {form}}, 403},
		{http.MethodPost, "/portal/frontera.php", "", http.Header{"Origin": {"null"}, "Sec-Fetch-Site": {"cross-site"}, "Content-Type": {form}}, 403},
		{http.MethodPost, "/portal/frontera.php", "", http.Header{"Origin": {"null"}, "Sec-Fetch-Site": {"same-origin", "same-origin"}, "Content-Type": {form}}, 403},
		{http.MethodPost, "/portal/frontera.php", "", http.Header{"Origin": {"null", "null"}, "Sec-Fetch-Site": {"same-origin"}, "Content-Type": {form}}, 403},
		{http.MethodPost, "/portal/frontera.php", "", http.Header{"Origin": {"null"}, "Sec-Fetch-Site": {"same-origin"}, "Content-Type": {"application/json"}}, 403},
		{http.MethodPost, "/portal/frontera.php", "", http.Header{"Origin": {"null"}, "Sec-Fetch-Site": {"same-origin"}, "Content-Type": {form, form}}, 403},
		{http.MethodPost, "/portal/frontera.php", "", http.Header{"Origin": {origins.Staff}, "Sec-Fetch-Site": {"same-origin"}, "Content-Type": {form}}, 403},
		{http.MethodGet, "/portal/frontera.php", "", opaqueSameOrigin, 403},
		{http.MethodPost, "/portal/frontera.php?demo=1", "", opaqueSameOrigin, 403},
		{http.MethodPost, "/portal/devices.php", "", opaqueSameOrigin, 403},
		{http.MethodGet, "/frontera/managed.js", "", opaqueSameOrigin, 403},
		{http.MethodGet, "/ws", "", opaqueSameOrigin, 403},
		{http.MethodGet, "/frontera/managed.js?join=fixture", "", nil, 400},
	} {
		check(blocked.method, origins.Employee+blocked.uri, blocked.host, blocked.headers, blocked.status)
	}
	check(http.MethodGet, admin+"/portal/devices.php", "", nil, http.StatusNotFound)
	check(http.MethodGet, admin+"/v1/milepost", "", http.Header{"Origin": {origins.Employee}}, http.StatusForbidden)
	check(http.MethodGet, origins.Staff+"/portal/devices.php", "", nil, http.StatusNotFound)
	check(http.MethodGet, origins.Host+"/portal/devices.php", "", http.Header{"Origin": {nativeOrigin}}, http.StatusNotFound)

	for origin, binding := range map[string]string{origins.Staff: "bindManagedRelayViewer", origins.Employee: "bindManagedEmployeeViewer"} {
		asset := check(http.MethodGet, origin+"/frontera/managed.js", "", nil, http.StatusOK)
		if !strings.Contains(asset, binding+"(...[\""+origin+"\",\"127.0.0.1\"])") {
			t.Fatal("the real pilot asset renderer did not pin the route's viewer and relay")
		}
	}
	for _, lane := range []struct {
		origin, socketOrigin string
		status               int
	}{
		{origins.Employee, nativeOrigin, http.StatusForbidden},
		{origins.Staff, nativeOrigin, http.StatusForbidden},
		{origins.Host, origins.Employee, http.StatusForbidden},
		{origins.Host, origins.Staff, http.StatusForbidden},
		{origins.Employee, origins.Employee, http.StatusSwitchingProtocols},
		{origins.Staff, origins.Staff, http.StatusSwitchingProtocols},
		{origins.Host, nativeOrigin, http.StatusSwitchingProtocols},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		socket, reply, err := websocket.Dial(ctx, lane.origin+"/ws", &websocket.DialOptions{
			HTTPClient: client, HTTPHeader: http.Header{"Origin": {lane.socketOrigin}},
		})
		cancel()
		if socket != nil {
			_ = socket.CloseNow()
		}
		if reply == nil {
			t.Fatalf("could not reach fixture signaling: %v", err)
		}
		if reply.Body != nil {
			_ = reply.Body.Close()
		}
		if reply.StatusCode != lane.status || (socket != nil) != (lane.status == http.StatusSwitchingProtocols) {
			t.Fatalf("fixture signaling returned HTTP %d, want %d", reply.StatusCode, lane.status)
		}
	}
	select {
	case <-upstreamRequests:
		t.Fatal("an isolated managed or denied request reached the portal upstream")
	default:
	}
}
