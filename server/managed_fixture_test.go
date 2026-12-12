package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
)

func TestManagedMediaLoopbackFixture(t *testing.T) {
	dir := os.Getenv("FRONTERA_MILEPOST_FIXTURE_DIR")
	if dir == "" {
		t.Skip("local managed media fixture is opt-in")
	}
	portal, err := managedFixturePortalOrigin(os.Getenv("FRONTERA_MANAGED_PORTAL_ORIGIN"))
	if err != nil {
		t.Fatal(err)
	}
	web := os.Getenv("FRONTERA_MANAGED_WEB_DIR")
	if !filepath.IsAbs(web) {
		t.Fatal("managed fixture needs an absolute web build directory")
	}
	stopPath := filepath.Join(dir, "stop")
	if _, err := os.Stat(stopPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("managed fixture needs a fresh temporary directory")
	}
	secret := os.Getenv("FRONTERA_MILEPOST_FIXTURE_SECRET")
	pin := managed.MilepostScope{
		Destination: managed.Destination{TenantID: 11, ClientID: 23, AgentID: 31}, StaffID: 42,
	}
	assignment := os.Getenv("MP_FRONTERA_TEST_WFH") == "1"
	useRelay := os.Getenv("MP_FRONTERA_TEST_RELAY") == "1"
	if assignment && useRelay {
		runManagedWfhRelayFixture(t, dir, web, portal, secret, pin, stopPath)
		return
	}
	for _, asset := range []string{"managed.js", "managed-host.js", "managed.css"} {
		if info, err := os.Stat(filepath.Join(web, asset)); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("managed web build is missing %s", asset)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	origin := &url.URL{Scheme: "http", Host: listener.Addr().String()}
	if origin.Host == portal.Host {
		t.Fatal("managed fixture and its PHP upstream need separate ports")
	}
	var relay *testRelay
	var relayAssets map[string][]byte
	var scope []managed.MilepostScope
	if useRelay {
		config := pilotConfig{viewerOrigin: origin, signalListen: origin.Host, relay: pilotLoopbackTURN}
		relayAssets, err = readPilotAssets(web, pilotSecret{value: secret}, config)
		if err != nil {
			t.Fatal("relay browser fixture could not load the packaged pilot viewer assets")
		}
		relay, err = startTestRelay()
		if err != nil {
			t.Fatal("relay browser fixture could not start its loopback TURN server")
		}
		defer relay.close()
		scope = []managed.MilepostScope{pin}
	}
	app := newService(origin, netip.MustParseAddr("127.0.0.1"), web, relay)
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{device: "Front desk", business: "Example client", technician: "Test technician"},
	}
	var broker http.Handler
	if assignment {
		broker, err = managed.NewMilepostMediaHandlerWithAssignments(secret, fixtureAssignmentMedia{transport}, pin)
	} else {
		broker, err = managed.NewMilepostMediaHandler(secret, transport, scope...)
	}
	if err != nil {
		t.Fatal(err)
	}
	var relaySignal http.Handler
	if relay != nil {
		broker = pilotAdminHandler(origin.Host, broker)
		relaySignal = pilotSignalHandler(app, origin, relayAssets)
	}
	proxy, closeProxy := managedFixtureProxy(portal)
	defer closeProxy()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go app.maintain(ctx)
	server := &http.Server{
		Handler:           managedFixtureRoutes(app, broker, proxy, relaySignal),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	defer func() {
		app.shutdown()
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
		defer stop()
		app.waitForSockets(ctx)
	}()

	defer publishManagedFixtureFile(t, filepath.Join(dir, "ready"), []byte(origin.String()+"\n"))()
	waitManagedFixtureStop(t, stopPath, served)
}

func publishManagedFixtureFile(t *testing.T, name string, data []byte) func() {
	t.Helper()
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		_ = os.Remove(name)
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error(err)
		}
	}
}

func waitManagedFixtureStop(t *testing.T, stopPath string, served <-chan error) {
	t.Helper()
	deadline := time.NewTimer(130 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-served:
			t.Fatalf("managed fixture listener stopped early: %v", err)
		case <-deadline.C:
			t.Fatal("managed fixture timed out")
		case <-ticker.C:
			if _, err := os.Stat(stopPath); err == nil {
				return
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}

// The original one-origin synthetic fixture uses its existing test identity
// and bundled host on both proof lanes. The pilot tests use distinct origins.
type fixtureAssignmentMedia struct {
	managedMediaTransport
}

func (transport fixtureAssignmentMedia) StartAssignedMedia(id string, deadline time.Time) (string, <-chan bool, bool) {
	return transport.startMedia(id, deadline, transport.identity, true)
}

func managedFixturePortalOrigin(raw string) (*url.URL, error) {
	portal, err := url.Parse(raw)
	if err == nil && raw == "http://"+portal.Host {
		if _, ok := pairingListenPort(portal.Host); ok {
			return portal, nil
		}
	}
	return nil, errors.New("managed fixture PHP origin must be http://127.0.0.1:<port>")
}

func managedFixtureProxy(portal *url.URL) (http.Handler, func()) {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", portal.Host)
		},
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       5 * time.Second,
	}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(portal)
			request.Out.Host = portal.Host
			headers := make(http.Header)
			for _, name := range []string{
				"Accept", "Accept-Language", "Content-Type", "Cookie", "Origin", "Referer", "User-Agent", "X-Fixture-User", "X-Portal-CSRF",
			} {
				for _, value := range request.Out.Header.Values(name) {
					headers.Add(name, value)
				}
			}
			headers.Set("X-Forwarded-Proto", "https")
			request.Out.Header = headers
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "portal fixture unavailable", http.StatusBadGateway)
		},
	}
	return proxy, transport.CloseIdleConnections
}

func managedFixtureRoutes(app *service, broker, portal http.Handler, pilot ...http.Handler) http.Handler {
	var relaySignal http.Handler
	if len(pilot) > 0 {
		relaySignal = pilot[0]
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != app.origin.Host || r.TLS != nil || r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.Method == http.MethodConnect {
			http.Error(w, "invalid fixture host", http.StatusForbidden)
			return
		}
		requested := r.URL.Path
		cleaned := path.Clean(requested)
		if !strings.HasPrefix(requested, "/") || strings.ContainsAny(requested, `\:`) || r.URL.EscapedPath() != requested ||
			(requested != cleaned && requested != cleaned+"/") {
			http.NotFound(w, r)
			return
		}
		dir, file, _ := strings.Cut(strings.TrimPrefix(strings.ToLower(requested), "/"), "/")
		if strings.TrimRight(dir, ".") == "api" && strings.HasPrefix(file, "frontera.php") {
			http.NotFound(w, r)
			return
		}
		if relaySignal != nil {
			switch requested {
			case "/ws", "/frontera/managed.js", "/frontera/managed-relay.js", "/frontera/managed.css":
				relaySignal.ServeHTTP(w, r)
				return
			case "/frontera/lab-host", "/frontera/managed-host.js":
				http.NotFound(w, r)
				return
			}
		}
		switch requested {
		case "/v1/milepost":
			broker.ServeHTTP(w, r)
		case "/ws":
			setResponseHeaders(w, app.origin)
			if allowRequestPath(w, r) {
				app.serveSocket(w, r, managedSocket, app.origin.String())
			}
		case "/frontera/lab-host":
			setResponseHeaders(w, app.origin)
			if !allowRequestPath(w, r) {
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><html lang=\"en\"><title>Frontera managed test host</title><body></body></html>")
		case "/frontera/managed.js", "/frontera/managed-host.js", "/frontera/managed.css":
			setResponseHeaders(w, app.origin)
			if allowRequestPath(w, r) {
				asset := r.Clone(r.Context())
				asset.URL.Path = strings.TrimPrefix(requested, "/frontera")
				app.serveWeb(w, asset)
			}
		default:
			portal.ServeHTTP(w, r)
		}
	})
}

func TestManagedFixtureProxyBoundaries(t *testing.T) {
	for _, origin := range []string{
		"http://localhost:65000", "https://127.0.0.1:65000", "http://127.0.0.2:65000",
		"http://127.0.0.1:65000/", "http://127.0.0.1:65000?x", "http://user@127.0.0.1:65000",
		"http://127.0.0.1:0", "http://127.0.0.1:080",
	} {
		if _, err := managedFixturePortalOrigin(origin); err == nil {
			t.Fatalf("unexpected PHP origin accepted: %s", origin)
		}
	}
	upstreamRequests := make(chan *http.Request, 1)
	php := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case upstreamRequests <- r.Clone(context.Background()):
		default:
		}
		_, _ = io.WriteString(w, "synthetic portal")
	}))
	t.Cleanup(php.Close)
	portal, err := managedFixturePortalOrigin(php.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy, closeProxy := managedFixtureProxy(portal)
	t.Cleanup(closeProxy)
	origin := &url.URL{Scheme: "http", Host: "127.0.0.1:9876"}
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "managed.js"), []byte("export {};"), 0600); err != nil {
		t.Fatal(err)
	}
	app := newService(origin, netip.MustParseAddr("127.0.0.1"), web, nil)
	handler := managedFixtureRoutes(app, http.NotFoundHandler(), proxy)
	respond := func(request *http.Request) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	request := httptest.NewRequest(http.MethodPost, "/frontera.php?demo=1", strings.NewReader("action=connect"))
	request.Host = origin.Host
	request.Header.Set("Authorization", "Bearer synthetic-private-test-value")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Forwarded-Host", "outside.invalid")
	request.Header.Set("X-Forwarded-Proto", "http")
	request.Header.Set("X-Fixture-User", "viewer")
	request.Header.Set("X-Portal-CSRF", "synthetic-csrf")
	request.Header.Set("Cookie", "fixture=synthetic")
	request.Header.Set("Upgrade", "websocket")
	request.Header.Set("Connection", "Upgrade")
	if response := respond(request); response.Code != http.StatusOK || response.Body.String() != "synthetic portal" {
		t.Fatalf("fixed PHP proxy returned HTTP %d", response.Code)
	}
	select {
	case upstream := <-upstreamRequests:
		if upstream.Host != portal.Host || upstream.URL.RequestURI() != "/frontera.php?demo=1" ||
			upstream.Header.Get("X-Forwarded-Proto") != "https" || upstream.Header.Get("Authorization") != "" ||
			upstream.Header.Get("X-Forwarded-Host") != "" || upstream.Header.Get("Upgrade") != "" ||
			upstream.Header.Get("X-Fixture-User") != "viewer" || upstream.Header.Get("Cookie") != "fixture=synthetic" ||
			upstream.Header.Get("X-Portal-CSRF") != "synthetic-csrf" {
			t.Fatal("proxy did not preserve the bounded synthetic session and fixed upstream authority")
		}
	default:
		t.Fatal("PHP upstream was never reached")
	}
	for _, blocked := range []struct {
		url, host, origin string
		status            int
	}{
		{"/api/frontera.php", origin.Host, "", 404},
		{"/api/%66rontera.php/alias", origin.Host, "", 404},
		{"/API./FRONTERA.PHP", origin.Host, "", 404},
		{"/api//frontera.php", origin.Host, "", 404},
		{"/frontera.php", "outside.invalid", "", 403},
		{"http://outside.invalid/frontera.php", origin.Host, "", 403},
		{"/ws", origin.Host, "http://outside.invalid", 403},
		{"/ws", origin.Host, "", 403},
		{"/ws?join=synthetic", origin.Host, origin.String(), 400},
	} {
		request := httptest.NewRequest(http.MethodGet, blocked.url, nil)
		request.Host = blocked.host
		if blocked.origin != "" {
			request.Header.Set("Origin", blocked.origin)
		}
		if got := respond(request).Code; got != blocked.status {
			t.Fatalf("blocked %s returned HTTP %d, want %d", blocked.url, got, blocked.status)
		}
	}
	for _, asset := range []string{"/frontera/lab-host", "/frontera/managed.js"} {
		request := httptest.NewRequest(http.MethodGet, asset, nil)
		request.Host = origin.Host
		response := respond(request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Security-Policy"), "script-src 'self'") ||
			!strings.Contains(response.Header().Get("Content-Security-Policy"), "connect-src 'self'") ||
			response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("local asset policy failed for %s", asset)
		}
	}
	select {
	case <-upstreamRequests:
		t.Fatal("managed or denied path escaped to the PHP upstream")
	default:
	}
}
