package main

import (
	"context"
	"encoding/json"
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
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
)

func TestPilotRelayBrowserFixture(t *testing.T) {
	dir := os.Getenv("FRONTERA_PILOT_BROWSER_FIXTURE_DIR")
	if dir == "" {
		t.Skip("local relay browser fixture is opt-in")
	}
	web := os.Getenv("FRONTERA_PILOT_BROWSER_WEB_DIR")
	if !filepath.IsAbs(dir) || !filepath.IsAbs(web) {
		t.Fatal("relay browser fixture requires absolute temporary and web directories")
	}
	stopPath := filepath.Join(dir, "stop")
	if _, err := os.Stat(stopPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("relay browser fixture requires a fresh temporary directory")
	}
	secret := os.Getenv("FRONTERA_PILOT_BROWSER_FIXTURE_SECRET")
	admin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	signal, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer signal.Close()
	var employee net.Listener
	if os.Getenv("FRONTERA_PILOT_BROWSER_EMPLOYEE_FIXTURE") == "1" {
		employee, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer employee.Close()
	}
	relay, err := startTestRelay()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.close()

	origin := &url.URL{Scheme: "http", Host: signal.Addr().String()}
	config := pilotConfig{signalListen: origin.Host, viewerOrigin: origin, relay: pilotLoopbackTURN}
	if os.Getenv("FRONTERA_PILOT_BROWSER_TLS_FIXTURE") == "1" {
		if employee != nil {
			t.Fatal("employee relay fixture uses separate loopback origins")
		}
		closeFrontend, tlsOrigin := newPilotTLSViewerFixture(signal.Addr().String())
		defer closeFrontend()
		origin = tlsOrigin
		// Deliberately bind a different trusted relay so Chromium must reject the loopback join.
		config.viewerOrigin, config.relay, config.relayIP = origin, pilotPrivateTURN, netip.MustParseAddr("100.64.10.1")
	}
	if employee != nil {
		config.employeeSignalListen = employee.Addr().String()
		config.employeeOrigin = &url.URL{Scheme: "http", Host: config.employeeSignalListen}
	}
	assets, err := readPilotAssets(web, pilotSecret{value: secret}, config)
	if err != nil {
		t.Fatal(err)
	}
	app := newService(origin, turnLoopback, "", relay)
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{device: "Front desk", business: "Example client", technician: "Test technician"},
	}
	pin := managed.MilepostScope{
		Destination: managed.Destination{TenantID: 11, ClientID: 21, AgentID: 31}, StaffID: 42,
	}
	var adapter http.Handler
	if employee == nil {
		adapter, err = managed.NewMilepostMediaHandler(secret, transport, pin)
	} else {
		adapter, err = managed.NewMilepostMediaHandlerWithAssignments(secret, transport, pin)
	}
	if err != nil {
		t.Fatal(err)
	}
	adminServer := newHTTPServer(pilotAdminHandler(admin.Addr().String(), adapter))
	signalServer := newHTTPServer(pilotSignalHandler(app, origin, assets))
	servers := []*http.Server{adminServer, signalServer}
	listeners := []net.Listener{admin, signal}
	if employee != nil {
		employeeAssets, err := readPilotViewerAssets(web, pilotSecret{value: secret}, config, true)
		if err != nil {
			t.Fatal(err)
		}
		servers = append(servers, newHTTPServer(pilotViewerHandler(app, config.employeeOrigin, employeeAssets, true)))
		listeners = append(listeners, employee)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go app.maintain(ctx)
	served := make(chan error, len(servers))
	for i, server := range servers {
		server.ErrorLog = log.New(io.Discard, "", 0)
		go func() { served <- server.Serve(listeners[i]) }()
	}
	defer func() {
		app.shutdown()
		for _, server := range servers {
			_ = server.Close()
		}
		deadline, stop := context.WithTimeout(context.Background(), 4*time.Second)
		defer stop()
		app.waitForSockets(deadline)
	}()

	readyPath := filepath.Join(dir, "ready")
	ready, err := os.OpenFile(readyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(readyPath)
	employeeOrigin := ""
	if config.employeeOrigin != nil {
		employeeOrigin = config.employeeOrigin.String()
	}
	err = json.NewEncoder(ready).Encode(struct {
		Admin    string `json:"admin"`
		Signal   string `json:"signal"`
		Employee string `json:"employee,omitempty"`
	}{"http://" + admin.Addr().String(), origin.String(), employeeOrigin})
	if err := errors.Join(err, ready.Close()); err != nil {
		t.Fatal(err)
	}

	deadline := time.NewTimer(130 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-served:
			t.Fatal("relay browser fixture listener stopped early")
		case <-deadline.C:
			t.Fatal("relay browser fixture timed out")
		case <-ticker.C:
			if _, err := os.Stat(stopPath); err == nil {
				return
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}

func newPilotTLSViewerFixture(signal string) (func(), *url.URL) {
	frontend := httptest.NewUnstartedServer(nil)
	port := strconv.Itoa(frontend.Listener.Addr().(*net.TCPAddr).Port)
	origin := &url.URL{Scheme: "https", Host: "pilot.example.test:" + port}
	upstream := &url.URL{Scheme: "http", Host: signal}
	transport := &http.Transport{}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(upstream)
			request.Out.Host = origin.Host
			if request.In.Method == http.MethodGet && request.In.RequestURI == "/frontera/ws" {
				request.Out.URL.Path = "/ws"
			}
		},
		Transport: transport,
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	frontend.Config.ErrorLog = proxy.ErrorLog
	frontend.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != origin.Host || r.TLS == nil || r.URL.IsAbs() {
			http.Error(w, "invalid test TLS origin", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/ws" ||
			(r.URL.Path == "/frontera/ws" && (r.Method != http.MethodGet || r.RequestURI != "/frontera/ws")) {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && r.URL.EscapedPath() == "/frontera.php" && r.URL.RawQuery == "" && !r.URL.ForceQuery {
			setResponseHeaders(w, origin)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><html lang=\"en\"><title>Managed TLS viewer test</title><body></body></html>")
			return
		}
		proxy.ServeHTTP(w, r)
	})
	frontend.StartTLS()
	return func() {
		frontend.Close()
		transport.CloseIdleConnections()
	}, origin
}
