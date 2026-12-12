package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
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
	assets, err := readPilotAssets(web, pilotSecret{value: secret})
	if err != nil {
		t.Fatal(err)
	}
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
	relay, err := startTestRelay()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.close()

	origin := &url.URL{Scheme: "http", Host: signal.Addr().String()}
	app := newService(origin, turnLoopback, "", relay)
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{device: "Front desk", business: "Example client", technician: "Test technician"},
	}
	pin := managed.MilepostScope{
		Destination: managed.Destination{TenantID: 11, ClientID: 21, AgentID: 31}, StaffID: 42,
	}
	adapter, err := managed.NewMilepostMediaHandler(secret, transport, pin)
	if err != nil {
		t.Fatal(err)
	}
	adminServer := newHTTPServer(pilotAdminHandler(admin.Addr().String(), adapter))
	signalServer := newHTTPServer(pilotSignalHandler(app, origin, assets))
	adminServer.ErrorLog = log.New(io.Discard, "", 0)
	signalServer.ErrorLog = adminServer.ErrorLog
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go app.maintain(ctx)
	served := make(chan error, 2)
	go func() { served <- adminServer.Serve(admin) }()
	go func() { served <- signalServer.Serve(signal) }()
	defer func() {
		app.shutdown()
		_ = adminServer.Close()
		_ = signalServer.Close()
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
	err = json.NewEncoder(ready).Encode(struct {
		Admin  string `json:"admin"`
		Signal string `json:"signal"`
	}{"http://" + admin.Addr().String(), origin.String()})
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
