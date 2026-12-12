package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/coder/websocket"
)

func TestPilotEmployeeConfiguration(t *testing.T) {
	base := options{pilot: pilotOptions{
		enabled: true, adminListen: "127.0.0.1:4040", signalListen: "127.0.0.1:4041",
		secretFile: "secret", scope: testPilotScope, viewerOrigin: "http://127.0.0.1:4041",
		employeeSignalListen: "127.0.0.1:4042", employeeOrigin: "http://127.0.0.1:4042",
	}}
	for _, mode := range []string{pilotDirect, pilotLoopbackTURN, pilotPrivateTURN} {
		opt := base
		opt.pilot.relay = mode
		if mode == pilotPrivateTURN {
			opt.pilot.viewerOrigin, opt.pilot.employeeOrigin = "https://pilot.example.test:8443", "https://employee.example.test"
			opt.pilot.relayIP, opt.pilot.hostIP, opt.pilot.viewerIP = "100.64.10.1", "100.64.10.2", "100.64.10.3"
		}
		config, err := validatePilot(opt)
		if err != nil || config.employeeSignalListen != opt.pilot.employeeSignalListen ||
			config.employeeOrigin.String() != opt.pilot.employeeOrigin {
			t.Fatalf("valid employee %s configuration was rejected", mode)
		}
		for _, invalid := range []struct{ listen, origin string }{
			{"", opt.pilot.employeeOrigin}, {opt.pilot.employeeSignalListen, ""},
			{opt.pilot.adminListen, opt.pilot.employeeOrigin}, {opt.pilot.signalListen, opt.pilot.employeeOrigin},
			{"0.0.0.0:4042", opt.pilot.employeeOrigin}, {"127.0.0.2:4042", opt.pilot.employeeOrigin},
			{"127.0.0.1:0", opt.pilot.employeeOrigin}, {"127.0.0.1:04042", opt.pilot.employeeOrigin},
			{opt.pilot.employeeSignalListen, opt.pilot.viewerOrigin}, {opt.pilot.employeeSignalListen, nativeOrigin},
			{opt.pilot.employeeSignalListen, opt.pilot.employeeOrigin + "/portal/frontera.php"},
			{opt.pilot.employeeSignalListen, opt.pilot.employeeOrigin + "?test=1"},
			{"127.0.0.1:80", "http://127.0.0.1:80"},
		} {
			config := opt
			config.pilot.employeeSignalListen, config.pilot.employeeOrigin = invalid.listen, invalid.origin
			if _, err := validatePilot(config); err == nil {
				t.Fatalf("%s enabled an invalid employee listener or origin", mode)
			}
		}
		opt.pilot.employeeSignalListen, opt.pilot.employeeOrigin = "", ""
		stock, err := validatePilot(opt)
		if err != nil || stock.employeeOrigin != nil || stock.employeeSignalListen != "" {
			t.Fatalf("%s enabled an employee listener without configuration", mode)
		}
	}
}

func TestPilotEmployeeListenerRollback(t *testing.T) {
	reserve := func() net.Listener {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal("cannot reserve a loopback test port")
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	admin, staff, employee := reserve(), reserve(), reserve()
	config := pilotConfig{
		adminListen: admin.Addr().String(), signalListen: staff.Addr().String(), employeeSignalListen: employee.Addr().String(),
		employeeOrigin: &url.URL{Scheme: "http", Host: employee.Addr().String()},
	}
	_ = admin.Close()
	_ = staff.Close()
	listeners, err := bindPilotListeners(config)
	for _, listener := range listeners {
		_ = listener.Close()
	}
	if len(listeners) != 0 || err == nil || err.Error() != "cannot bind pilot employee signaling listener" {
		t.Fatal("occupied employee port did not fail startup at the expected listener")
	}
	for _, address := range []string{config.adminListen, config.signalListen} {
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal("failed employee bind left a previously opened listener behind")
		}
		_ = listener.Close()
	}
	_ = employee.Close()
	listeners, err = bindPilotListeners(config)
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	if err != nil || len(listeners) != 3 {
		t.Fatal("pilot did not bind all three loopback listeners")
	}
}

func TestPilotEmployeeAssetBinding(t *testing.T) {
	dir := t.TempDir()
	for _, asset := range []string{"managed-relay.js", "managed.css"} {
		if err := os.WriteFile(filepath.Join(dir, asset), []byte("synthetic asset"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config := pilotConfig{
		relay: pilotDirect, signalListen: "127.0.0.1:4041", employeeSignalListen: "127.0.0.1:4042",
		viewerOrigin:   &url.URL{Scheme: "http", Host: "127.0.0.1:4041"},
		employeeOrigin: &url.URL{Scheme: "http", Host: "127.0.0.1:4042"},
	}
	for _, mode := range []string{pilotDirect, pilotLoopbackTURN} {
		config.relay = mode
		for _, employee := range []bool{false, true} {
			assets, err := readPilotViewerAssets(dir, pilotSecret{value: managedTestSecret}, config, employee)
			if err != nil || len(assets) != 3 || string(assets["/frontera/managed-relay.js"]) != "synthetic asset" {
				t.Fatal("pilot did not load the exact packaged runtime and stylesheet")
			}
			binding, origin := "bindManagedDirectViewer", config.viewerOrigin
			if mode == pilotLoopbackTURN {
				binding = "bindManagedRelayViewer"
			}
			if employee {
				binding, origin = "bindManagedEmployeeViewer", config.employeeOrigin
			}
			args := []string{origin.String()}
			if mode == pilotLoopbackTURN {
				args = append(args, "127.0.0.1")
			}
			encoded, _ := json.Marshal(args)
			want := "import { " + binding + " } from '/frontera/managed-relay.js';\n" +
				"export const startManagedViewer = " + binding + "(..." + string(encoded) + ");\n"
			if string(assets["/frontera/managed.js"]) != want {
				t.Fatal("pilot bootstrap did not pin the proper origin, viewer path binding and network mode")
			}
		}
	}
}

func TestPilotEmployeeSignalingIsolation(t *testing.T) {
	admin, staff, employee := httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil), httptest.NewUnstartedServer(nil)
	origin := func(server *httptest.Server) *url.URL {
		return &url.URL{Scheme: "http", Host: server.Listener.Addr().String()}
	}
	app := newService(origin(staff), turnLoopback, "", nil)
	t.Cleanup(func() {
		app.shutdown()
		admin.Close()
		staff.Close()
		employee.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		app.waitForSockets(ctx)
	})
	pin := managed.MilepostScope{Destination: managed.Destination{TenantID: 11, ClientID: 21, AgentID: 31}, StaffID: 42}
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{device: "Front desk", business: "Example client", technician: "Test technician"},
	}
	broker, err := managed.NewMilepostMediaHandlerWithAssignments(managedTestSecret, transport, pin)
	if err != nil {
		t.Fatal(err)
	}
	admin.Config.Handler = pilotAdminHandler(origin(admin).Host, broker)
	staff.Config.Handler = pilotSignalHandler(app, origin(staff), nil)
	employee.Config.Handler = pilotViewerHandler(app, origin(employee), map[string][]byte{
		"/frontera/managed.js": []byte("export {};"), "/frontera/managed.css": []byte("body{}"),
	}, true)
	for _, server := range []*httptest.Server{admin, staff, employee} {
		server.Start()
		server.Client().Timeout = 5 * time.Second
	}
	staffLab, employeeLab := &lab{app: app, server: staff}, &lab{app: app, server: employee}
	device := newManagedDeviceFixture(t, &lab{server: admin, app: app})

	for path, status := range map[string]int{
		"/ready": 404, "/v1/milepost": 404, "/api/sessions": 404, "/portal/frontera.php": 404, "/frontera.php": 404,
		"/frontera/managed-host.js": 404, "/frontera/lab-host": 404, "/frontera/managed.js": 200,
		"/frontera/%6danaged.js": 403, "/frontera/managed.js?": 400, "/frontera/managed.css": 200,
	} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, employee.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+managedTestSecret)
		pilotHTTP(t, employee, request, status)
	}
	for _, origin := range []string{staff.URL, nativeOrigin, "http://outside.invalid", ""} {
		if peer, status := employeeLab.socket(t, "/ws", origin); peer != nil || status != http.StatusForbidden {
			t.Fatal("employee listener accepted an unpinned origin")
		}
	}
	if peer, status := staffLab.socket(t, "/ws", employee.URL); peer != nil || status != http.StatusForbidden {
		t.Fatal("staff listener accepted the employee browser origin")
	}
	reject := func(l *lab, origin, id, role, key string) {
		t.Helper()
		peer := l.connect(t, origin)
		send(t, peer, joinData(id, role, key))
		receive(t, peer, "error")
		expectClose(t, peer)
	}
	connect := func(l *lab, id, hostKey, viewerKey string, identity managedIdentity) (*websocket.Conn, *websocket.Conn) {
		t.Helper()
		host, viewer := staffLab.connect(t, nativeOrigin), l.connect(t, l.server.URL)
		send(t, host, joinData(id, "host", hostKey))
		send(t, viewer, joinData(id, "viewer", viewerKey))
		for _, peer := range []*websocket.Conn{host, viewer} {
			joined := receive(t, peer, "joined")
			if joined.ID != id || joined.Technician != identity.technician || joined.Business != identity.business ||
				joined.Device != identity.device || joined.Relay || len(joined.ICEServers) != 0 {
				t.Fatal("pilot did not return the exact join identity for the authorized session")
			}
			receive(t, peer, "ready")
		}
		return host, viewer
	}
	attempt, signature := device.connectAndSign(t)
	id, hostKey := managedKeyResponse(t, device.call(t, "prove_media", map[string]any{"signature": signature}), "host_key")
	staffScope := map[string]any{"attempt": attempt}
	_, viewerKey := managedKeyResponse(t, device.call(t, "viewer", staffScope), "viewer_key")
	reject(employeeLab, employee.URL, id, "viewer", viewerKey)
	host, viewer := connect(staffLab, id, hostKey, viewerKey, transport.identity)
	stop := device.stopAsync(t, staffScope)
	confirmPilotStop(t, host, viewer)
	wantManagedStop(t, stop, "stop_confirmed")

	authority := strings.Repeat("b5", sha256.Size)
	scope := map[string]any{"authority": authority, "expires_at": time.Now().Add(time.Minute).Unix()}
	poll := func() map[string]any {
		return device.call(t, "wfh_poll", nil)
	}
	if state := poll()["state"]; state != "registered" {
		t.Fatal("the same enrolled key did not register in the employee lane")
	}
	pending := device.call(t, "wfh_connect", scope)
	if attempt, ok := pending["attempt"].(string); pending["state"] == "pending" && ok {
		scope["attempt"] = attempt
	} else {
		t.Fatal("employee attempt was not created")
	}
	challenge := poll()
	transcript, _ := challenge["challenge"].(string)
	raw, err := hex.DecodeString(transcript)
	const employeeDomain = "frontera-employee-device-proof-v1\x00"
	if err != nil || len(raw) != len(employeeDomain)+145 || string(raw[:len(employeeDomain)]) != employeeDomain ||
		challenge["state"] != "challenge" || challenge["authority"] != authority {
		t.Fatal("the employee device did not get the enrolled launch challenge")
	}
	digest := sha256.Sum256(raw)
	r, s, err := ecdsa.Sign(rand.Reader, device.deviceKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var proof [64]byte
	r.FillBytes(proof[:32])
	s.FillBytes(proof[32:])
	id, hostKey = managedKeyResponse(t, device.call(t, "wfh_prove_media", map[string]any{
		"authority": authority, "signature": hex.EncodeToString(proof[:]),
	}), "host_key")
	_, viewerKey = managedKeyResponse(t, device.call(t, "wfh_viewer", scope), "viewer_key")
	reject(staffLab, staff.URL, id, "viewer", viewerKey)
	reject(employeeLab, employee.URL, id, "host", hostKey)
	host, viewer = connect(employeeLab, id, hostKey, viewerKey, managedIdentity{
		technician: "Employee", business: "Work from home", device: "Assigned computer",
	})

	request, err := device.request(t.Context(), "wfh_stop", scope)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan managedStopResult, 1)
	go func() {
		reply, err := device.sendRequest(request)
		stopped <- managedStopResult{reply: reply, err: err}
	}()
	confirmPilotStop(t, host, viewer)
	wantManagedStop(t, stopped, "stop_confirmed")
	device.wantState(t, "wfh_viewer", "unavailable", scope)
	reject(employeeLab, employee.URL, id, "viewer", viewerKey)
}
