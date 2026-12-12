package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Seckcey/frontera/server/internal/managed"
)

const (
	pilotDirect       = "direct"
	pilotLoopbackTURN = "loopback-test"
	pilotPrivateTURN  = "private"
	pilotSecretLength = 64
	pilotAssetLimit   = 1 << 20
)

type pilotOptions struct {
	enabled              bool
	adminListen          string
	signalListen         string
	viewerOrigin         string
	employeeSignalListen string
	employeeOrigin       string
	hostSignalListen     string
	hostOrigin           string
	secretFile           string
	scope                string
	relay                string
	viewerIP             string
	hostIP               string
	relayIP              string
}

func (p *pilotOptions) addFlags(flags *flag.FlagSet) {
	flags.BoolVar(&p.enabled, "pilot", false, "enable the private managed synthetic pilot")
	flags.StringVar(&p.adminListen, "pilot-admin-listen", "", "exact 127.0.0.1 admin address and port")
	flags.StringVar(&p.signalListen, "pilot-signal-listen", "", "exact 127.0.0.1 signaling address and port")
	flags.StringVar(&p.viewerOrigin, "pilot-viewer-origin", "", "exact pilot viewer origin")
	flags.StringVar(&p.employeeSignalListen, "pilot-employee-signal-listen", "", "distinct exact 127.0.0.1 employee signaling address and port")
	flags.StringVar(&p.employeeOrigin, "pilot-employee-origin", "", "exact assigned-computer viewer origin")
	hostOption := func(target *string) func(string) error {
		return func(value string) error {
			if value == "" {
				return errors.New("pilot host options require a nonempty value")
			}
			*target = value
			return nil
		}
	}
	flags.Func("pilot-host-signal-listen", "distinct exact 127.0.0.1 managed host signaling address and port", hostOption(&p.hostSignalListen))
	flags.Func("pilot-host-origin", "exact HTTPS Tailnet origin for the managed host signal listener", hostOption(&p.hostOrigin))
	flags.StringVar(&p.secretFile, "pilot-secret-file", "", "owner-only file containing the private broker secret")
	flags.StringVar(&p.scope, "pilot-scope", "", "JSON object with tenant_id, client_id, agent_id and staff_user_id")
	flags.StringVar(&p.relay, "pilot-relay", "", "direct, loopback-test or private (default direct)")
	flags.StringVar(&p.viewerIP, "pilot-viewer-ip", "", "private TURN viewer Tailscale IPv4")
	flags.StringVar(&p.hostIP, "pilot-host-ip", "", "private TURN host Tailscale IPv4")
	flags.StringVar(&p.relayIP, "pilot-relay-ip", "", "private TURN local Tailscale IPv4")
}

type pilotConfig struct {
	adminListen          string
	signalListen         string
	viewerOrigin         *url.URL
	employeeSignalListen string
	employeeOrigin       *url.URL
	hostSignalListen     string
	hostOrigin           *url.URL
	secretFile           string
	scope                managed.MilepostScope
	relay                string
	viewerIP             netip.Addr
	hostIP               netip.Addr
	relayIP              netip.Addr
}

func validatePilot(opt options) (pilotConfig, error) {
	p := opt.pilot
	if (opt.listen != "" && opt.listen != "127.0.0.1:0") || opt.origin != "" || opt.cert != "" || opt.key != "" ||
		opt.viewerListen != "" || opt.viewerOrigin != "" || opt.viewerIP != "" || opt.viewerIP6 != "" || opt.viewerLogin != "" || opt.hostIP != "" || opt.relayIP != "" {
		return pilotConfig{}, errors.New("pilot cannot use attended listener or pairing options")
	}
	adminPort, adminOK := pairingListenPort(p.adminListen)
	signalPort, signalOK := pairingListenPort(p.signalListen)
	if !adminOK || !signalOK || adminPort == signalPort {
		return pilotConfig{}, errors.New("pilot requires distinct explicit 127.0.0.1 admin and signaling ports")
	}
	if p.secretFile == "" {
		return pilotConfig{}, errors.New("pilot requires a secret file")
	}
	scope, err := parsePilotScope(p.scope)
	if err != nil {
		return pilotConfig{}, err
	}
	config := pilotConfig{
		adminListen: p.adminListen, signalListen: p.signalListen, secretFile: p.secretFile,
		scope: scope, relay: p.relay,
	}
	if config.relay == "" {
		config.relay = pilotDirect
	}
	switch config.relay {
	case pilotDirect, pilotLoopbackTURN:
		if p.viewerIP != "" || p.hostIP != "" || p.relayIP != "" || p.viewerOrigin != "http://"+p.signalListen {
			return pilotConfig{}, errors.New("direct and loopback-test modes require the exact plain HTTP signaling origin and no Tailscale relay addresses")
		}
		config.viewerOrigin = &url.URL{Scheme: "http", Host: p.signalListen}
	case pilotPrivateTURN:
		config.viewerOrigin, err = privatePilotViewerOrigin(p.viewerOrigin)
		if err != nil {
			return pilotConfig{}, err
		}
		config.viewerIP, _ = netip.ParseAddr(p.viewerIP)
		config.hostIP, _ = netip.ParseAddr(p.hostIP)
		config.relayIP, _ = netip.ParseAddr(p.relayIP)
		if p.viewerIP != config.viewerIP.String() || p.hostIP != config.hostIP.String() || p.relayIP != config.relayIP.String() ||
			config.viewerIP == config.hostIP || validatePrivateRelayAddresses(config.relayIP, config.hostIP, config.viewerIP) != nil {
			return pilotConfig{}, errors.New("private pilot TURN requires distinct canonical Tailscale IPv4 addresses for relay, host and viewer")
		}
	default:
		return pilotConfig{}, errors.New("invalid pilot relay mode")
	}
	if p.employeeSignalListen != "" || p.employeeOrigin != "" {
		port, ok := pairingListenPort(p.employeeSignalListen)
		if !ok || port == adminPort || port == signalPort || p.employeeOrigin == "" {
			return pilotConfig{}, errors.New("employee pilot requires its own explicit 127.0.0.1 signaling port and viewer origin")
		}
		if config.relay == pilotPrivateTURN {
			config.employeeOrigin, err = privatePilotViewerOrigin(p.employeeOrigin)
		} else if p.employeeOrigin == "http://"+p.employeeSignalListen {
			config.employeeOrigin, err = browserOrigin(p.employeeOrigin, "http", turnLoopback, strconv.FormatUint(port, 10))
		}
		if err != nil || config.employeeOrigin == nil || config.employeeOrigin.String() == config.viewerOrigin.String() {
			return pilotConfig{}, errors.New("employee pilot requires a distinct exact viewer origin for its relay mode")
		}
		config.employeeSignalListen = p.employeeSignalListen
	}
	if p.hostSignalListen != "" || p.hostOrigin != "" {
		port, ok := pairingListenPort(p.hostSignalListen)
		if !p.enabled || config.relay != pilotPrivateTURN || !ok || port == adminPort || port == signalPort ||
			p.hostSignalListen == config.employeeSignalListen {
			return pilotConfig{}, errors.New("pilot host requires private relay mode and a distinct explicit 127.0.0.1 signaling port")
		}
		origin, err := privatePilotViewerOrigin(p.hostOrigin)
		if err != nil || !validViewerDomain(origin.Hostname()) || p.hostOrigin == p.viewerOrigin || p.hostOrigin == p.employeeOrigin {
			return pilotConfig{}, errors.New("pilot host requires a distinct canonical HTTPS Tailnet origin")
		}
		config.hostSignalListen, config.hostOrigin = p.hostSignalListen, origin
	}
	return config, nil
}

func parsePilotScope(raw string) (managed.MilepostScope, error) {
	invalid := errors.New("pilot scope must contain exactly four positive integer IDs: tenant_id, client_id, agent_id and staff_user_id")
	if len(raw) > 512 || !utf8.ValidString(raw) {
		return managed.MilepostScope{}, invalid
	}
	fields, err := readObject(strings.NewReader(raw))
	if err != nil || len(fields) != 4 {
		return managed.MilepostScope{}, invalid
	}
	var ids [4]int64
	for i, field := range [...]string{"tenant_id", "client_id", "agent_id", "staff_user_id"} {
		if json.Unmarshal(fields[field], &ids[i]) != nil || ids[i] <= 0 {
			return managed.MilepostScope{}, invalid
		}
	}
	return managed.MilepostScope{
		Destination: managed.Destination{TenantID: ids[0], ClientID: ids[1], AgentID: ids[2]},
		StaffID:     managed.StaffID(ids[3]),
	}, nil
}

const pilotDNSLabel = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`

var pilotDNSName = regexp.MustCompile(`^(?:` + pilotDNSLabel + `\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func privatePilotViewerOrigin(raw string) (*url.URL, error) {
	invalid := errors.New("private pilot requires an exact non-loopback HTTPS viewer origin")
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, invalid
	}
	host := parsed.Hostname()
	ip, _ := netip.ParseAddr(host)
	if len(host) > 253 || (!pilotDNSName.MatchString(host) && !isTailscaleIPv4(ip)) {
		return nil, invalid
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || port != strconv.FormatUint(number, 10) {
		return nil, invalid
	}
	return browserOrigin(raw, "https", turnLoopback, port)
}

type pilotSecret struct {
	value string
	info  os.FileInfo
}

func readPilotSecret(path string) (pilotSecret, error) {
	file, err := openPilotSecret(path)
	if err != nil {
		return pilotSecret{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return pilotSecret{}, errors.New("cannot inspect pilot secret file")
	}
	data, err := io.ReadAll(io.LimitReader(file, pilotSecretLength+2))
	if err != nil {
		return pilotSecret{}, errors.New("cannot read pilot secret file")
	}
	value := strings.TrimSuffix(string(data), "\n")
	var decoded [pilotSecretLength / 2]byte
	if len(value) != pilotSecretLength || value != strings.ToLower(value) {
		return pilotSecret{}, errors.New("pilot secret must contain 64 lowercase hexadecimal digits")
	}
	if _, err := hex.Decode(decoded[:], []byte(value)); err != nil || decoded == [pilotSecretLength / 2]byte{} {
		return pilotSecret{}, errors.New("pilot secret must contain a nonzero 32-byte key")
	}
	return pilotSecret{value: value, info: info}, nil
}

func readPilotAssets(dir string, secret pilotSecret, config pilotConfig) (map[string][]byte, error) {
	return readPilotViewerAssets(dir, secret, config, false)
}

func readPilotViewerAssets(dir string, secret pilotSecret, config pilotConfig, employee bool, privateFiles ...os.FileInfo) (map[string][]byte, error) {
	origin, listen := config.viewerOrigin, config.signalListen
	if employee {
		origin, listen = config.employeeOrigin, config.employeeSignalListen
	}
	if origin == nil {
		return nil, errors.New("pilot viewer assets require an exact viewer origin")
	}
	viewer := "managed.js"
	var relayIP string
	switch config.relay {
	case pilotDirect, pilotLoopbackTURN:
		if _, ok := pairingListenPort(listen); !ok || origin.String() != "http://"+listen {
			return nil, errors.New("local pilot viewer assets require the exact loopback origin")
		}
		if config.relay == pilotLoopbackTURN {
			relayIP = turnLoopback.String()
		}
	case pilotPrivateTURN:
		if _, err := privatePilotViewerOrigin(origin.String()); err != nil || !isTailscaleIPv4(config.relayIP) {
			return nil, errors.New("private pilot viewer assets require the exact HTTPS origin and Tailscale relay IPv4")
		}
		relayIP = config.relayIP.String()
	default:
		return nil, errors.New("invalid pilot viewer mode")
	}
	if relayIP != "" || employee || config.employeeOrigin != nil {
		viewer = "managed-relay.js"
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cannot open pilot viewer assets directory")
	}
	defer root.Close()
	assets := make(map[string][]byte, 3)
	for _, name := range []string{viewer, "managed.css"} {
		data, err := readPilotAsset(root, name, secret, privateFiles...)
		if err != nil {
			return nil, err
		}
		assets["/frontera/"+name] = data
	}
	if viewer == "managed-relay.js" {
		args := []string{origin.String()}
		if relayIP != "" {
			args = append(args, relayIP)
		}
		bind := "bindManagedRelayViewer"
		if employee {
			bind = "bindManagedEmployeeViewer"
		} else if relayIP == "" {
			bind = "bindManagedDirectViewer"
		}
		binding, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		assets["/frontera/managed.js"] = []byte("import { " + bind + " } from '/frontera/managed-relay.js';\n" +
			"export const startManagedViewer = " + bind + "(..." + string(binding) + ");\n")
	}
	return assets, nil
}

func readPilotAsset(root *os.Root, name string, secret pilotSecret, privateFiles ...os.FileInfo) ([]byte, error) {
	invalid := errors.New("pilot requires regular managed viewer assets separate from its secret")
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || os.SameFile(info, secret.info) {
		return nil, invalid
	}
	for _, privateFile := range privateFiles {
		if os.SameFile(info, privateFile) {
			return nil, invalid
		}
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(file, pilotAssetLimit+1))
	if err != nil || len(data) == 0 || len(data) > pilotAssetLimit || bytes.Contains(data, []byte(secret.value)) {
		return nil, invalid
	}
	return data, nil
}

func pilotLoopbackRequest(r *http.Request, host string) bool {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && remote.Addr() == turnLoopback && r.Host == host && r.TLS == nil &&
		!r.URL.IsAbs() && r.URL.Host == "" && r.URL.Opaque == "" && r.URL.EscapedPath() == r.URL.Path
}

func pilotAdminHandler(address string, adapter http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !pilotLoopbackRequest(r, address) || len(r.Header.Values("Origin")) != 0 || hasForwardingHeaders(r.Header, true) {
			http.Error(w, "invalid admin request", http.StatusForbidden)
			return
		}
		adapter.ServeHTTP(w, r)
	})
}

func pilotHostSignalHandler(app *service, origin *url.URL) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !pilotLoopbackRequest(r, origin.Host) || hasForwardingHeaders(r.Header, true) || !allowsOrigin(r, nativeOrigin) {
			http.Error(w, "invalid host signaling request", http.StatusForbidden)
			return
		}
		if !allowRequestPath(w, r) {
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/ws" || r.RequestURI != "/ws" {
			http.NotFound(w, r)
			return
		}
		app.serveSocket(w, r, managedHostSocket, nativeOrigin)
	})
}

func pilotSignalHandler(app *service, origin *url.URL, assets map[string][]byte) http.Handler {
	return pilotViewerHandler(app, origin, assets, false)
}

func pilotViewerHandler(app *service, origin *url.URL, assets map[string][]byte, employee bool) http.Handler {
	return pilotViewerRoutes(app, origin, assets, employee, !employee)
}

func pilotViewerRoutes(app *service, origin *url.URL, assets map[string][]byte, employee, allowNativeHost bool) http.Handler {
	viewerOrigin := origin.String()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setResponseHeaders(w, origin)
		if !pilotLoopbackRequest(r, origin.Host) ||
			(employee && len(r.Header.Values("Origin")) != 0 && !allowsOrigin(r, viewerOrigin)) {
			http.Error(w, "invalid signaling request", http.StatusForbidden)
			return
		}
		if !allowRequestPath(w, r) {
			return
		}
		if r.URL.Path == "/ws" {
			switch {
			case employee:
				app.serveSocket(w, r, assignedViewerSocket, viewerOrigin)
			case allowNativeHost && allowsOrigin(r, nativeOrigin):
				app.serveSocket(w, r, managedHostSocket, nativeOrigin)
			default:
				app.serveSocket(w, r, managedViewerSocket, viewerOrigin)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/ready":
			if employee {
				http.NotFound(w, r)
				return
			}
			app.mu.Lock()
			ready := !app.closing
			app.mu.Unlock()
			status := http.StatusOK
			if !ready {
				status = http.StatusServiceUnavailable
			}
			writeJSON(w, status, struct {
				Ready bool `json:"ready"`
			}{ready})
		case "/frontera/managed.js", "/frontera/managed-relay.js", "/frontera/managed.css":
			asset, available := assets[r.URL.Path]
			if !available {
				http.NotFound(w, r)
				return
			}
			name := strings.TrimPrefix(r.URL.Path, "/frontera/")
			mime := "text/javascript; charset=utf-8"
			if name == "managed.css" {
				mime = "text/css; charset=utf-8"
			}
			w.Header().Set("Content-Type", mime)
			http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(asset))
		default:
			http.NotFound(w, r)
		}
	})
}

func bindPilotListeners(config pilotConfig) ([]net.Listener, error) {
	targets := []struct{ name, address string }{
		{"admin", config.adminListen}, {"signaling", config.signalListen},
	}
	if config.employeeOrigin != nil {
		targets = append(targets, struct{ name, address string }{"employee signaling", config.employeeSignalListen})
	}
	if config.hostOrigin != nil {
		targets = append(targets, struct{ name, address string }{"host signaling", config.hostSignalListen})
	}
	listeners := make([]net.Listener, 0, len(targets))
	for _, target := range targets {
		listener, err := net.Listen("tcp4", target.address)
		if err != nil {
			for _, bound := range listeners {
				_ = bound.Close()
			}
			return nil, errors.New("cannot bind pilot " + target.name + " listener")
		}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func pilotHTTPServers(config pilotConfig, app *service, adapter http.Handler, assets, employeeAssets map[string][]byte) []*http.Server {
	servers := []*http.Server{
		newHTTPServer(pilotAdminHandler(config.adminListen, adapter)),
		newHTTPServer(pilotViewerRoutes(app, config.viewerOrigin, assets, false, config.hostOrigin == nil)),
	}
	if config.employeeOrigin != nil {
		servers = append(servers, newHTTPServer(pilotViewerHandler(app, config.employeeOrigin, employeeAssets, true)))
	}
	if config.hostOrigin != nil {
		servers = append(servers, newHTTPServer(pilotHostSignalHandler(app, config.hostOrigin)))
	}
	return servers
}

type pilotSetup struct {
	config                 pilotConfig
	secret                 string
	assets, employeeAssets map[string][]byte
}

type pilotSetupFailure struct {
	stage string
	err   error
}

func prepareManagedPilot(opt options, profile os.FileInfo) (pilotSetup, *pilotSetupFailure) {
	config, err := validatePilot(opt)
	if err != nil {
		return pilotSetup{}, &pilotSetupFailure{"configuration", err}
	}
	secret, err := readPilotSecret(config.secretFile)
	if err != nil {
		return pilotSetup{}, &pilotSetupFailure{"secret", err}
	}
	if profile != nil && os.SameFile(profile, secret.info) {
		return pilotSetup{}, &pilotSetupFailure{"secret", errors.New("pilot file and secret must be separate")}
	}
	web := webDirectory(opt.web)
	assets, err := readPilotViewerAssets(web, secret, config, false, profile)
	if err != nil {
		return pilotSetup{}, &pilotSetupFailure{"assets", err}
	}
	var employeeAssets map[string][]byte
	if config.employeeOrigin != nil {
		employeeAssets, err = readPilotViewerAssets(web, secret, config, true, profile)
		if err != nil {
			return pilotSetup{}, &pilotSetupFailure{"assets", err}
		}
	}
	return pilotSetup{config: config, secret: secret.value, assets: assets, employeeAssets: employeeAssets}, nil
}

func runManagedPilot(ctx context.Context, setup pilotSetup) error {
	config := setup.config
	listeners, err := bindPilotListeners(config)
	if err != nil {
		return err
	}
	for _, listener := range listeners {
		defer listener.Close()
	}

	var relay *testRelay
	switch config.relay {
	case pilotLoopbackTURN:
		relay, err = startTestRelay()
	case pilotPrivateTURN:
		relay, err = startPrivateRelay(config.relayIP, config.hostIP, config.viewerIP)
	}
	if err != nil {
		return errors.New("cannot start the configured pilot TURN relay")
	}
	if relay != nil {
		defer relay.close()
	}
	app := newService(config.viewerOrigin, turnLoopback, "", relay)
	transport := managedMediaTransport{
		app: app, identity: managedIdentity{device: "Front desk", business: "Example client", technician: "Test technician"},
	}
	var adapter http.Handler
	if config.employeeOrigin != nil {
		adapter, err = managed.NewMilepostMediaHandlerWithAssignments(setup.secret, transport, config.scope)
	} else {
		adapter, err = managed.NewMilepostMediaHandler(setup.secret, transport, config.scope)
	}
	if err != nil {
		return err
	}
	servers := pilotHTTPServers(config, app, adapter, setup.assets, setup.employeeAssets)
	maintenance, cancel := context.WithCancel(context.Background())
	defer cancel()
	go app.maintain(maintenance)
	served := make(chan error, len(servers))
	for i, server := range servers {
		server.ErrorLog = log.New(io.Discard, "", 0)
		go func() { served <- server.Serve(listeners[i]) }()
	}

	var runErr error
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = errors.New("pilot listener stopped unexpectedly")
		}
	case <-ctx.Done():
	}
	app.shutdown()
	deadline, stop := context.WithTimeout(context.Background(), 7*time.Second)
	defer stop()
	for _, server := range servers {
		if err := server.Shutdown(deadline); err != nil {
			_ = server.Close()
		}
	}
	app.waitForSockets(deadline)
	return runErr
}
