package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const nativeOrigin = "https://frontera-host.invalid"

type options struct {
	listen   string
	origin   string
	web      string
	cert     string
	key      string
	testTURN bool

	viewerListen string
	viewerOrigin string
	viewerIP     string
	viewerIP6    string
	viewerLogin  string
	hostIP       string
	relayIP      string
	pilot        pilotOptions
}

func main() {
	if args := os.Args[1:]; requestsPilotFile(args) {
		os.Exit(runPilotFile(args, os.Stdout, requireLocalTailscaleIP))
	}

	var opt options
	flag.StringVar(&opt.listen, "listen", "127.0.0.1:0", "loopback or private IP and port")
	flag.StringVar(&opt.origin, "origin", "", "exact browser origin, required on a private LAN")
	flag.StringVar(&opt.web, "web", "", "built web directory")
	flag.StringVar(&opt.cert, "tls-cert", "", "TLS certificate path")
	flag.StringVar(&opt.key, "tls-key", "", "TLS private key path")
	flag.BoolVar(&opt.testTURN, "test-turn", true, "enable the local test TURN fixture on IPv4 loopback")
	flag.StringVar(&opt.viewerListen, "viewer-listen", "", "private viewer loopback backend address and port")
	flag.StringVar(&opt.viewerOrigin, "viewer-origin", "", "private Tailscale HTTPS viewer origin")
	flag.StringVar(&opt.viewerIP, "viewer-ip", "", "authorized viewer Tailscale IPv4")
	flag.StringVar(&opt.viewerIP6, "viewer-ip6", "", "optional authorized viewer Tailscale IPv6 for HTTPS")
	flag.StringVar(&opt.hostIP, "host-ip", "", "attended host Tailscale IPv4")
	flag.StringVar(&opt.relayIP, "relay-ip", "", "local Tailscale IPv4 for private TURN")
	flag.String(pilotFileFlag, "", "check an absolute owner-only private pilot JSON file with -web (add -pilot to start)")
	opt.pilot.addFlags(flag.CommandLine)
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "frontera: unexpected positional arguments")
		os.Exit(1)
	}
	if opt.pilot.enabled {
		mixed := false
		flag.Visit(func(setting *flag.Flag) {
			if setting.Name != "pilot" && setting.Name != "web" && !strings.HasPrefix(setting.Name, "pilot-") {
				mixed = true
			}
		})
		if mixed {
			fmt.Fprintln(os.Stderr, "frontera: pilot cannot use attended listener or pairing flags")
			os.Exit(1)
		}
	}
	opt.viewerLogin = os.Getenv(viewerLoginEnv)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, opt); err != nil {
		fmt.Fprintln(os.Stderr, "frontera:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, opt options) error {
	if opt.pilot.enabled {
		setup, failure := prepareManagedPilot(opt, nil)
		if failure != nil {
			return failure.err
		}
		return runManagedPilot(ctx, setup)
	}
	if opt.pilot != (pilotOptions{}) {
		return errors.New("pilot settings require -pilot")
	}
	ip, err := validateListen(opt)
	if err != nil {
		return err
	}
	pairing, err := validatePairing(opt)
	if err != nil {
		return err
	}
	scheme := "http"
	var tlsConfig *tls.Config
	if opt.cert != "" {
		pair, err := tls.LoadX509KeyPair(opt.cert, opt.key)
		if err != nil {
			return fmt.Errorf("unable to load TLS certificate and key: %w", err)
		}
		scheme = "https"
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	}

	listener, err := net.Listen("tcp", opt.listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	origin, err := browserOrigin(opt.origin, scheme, ip, port)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	listeners := []net.Listener{listener}
	if pairing != nil {
		viewerListener, err := net.Listen("tcp4", pairing.listen)
		if err != nil {
			return fmt.Errorf("listen for private viewer: %w", err)
		}
		defer viewerListener.Close()
		listeners = append(listeners, viewerListener)
	}

	var relay *testRelay
	if pairing != nil {
		relay, err = startPrivateRelay(pairing.relayIP, pairing.hostIP, pairing.viewerIP)
		if err != nil {
			return fmt.Errorf("start private TURN: %w", err)
		}
	} else if opt.testTURN && ip.Is4() && ip.IsLoopback() {
		relay, err = startTestRelay()
		if err != nil {
			return fmt.Errorf("start local TURN: %w", err)
		}
	}
	if relay != nil {
		defer relay.close()
	}
	app := newService(origin, ip, webDirectory(opt.web), relay)
	servers := []*http.Server{newHTTPServer(app)}
	if pairing != nil {
		app.pairing = newPairingState(*pairing)
		servers = append(servers, newHTTPServer(http.HandlerFunc(app.servePrivateViewer)))
	}
	maintenance, cancel := context.WithCancel(context.Background())
	defer cancel()
	go app.maintain(maintenance)
	serveErr := make(chan error, len(servers))
	for i, server := range servers {
		go func() { serveErr <- server.Serve(listeners[i]) }()
	}
	fmt.Fprintln(os.Stdout, origin.String())

	var runErr error
	select {
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
	case <-ctx.Done():
	}
	app.shutdown()
	for _, listener := range listeners {
		_ = listener.Close()
	}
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

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       20 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func validateListen(opt options) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(opt.listen)
	if err != nil {
		return netip.Addr{}, errors.New("listen must specify an IP address and port")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !(ip.IsLoopback() || ip.IsPrivate()) {
		return netip.Addr{}, errors.New("listen address must be an explicit loopback or private IP")
	}
	if (opt.cert == "") != (opt.key == "") {
		return netip.Addr{}, errors.New("TLS requires both -tls-cert and -tls-key")
	}
	if !ip.IsLoopback() && (opt.cert == "" || opt.origin == "") {
		return netip.Addr{}, errors.New("a private LAN requires TLS and an explicit -origin")
	}
	return ip, nil
}

func browserOrigin(raw string, scheme string, ip netip.Addr, port string) (*url.URL, error) {
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	if raw == "" {
		host := net.JoinHostPort(ip.String(), port)
		if port == defaultPort {
			host = ip.String()
			if ip.Is6() {
				host = "[" + host + "]"
			}
		}
		return &url.URL{Scheme: scheme, Host: host}, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != scheme || parsed.Hostname() == "" ||
		raw != scheme+"://"+strings.ToLower(parsed.Host) || strings.HasSuffix(parsed.Host, ":") ||
		strings.ContainsAny(parsed.Host, "*%") || raw == nativeOrigin {
		return nil, errors.New("origin must be an exact lower-case HTTP or HTTPS origin without a path")
	}
	originPort := parsed.Port()
	if originPort == defaultPort {
		return nil, errors.New("omit the default port from the browser origin")
	}
	if originPort == "" {
		originPort = defaultPort
	}
	if originPort != port {
		return nil, errors.New("browser origin port must match the listening port")
	}
	if scheme == "http" && parsed.Hostname() != "localhost" && parsed.Hostname() != ip.String() {
		return nil, errors.New("plain HTTP requires a loopback browser origin")
	}
	return parsed, nil
}

func webDirectory(explicit string) string {
	if explicit != "" {
		return explicit
	}
	defaultDir := filepath.Join("web", "dist")
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), defaultDir))
	}
	candidates = append(candidates, defaultDir, filepath.Join("..", defaultDir))
	for _, dir := range candidates {
		if info, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && info.Mode().IsRegular() {
			return dir
		}
	}
	return defaultDir
}
