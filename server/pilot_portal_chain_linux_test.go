package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/coder/websocket"
	"golang.org/x/sys/unix"
)

func portalChainPort(t *testing.T, value string) int {
	t.Helper()
	port, err := strconv.Atoi(value)
	if err != nil || port < 1024 || port > 65535 || strconv.Itoa(port) != value {
		t.Fatal("expected one canonical unprivileged portal-chain port")
	}
	return port
}

func portalChainAdminPort(t *testing.T) int {
	t.Helper()
	// The launcher sends one line after both tiers are ready. Poll the pipe
	// so the test neither overreads beyond that line nor waits indefinitely.
	deadline := time.Now().Add(25 * time.Second)
	var line [6]byte
	poll := []unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}
	for i := range line {
		for {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				t.Fatal("timed out waiting for the admin client link")
			}
			count, err := unix.Poll(poll, int((remaining+time.Millisecond-1)/time.Millisecond))
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || count != 1 || poll[0].Revents&unix.POLLIN == 0 {
				t.Fatal("did not receive the admin client port line")
			}
			break
		}
		if n, err := os.Stdin.Read(line[i : i+1]); err != nil || n != 1 {
			t.Fatal("could not read the admin client port line")
		}
		if line[i] == '\n' {
			return portalChainPort(t, string(line[:i]))
		}
	}
	t.Fatal("admin client port line exceeds its bound")
	return 0
}

func portalChainCA(t *testing.T) *x509.CertPool {
	t.Helper()
	path := os.Getenv("FRONTERA_PORTAL_CA")
	resolved, err := filepath.EvalSymlinks(path)
	if !strings.HasPrefix(path, "/tmp/") || filepath.Clean(path) != path || err != nil || resolved != path {
		t.Fatal("expected an absolute synthetic CA file under /tmp")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		t.Fatal("expected a small regular synthetic CA file")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal("could not open the synthetic CA")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	block, rest := pem.Decode(data)
	if err != nil || len(data) > 64<<10 || block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("expected one synthetic CA certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || cert.CheckSignatureFrom(cert) != nil {
		t.Fatal("invalid synthetic CA certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func portalChainClient(t *testing.T, roots *x509.CertPool, target string, http2 bool, origins ...*url.URL) *http.Client {
	t.Helper()
	dialer := net.Dialer{Timeout: 2 * time.Second}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(http2)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		Protocols:       protocols,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			for _, origin := range origins {
				if address == origin.Host {
					return dialer.DialContext(ctx, "tcp4", target)
				}
			}
			return nil, errors.New("unexpected portal-chain destination")
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func portalChainHostTLS(t *testing.T, origin *url.URL, backend string) *http.Client {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("could not generate a synthetic native TLS key")
	}
	certSpec := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{origin.Hostname()},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, certSpec, certSpec, &key.PublicKey, key)
	if err != nil {
		t.Fatal("could not create a synthetic native TLS certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("could not parse the synthetic native TLS certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
	})
	if err != nil {
		t.Fatal("could not start the synthetic native TLS terminator")
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		var peers sync.WaitGroup
		defer peers.Wait()
		for {
			inbound, err := listener.Accept()
			if err != nil {
				return
			}
			peers.Go(func() { portalChainForward(ctx, inbound, backend) })
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("synthetic native TLS terminator did not stop")
		}
	})
	return portalChainClient(t, roots, listener.Addr().String(), false, origin)
}

func portalChainForward(ctx context.Context, inbound net.Conn, backend string) {
	defer inbound.Close()
	dialer := net.Dialer{Timeout: 2 * time.Second}
	outbound, err := dialer.DialContext(ctx, "tcp4", backend)
	if err != nil {
		return
	}
	defer outbound.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = inbound.Close()
		_ = outbound.Close()
	})
	defer stop()
	deadline := time.Now().Add(18 * time.Second)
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
	<-copied
}

func portalChainAssets(t *testing.T, client *http.Client, origin *url.URL, binding string, ip netip.Addr, assets map[string][]byte) {
	t.Helper()
	const managedAsset = "/frontera/managed.js"
	bootstrap := fmt.Sprintf("import { %s } from '/frontera/managed-relay.js';\nexport const startManagedViewer = %s(...[%q,%q]);\n",
		binding, binding, origin.String(), ip.String())
	for _, path := range []string{managedAsset, "/frontera/managed-relay.js", "/frontera/managed.css"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.String()+path, nil)
		if err != nil {
			t.Fatal("could not prepare the HTTPS asset request")
		}
		want := assets[path]
		if path != "/frontera/managed.css" {
			req.Header.Set("Origin", origin.String())
		}
		if path == managedAsset {
			want = []byte(bootstrap)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("verified portal asset request failed")
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, pilotAssetLimit+1))
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || !bytes.Equal(data, want) {
			t.Fatalf("portal HTTPS asset failed the expected binding or byte check for %s (HTTP %d)", path, resp.StatusCode)
		}
	}
}

func portalChainSocket(t *testing.T, client *http.Client, target *url.URL, path, origin string, want int) *websocket.Conn {
	t.Helper()
	address := &url.URL{Scheme: "wss", Host: target.Host, Path: path}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	socket, reply, err := websocket.Dial(ctx, address.String(), &websocket.DialOptions{
		HTTPClient: client, HTTPHeader: http.Header{"Origin": {origin}},
	})
	if socket != nil {
		t.Cleanup(func() { _ = socket.CloseNow() })
	}
	if reply == nil {
		t.Fatal("could not reach the verified signaling route")
	}
	if reply.Body != nil {
		_ = reply.Body.Close()
	}
	if reply.StatusCode != want || (socket != nil && err == nil) != (want == http.StatusSwitchingProtocols) {
		t.Fatalf("got signaling status %d, want %d", reply.StatusCode, want)
	}
	return socket
}

type portalChainGrant struct {
	session, hostKey, viewerKey string
	scope                       map[string]any
}

func portalChainAuthorize(t *testing.T, device *managedTestLab, prefix string) portalChainGrant {
	t.Helper()
	var scope, proof map[string]any
	if prefix == "" {
		attempt, signature := device.connectAndSign(t)
		scope, proof = map[string]any{"attempt": attempt}, map[string]any{"signature": signature}
		device.wantState(t, "prove_media", "unavailable", map[string]any{"signature": signature, "role": "admin"})
	} else {
		authority := strings.Repeat("b5", 32)
		scope = map[string]any{"authority": authority, "expires_at": time.Now().Add(time.Minute).Unix()}
		device.wantState(t, "wfh_poll", "registered", nil)
		pending := device.call(t, "wfh_connect", scope)
		attempt, _ := pending["attempt"].(string)
		if attempt == "" || pending["state"] != "pending" {
			t.Fatal("could not start the synthetic assigned attempt")
		}
		scope["attempt"] = attempt
		signature := signPilotHostAssignedChallenge(t, device, authority)
		device.wantState(t, "wfh_prove_media", "unavailable", map[string]any{
			"authority": strings.Repeat("c6", 32), "signature": signature,
		})
		proof = map[string]any{"authority": authority, "signature": signature}
	}
	device.wantState(t, prefix+"progress", "pending", scope)
	device.wantState(t, prefix+"viewer", "unavailable", scope)
	session, hostKey := managedKeyResponse(t, device.call(t, prefix+"prove_media", proof), "host_key")
	device.wantState(t, prefix+"prove_media", "unavailable", proof)
	viewerSession, viewerKey := managedKeyResponse(t, device.call(t, prefix+"viewer", scope), "viewer_key")
	if session != viewerSession || hostKey == viewerKey {
		t.Fatal("viewer and host credentials are not distinct for the same session")
	}
	device.wantState(t, prefix+"viewer", "unavailable", scope)
	return portalChainGrant{session: session, hostKey: hostKey, viewerKey: viewerKey, scope: scope}
}

func portalChainStop(t *testing.T, device *managedTestLab, op string, scope map[string]any) <-chan managedStopResult {
	t.Helper()
	req, err := device.request(t.Context(), op, scope)
	if err != nil {
		t.Fatal("could not prepare the chained Stop")
	}
	result := make(chan managedStopResult, 1)
	go func() {
		reply, err := device.sendRequest(req)
		result <- managedStopResult{reply: reply, err: err}
	}()
	return result
}

func portalChainSession(t *testing.T, device *managedTestLab, relay *testRelay, hostIP, viewerIP netip.Addr,
	hostClient, viewerClient *http.Client, hostOrigin, viewerOrigin, otherOrigin *url.URL, prefix string, identity managedIdentity) {
	t.Helper()
	grant := portalChainAuthorize(t, device, prefix)
	openHost := func() *websocket.Conn {
		return portalChainSocket(t, hostClient, hostOrigin, "/ws", nativeOrigin, http.StatusSwitchingProtocols)
	}
	openViewer := func(origin *url.URL) *websocket.Conn {
		return portalChainSocket(t, viewerClient, origin, "/frontera/ws", origin.String(), http.StatusSwitchingProtocols)
	}
	rejectJoin := func(peer *websocket.Conn, role, key string) {
		t.Helper()
		send(t, peer, joinData(grant.session, role, key))
		receive(t, peer, "error")
		expectClose(t, peer)
	}
	rejectJoin(openHost(), "viewer", grant.viewerKey)
	rejectJoin(openViewer(viewerOrigin), "host", grant.hostKey)
	rejectJoin(openViewer(otherOrigin), "viewer", grant.viewerKey)

	host, viewer := openHost(), openViewer(viewerOrigin)
	send(t, host, joinData(grant.session, "host", grant.hostKey))
	send(t, viewer, joinData(grant.session, "viewer", grant.viewerKey))
	var ice iceServer
	for _, current := range []struct {
		role string
		peer *websocket.Conn
	}{{"host", host}, {"viewer", viewer}} {
		joined := receive(t, current.peer, "joined")
		if joined.ID != grant.session || joined.Role != current.role || joined.Technician != identity.technician ||
			joined.Business != identity.business || joined.Device != identity.device || !joined.Relay ||
			len(joined.ICEServers) != 1 || len(joined.ICEServers[0].URLs) != 1 ||
			joined.ICEServers[0].Username == "" || joined.ICEServers[0].Credential == "" {
			t.Fatal("chained session omitted its audience, role or scoped TURN grant")
		}
		item := joined.ICEServers[0]
		if current.role == "host" {
			ice = item
		} else if item.URLs[0] != ice.URLs[0] || item.Username != ice.Username || item.Credential != ice.Credential {
			t.Fatal("the peers received different TURN grants")
		}
		receive(t, current.peer, "ready")
	}

	hostTURN, hostPacket, err := allocateScopedForTest(t, ice, turnLoopback, hostIP)
	if err != nil {
		t.Fatal("host scoped TURN allocation failed")
	}
	viewerTURN, viewerPacket, err := allocateScopedForTest(t, ice, turnLoopback, viewerIP)
	if err != nil {
		t.Fatal("viewer scoped TURN allocation failed")
	}
	if hostTURN.CreatePermission(viewerPacket.LocalAddr()) != nil || viewerTURN.CreatePermission(hostPacket.LocalAddr()) != nil {
		t.Fatal("could not create TURN permissions for both enrolled peers")
	}
	offer := managedRelaySDP("ab", viewerPacket.LocalAddr())
	send(t, viewer, map[string]string{"type": "offer", "sdp": offer})
	if receive(t, host, "offer").SDP != offer {
		t.Fatal("TURN-backed offer changed across the chain")
	}
	answer := managedRelaySDP("cd", hostPacket.LocalAddr())
	send(t, host, map[string]string{"type": "answer", "sdp": answer})
	if receive(t, viewer, "answer").SDP != answer {
		t.Fatal("TURN-backed answer changed across the chain")
	}
	checkLease := func(seq uint64) {
		t.Helper()
		for _, peer := range []*websocket.Conn{host, viewer} {
			if lease := receive(t, peer, "lease"); lease.ID != grant.session || lease.Seq != seq || lease.TTLMillis <= 0 {
				t.Fatal("chained session received the wrong bound lease")
			}
		}
	}
	checkLease(1)
	expectTURNPacket(t, hostPacket, viewerPacket, "synthetic host to viewer")
	expectTURNPacket(t, viewerPacket, hostPacket, "synthetic viewer to host")
	device.wantState(t, prefix+"progress", "authorized", grant.scope)
	checkLease(2)

	stopped := portalChainStop(t, device, prefix+"stop", grant.scope)
	confirmPilotStop(t, host, viewer)
	wantManagedStop(t, stopped, "stop_confirmed")
	device.wantState(t, prefix+"progress", "unavailable", grant.scope)
	device.wantState(t, prefix+"viewer", "unavailable", grant.scope)
	device.wantState(t, prefix+"stop", "unavailable", grant.scope)
	rejectJoin(openHost(), "host", grant.hostKey)
	rejectJoin(openViewer(viewerOrigin), "viewer", grant.viewerKey)
	relay.mu.Lock()
	empty := len(relay.ports) == 0 && len(relay.creds) == 0
	relay.mu.Unlock()
	if !empty {
		t.Fatal("confirmed Stop left TURN allocations or credentials active")
	}
}

func TestPilotPortalChain(t *testing.T) {
	mode, set := os.LookupEnv("FRONTERA_PORTAL_CHAIN")
	if !set {
		t.Skip("opt-in isolated portal chain")
	}
	interfaces, err := net.Interfaces()
	if mode != "1" || os.Geteuid() == 0 || err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" ||
		interfaces[0].Flags&net.FlagLoopback == 0 || interfaces[0].Flags&net.FlagUp == 0 {
		t.Fatal("portal chain requires its explicit opt-in, nonroot user and an active loopback-only namespace")
	}
	port := portalChainPort(t, os.Getenv("FRONTERA_PORTAL_PORT"))
	web := os.Getenv("FRONTERA_PORTAL_WEB")
	if !filepath.IsAbs(web) || filepath.Clean(web) != web {
		t.Fatal("expected an absolute staged viewer asset directory")
	}
	portalRoots := portalChainCA(t)
	t.Cleanup(func() {
		if !t.Failed() {
			if _, err := fmt.Fprintln(os.Stdout, "FRONTERA-CHAIN-OK"); err != nil {
				t.Error("could not report portal-chain completion")
			}
		}
	})

	config, listeners := reservePilotHostTestListeners(t)
	config.viewerOrigin, err = privatePilotViewerOrigin(fmt.Sprintf("https://staff.portal.test:%d", port))
	if err != nil {
		t.Fatal("invalid synthetic staff portal origin")
	}
	config.employeeOrigin, err = privatePilotViewerOrigin(fmt.Sprintf("https://employee.portal.test:%d", port))
	if err != nil {
		t.Fatal("invalid synthetic employee portal origin")
	}
	secret := pilotSecret{value: managedTestSecret}
	staffAssets, err := readPilotAssets(web, secret, config)
	if err != nil {
		t.Fatal("could not load real private staff assets")
	}
	employeeAssets, err := readPilotViewerAssets(web, secret, config, true)
	if err != nil {
		t.Fatal("could not load real private employee assets")
	}

	relay, hostIP, viewerIP := scopedLoopbackTURN(t, turnAllocationLifetime)
	app := newService(config.viewerOrigin, turnLoopback, "", relay)
	staffIdentity := managedIdentity{technician: "Test technician", business: "Example client", device: "Front desk"}
	employeeIdentity := managedIdentity{technician: "Employee", business: "Work from home", device: "Assigned computer"}
	adapter, err := managed.NewMilepostMediaHandlerWithAssignments(managedTestSecret, managedMediaTransport{
		app: app, identity: staffIdentity,
	}, config.scope)
	if err != nil {
		t.Fatal("could not create the production pilot broker")
	}
	servers := pilotHTTPServers(config, app, adapter, staffAssets, employeeAssets)
	if len(servers) != 4 || len(listeners) != 4 {
		t.Fatal("expected the four distinct pilot HTTP servers")
	}
	sites := make([]*httptest.Server, len(servers))
	for i, server := range servers {
		server.ErrorLog = log.New(io.Discard, "", 0)
		site := &httptest.Server{Config: server, Listener: listeners[i]}
		site.Start()
		t.Cleanup(site.Close)
		site.Client().Timeout = 5 * time.Second
		site.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		sites[i] = site
	}
	native := portalChainHostTLS(t, config.hostOrigin, config.hostSignalListen)
	go app.maintain(t.Context())
	t.Cleanup(func() {
		app.shutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		app.waitForSockets(ctx)
		if ctx.Err() != nil {
			t.Error("portal-chain signaling did not stop")
		}
	})

	ports := make(map[string]int, 3)
	for i, role := range []string{"admin", "staff", "employee"} {
		ports[role] = listeners[i].Addr().(*net.TCPAddr).Port
	}
	announcement, err := json.Marshal(ports)
	if err != nil {
		t.Fatal("could not encode the portal-chain port announcement")
	}
	if _, err := fmt.Fprintf(os.Stdout, "FRONTERA-LISTEN %s\n", announcement); err != nil {
		t.Fatal("could not announce the four-listener fixture")
	}
	adminPort := portalChainAdminPort(t)
	if adminPort == port {
		t.Fatal("the admin client and Apache listener must differ")
	}
	for _, listener := range listeners {
		if adminPort == listener.Addr().(*net.TCPAddr).Port {
			t.Fatal("the admin client must differ from every Go listener")
		}
	}
	// The helpers use this URL and the test server's proxy-free HTTP client.
	sites[0].URL = fmt.Sprintf("http://127.0.0.1:%d", adminPort)
	device := newManagedDeviceFixture(t, &lab{app: app, server: sites[0]})

	target := fmt.Sprintf("127.0.0.1:%d", port)
	assetClient := portalChainClient(t, portalRoots, target, true, config.viewerOrigin, config.employeeOrigin)
	viewerClient := portalChainClient(t, portalRoots, target, false, config.viewerOrigin, config.employeeOrigin)
	portalChainAssets(t, assetClient, config.viewerOrigin, "bindManagedRelayViewer", config.relayIP, staffAssets)
	portalChainAssets(t, assetClient, config.employeeOrigin, "bindManagedEmployeeViewer", config.relayIP, employeeAssets)

	portalChainSocket(t, viewerClient, config.viewerOrigin, "/frontera/ws", config.employeeOrigin.String(), http.StatusForbidden)
	portalChainSocket(t, viewerClient, config.employeeOrigin, "/frontera/ws", config.viewerOrigin.String(), http.StatusForbidden)
	portalChainSocket(t, native, config.hostOrigin, "/ws", config.viewerOrigin.String(), http.StatusForbidden)
	if !t.Run("staff", func(t *testing.T) {
		portalChainSession(t, device, relay, hostIP, viewerIP, native, viewerClient, config.hostOrigin,
			config.viewerOrigin, config.employeeOrigin, "", staffIdentity)
	}) {
		return
	}
	t.Run("assigned", func(t *testing.T) {
		portalChainSession(t, device, relay, hostIP, viewerIP, native, viewerClient, config.hostOrigin,
			config.employeeOrigin, config.viewerOrigin, "wfh_", employeeIdentity)
	})
}
