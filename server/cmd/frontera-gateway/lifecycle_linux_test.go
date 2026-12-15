//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Seckcey/frontera/server/internal/managed"
	"github.com/Seckcey/frontera/server/internal/tunnel"
	"github.com/coder/websocket"
)

const (
	lifecycleChildMarker = "FRONTERA_GATEWAY_LIFECYCLE_TEST_CHILD"
	lifecycleProtocol    = "frontera-staff-tunnel-v2"
	lifecycleViewer      = "https://viewer.frontera.example"
	lifecycleHostTarget  = "wss://host.frontera.example"
	lifecycleStaffID     = 404
	lifecycleFrameWait   = 4 * time.Second
)

type lifecycleReply struct {
	Protocol     string                 `json:"protocol"`
	State        string                 `json:"state"`
	Binding      string                 `json:"binding"`
	Attempt      string                 `json:"attempt"`
	UserID       int                    `json:"user_id"`
	Role         managed.Role           `json:"role"`
	Challenge    string                 `json:"challenge"`
	Session      string                 `json:"session"`
	Registration *lifecycleRegistration `json:"registration"`
	Bootstrap    *lifecycleBootstrap    `json:"bootstrap"`
	Lease        string                 `json:"lease"`
	Nonce        string                 `json:"nonce"`
	Generation   uint64                 `json:"generation"`
}

type lifecycleRegistration struct {
	Binding            string `json:"binding"`
	Nonce              string `json:"nonce"`
	RegisterByMs       int64  `json:"registerByMs"`
	AuthorityPublicKey string `json:"authorityPublicKey"`
	HardExpiryMs       int64  `json:"hardExpiryMs"`
	ViewerOrigin       string `json:"viewerOrigin"`
	HostOrigin         string `json:"hostOrigin"`
	HostSocketTarget   string `json:"hostSocketTarget"`
}

type lifecycleBootstrap struct {
	Role               tunnel.Role    `json:"role"`
	SID                string         `json:"sid"`
	Binding            string         `json:"binding"`
	Purpose            string         `json:"purpose"`
	ViewerOrigin       string         `json:"viewerOrigin"`
	HostOrigin         string         `json:"hostOrigin"`
	SourceOrigin       string         `json:"sourceOrigin"`
	SocketTarget       string         `json:"socketTarget"`
	AuthorityPublicKey string         `json:"authorityPublicKey"`
	HardExpiryMs       int64          `json:"hardExpiryMs"`
	Tickets            tunnel.Tickets `json:"tickets"`
}

type lifecyclePeer struct {
	kx         []byte
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	control    *websocket.Conn
}

type lifecycleSession struct {
	host, viewer lifecyclePeer
	authority    ed25519.PublicKey
	digest       string
	attempt      string
	deviceHash   string
}

type lifecycleChild struct {
	cmd    *exec.Cmd
	done   chan struct{}
	err    error
	stderr bytes.Buffer
}

func TestGatewayLifecycleChild(t *testing.T) {
	if os.Getenv(lifecycleChildMarker) != "1" {
		t.Skip("gateway child process only")
	}
	if len(os.Args) != 4 || os.Args[2] != "--" {
		t.Fatal("expected dedicated child invocation with a config path")
	}
	os.Args = []string{os.Args[0], "-config", os.Args[3], "-serve"}
	main()
}

func TestGatewayLifecycle(t *testing.T) {
	requireNonRoot(t)
	for _, tc := range []struct {
		name           string
		pendingStop    bool
		missingReceipt bool
	}{
		{name: "Signal"},
		{name: "PendingStop", pendingStop: true},
		{name: "MissingReceipt", pendingStop: true, missingReceipt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			child, addrs := startLifecycleChild(t, ctx)
			client := newTestHTTPClient()
			// Keep the HTTP Stop request alive beyond the relay's receipt deadline.
			client.Timeout = 5 * time.Second
			lifecycleWaitReady(t, ctx, client, addrs[0], child, http.StatusOK)
			session := registerLifecycleSession(t, ctx, client, addrs)
			stopFields := map[string]any{"attempt": session.attempt, "binding": session.deviceHash}
			wantHTTPState := "stop_confirmed"
			if tc.missingReceipt {
				wantHTTPState = "stop_unconfirmed"
			}

			var notice tunnel.StopNotice
			var stopResult chan error
			if tc.pendingStop {
				stopResult = make(chan error, 1)
				go func() {
					reply, err := lifecyclePost(ctx, client, addrs[0], "stop", stopFields)
					if err == nil && reply.State != wantHTTPState {
						err = fmt.Errorf("Stop state = %q, want %q", reply.State, wantHTTPState)
					}
					stopResult <- err
				}()
				notice = lifecycleReadStop(t, ctx, session)
			}

			if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("signal gateway child: %v", err)
			}
			lifecycleWaitReady(t, ctx, client, addrs[0], child, http.StatusServiceUnavailable)
			lifecycleCheckDrainingStop(t, ctx, client, addrs[0], stopFields)

			if tc.pendingStop {
				select {
				case err := <-stopResult:
					t.Fatalf("HTTP Stop returned before the signed receipt: %v", err)
				default:
				}
			} else {
				notice = lifecycleReadStop(t, ctx, session)
			}

			if !tc.missingReceipt {
				receiptCtx, cancelReceipt := context.WithDeadline(ctx, time.UnixMilli(notice.DeadlineMs))
				defer cancelReceipt()
				if err := receiptCtx.Err(); err != nil {
					t.Fatalf("signed Stop deadline passed before replying: %v", err)
				}
				lifecycleWriteSigned(t, receiptCtx, session.host, tunnel.StopConfirmation{
					Type: tunnel.TypeStopped, Digest: session.digest, Challenge: notice.Challenge,
				})
			}
			lifecycleCheckEnded(t, ctx, session, notice, !tc.missingReceipt)

			if tc.pendingStop {
				select {
				case err := <-stopResult:
					if err != nil {
						t.Fatalf("await HTTP Stop %s: %v", wantHTTPState, err)
					}
				case <-ctx.Done():
					t.Fatalf("await HTTP Stop %s: %v", wantHTTPState, ctx.Err())
				}
			}

			select {
			case <-child.done:
				if child.err != nil {
					t.Fatalf("gateway child failed: %v, stderr: %s", child.err, child.stderr.String())
				}
			case <-ctx.Done():
				t.Fatalf("gateway child did not exit: %v", ctx.Err())
			}
		})
	}
}

func startLifecycleChild(t *testing.T, ctx context.Context) (*lifecycleChild, [3]string) {
	t.Helper()
	dir := cleanTempDir(t)
	addrs, _ := reserveLoopbackAddrs(t)
	secretPath := filepath.Join(dir, "broker.secret")
	configPath := filepath.Join(dir, "gateway.json")
	writeOwnerFile(t, secretPath, 0o600, []byte(testBrokerSecret+"\n"))
	writeOwnerFile(t, configPath, 0o600, marshalValidConfig(addrs, secretPath))

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test executable: %v", err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestGatewayLifecycleChild$", "--", configPath)
	cmd.Env = append(os.Environ(), lifecycleChildMarker+"=1")
	child := &lifecycleChild{cmd: cmd, done: make(chan struct{})}
	cmd.Stderr = &child.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gateway child: %v", err)
	}
	go func() {
		child.err = cmd.Wait()
		close(child.done)
	}()
	t.Cleanup(func() {
		select {
		case <-child.done:
			return
		default:
			_ = cmd.Process.Kill()
		}
		select {
		case <-child.done:
		case <-time.After(2 * time.Second):
			t.Error("gateway child did not exit after cleanup")
		}
	})
	return child, addrs
}

func lifecycleWaitReady(t *testing.T, ctx context.Context, client *http.Client, addr string, child *lifecycleChild, status int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		probeCtx, cancelProbe := context.WithTimeout(ctx, 250*time.Millisecond)
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "http://"+addr+"/readyz", nil)
		if err != nil {
			cancelProbe()
			t.Fatalf("build readiness request: %v", err)
		}
		resp, err := client.Do(req)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
			_ = resp.Body.Close()
			wantBody := ""
			if status == http.StatusOK {
				wantBody = "{\"ok\":true}"
			}
			if readErr == nil && resp.StatusCode == status && resp.Header.Get("Cache-Control") == "no-store" &&
				string(body) == wantBody {
				cancelProbe()
				return
			}
		}
		cancelProbe()
		select {
		case <-child.done:
			t.Fatalf("gateway child exited before readiness HTTP %d: %v, stderr: %s", status, child.err, child.stderr.String())
		case <-ctx.Done():
			t.Fatalf("gateway readiness did not reach HTTP %d: %v", status, ctx.Err())
		case <-ticker.C:
		}
	}
}

func lifecyclePostRequest(ctx context.Context, addr, op string, fields map[string]any) (*http.Request, error) {
	payload := map[string]any{
		"protocol": lifecycleProtocol, "op": op, "generation": 7,
		"tenant_id": 101, "client_id": 202, "agent_id": 303,
	}
	if op != "poll" && op != "registration_open" && op != "registration_status" {
		payload["user_id"], payload["role"] = lifecycleStaffID, managed.RoleTech
	}
	for key, value := range fields {
		payload[key] = value
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/v2/milepost", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+testBrokerSecret)
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func lifecyclePost(ctx context.Context, client *http.Client, addr, op string, fields map[string]any) (lifecycleReply, error) {
	var reply lifecycleReply
	req, err := lifecyclePostRequest(ctx, addr, op, fields)
	if err != nil {
		return reply, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		return reply, fmt.Errorf("%s returned HTTP %d with Cache-Control %q", op, resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return reply, err
	}
	if len(raw) > 4096 {
		return reply, fmt.Errorf("%s response exceeded size limit", op)
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return reply, err
	}
	if reply.Protocol != lifecycleProtocol {
		return reply, fmt.Errorf("%s returned unexpected protocol %q", op, reply.Protocol)
	}
	return reply, nil
}

func lifecycleCheckDrainingStop(t *testing.T, ctx context.Context, client *http.Client, addr string, fields map[string]any) {
	t.Helper()
	req, err := lifecyclePostRequest(ctx, addr, "stop", fields)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("send Stop while gateway is draining: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("new Stop while draining returned HTTP %d with Cache-Control %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
}

func registerLifecycleSession(t *testing.T, ctx context.Context, client *http.Client, addrs [3]string) lifecycleSession {
	t.Helper()
	call := func(op, state string, fields map[string]any) lifecycleReply {
		t.Helper()
		reply, err := lifecyclePost(ctx, client, addrs[0], op, fields)
		if err != nil || reply.State != state {
			t.Fatalf("%s: state = %q, want %q, error = %v", op, reply.State, state, err)
		}
		return reply
	}

	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate synthetic P-256 device key: %v", err)
	}
	devicePublicKey, err := deviceKey.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	devicePublic := devicePublicKey.Bytes()
	if len(devicePublic) != 65 || devicePublic[0] != 4 {
		t.Fatal("expected an uncompressed P-256 public key")
	}
	deviceHex := hex.EncodeToString(devicePublic)
	deviceHash := sha256.Sum256(devicePublic)
	deviceBinding := hex.EncodeToString(deviceHash[:])
	openNonce := strings.Repeat("7e", 32)
	opened := call("registration_open", "opened", map[string]any{"public_key": deviceHex, "nonce": openNonce})
	if opened.Binding != deviceBinding || opened.Nonce != openNonce || opened.Generation != 7 || len(opened.Lease) != 64 {
		t.Fatal("open did not return the exact registration lease envelope")
	}
	pollFields := map[string]any{"public_key": deviceHex, "lease": opened.Lease}
	call("poll", "registered", pollFields)
	status := call("status", "ready", nil)
	if status.Binding != deviceBinding {
		t.Fatal("status binding does not match the enrolled device")
	}
	pending := call("connect", "pending", map[string]any{"binding": deviceBinding})
	attempt, err := hex.DecodeString(pending.Attempt)
	if err != nil || len(attempt) != 16 || hex.EncodeToString(attempt) != pending.Attempt {
		t.Fatal("connect did not return a canonical attempt")
	}
	launch := call("poll", "launch", pollFields)
	challenge, err := hex.DecodeString(launch.Challenge)
	if err != nil || len(challenge) == 0 || hex.EncodeToString(challenge) != launch.Challenge ||
		launch.Attempt != pending.Attempt || launch.UserID != lifecycleStaffID || launch.Role != managed.RoleTech {
		t.Fatal("poll did not return the launch proof for the scoped attempt")
	}

	proof := call("prove", "register_required", map[string]any{
		"public_key": deviceHex, "attempt": pending.Attempt,
		"signature": signLifecycleDeviceProof(t, deviceKey, challenge),
	})
	lifecycleDecode(t, "session ID", proof.Session, 16)
	reg := proof.Registration
	if proof.Attempt != pending.Attempt || reg == nil || proof.Bootstrap != nil {
		t.Fatal("prove did not return registration for the launched attempt")
	}
	if reg.ViewerOrigin != lifecycleViewer || reg.HostOrigin != fixedHostOrigin ||
		reg.HostSocketTarget != lifecycleHostTarget || reg.RegisterByMs <= time.Now().UnixMilli() ||
		reg.RegisterByMs > reg.HardExpiryMs {
		t.Fatal("registration origins or deadlines do not match the configured scope")
	}
	binding := lifecycleDecode(t, "session binding", reg.Binding, sha256.Size)
	nonce := lifecycleDecode(t, "registration nonce", reg.Nonce, sha256.Size)
	authority := lifecycleDecode(t, "authority public key", reg.AuthorityPublicKey, ed25519.PublicKeySize)
	host, viewer := newLifecyclePeer(t), newLifecyclePeer(t)
	lifecycleRequireDistinct(t, "endpoint and authority keys",
		reg.AuthorityPublicKey,
		base64.RawURLEncoding.EncodeToString(host.kx), base64.RawURLEncoding.EncodeToString(host.publicKey),
		base64.RawURLEncoding.EncodeToString(viewer.kx), base64.RawURLEncoding.EncodeToString(viewer.publicKey),
	)

	transcript := []byte("frontera-staff-host-registration-v2\x00")
	transcript = append(transcript, binding...)
	transcript = append(transcript, nonce...)
	transcript = binary.BigEndian.AppendUint64(transcript, uint64(reg.RegisterByMs))
	transcript = append(transcript, host.kx...)
	transcript = append(transcript, host.publicKey...)
	hostReply := call("register_host", "connected", map[string]any{
		"public_key": deviceHex, "attempt": pending.Attempt, "session": proof.Session,
		"kx": base64.RawURLEncoding.EncodeToString(host.kx), "sign": base64.RawURLEncoding.EncodeToString(host.publicKey),
		"signature": signLifecycleDeviceProof(t, deviceKey, transcript),
	})
	call("progress", "authorized", map[string]any{"binding": deviceBinding, "attempt": pending.Attempt})
	viewerReply := call("viewer", "connected", map[string]any{
		"binding": deviceBinding, "attempt": pending.Attempt,
		"kx": base64.RawURLEncoding.EncodeToString(viewer.kx), "sign": base64.RawURLEncoding.EncodeToString(viewer.publicKey),
	})
	hostBoot, viewerBoot := hostReply.Bootstrap, viewerReply.Bootstrap
	checkLifecycleBootstrap(t, hostBoot, reg, proof.Session, tunnel.RoleHost, fixedHostOrigin, lifecycleHostTarget)
	checkLifecycleBootstrap(t, viewerBoot, reg, proof.Session, tunnel.RoleViewer, lifecycleViewer,
		"wss://"+strings.TrimPrefix(lifecycleViewer, "https://"))
	lifecycleRequireDistinct(t, "lane tickets", hostBoot.Tickets.Control, hostBoot.Tickets.Media,
		viewerBoot.Tickets.Control, viewerBoot.Tickets.Media)

	viewer.control = connectLifecyclePeer(t, ctx, addrs[1], viewerBoot)
	host.control = connectLifecyclePeer(t, ctx, addrs[2], hostBoot)
	wantManifest := tunnel.Manifest{
		Type: tunnel.TypeManifest, SID: proof.Session, Binding: reg.Binding, Purpose: tunnel.PurposeStaff,
		ViewerOrigin: lifecycleViewer, HostOrigin: fixedHostOrigin, HardExpiryMs: reg.HardExpiryMs,
		ViewerKX: base64.RawURLEncoding.EncodeToString(viewer.kx), ViewerSign: base64.RawURLEncoding.EncodeToString(viewer.publicKey),
		HostKX: base64.RawURLEncoding.EncodeToString(host.kx), HostSign: base64.RawURLEncoding.EncodeToString(host.publicKey),
	}
	digest := activateLifecycleSession(t, ctx, authority, viewer, host, wantManifest)
	return lifecycleSession{
		host: host, viewer: viewer, authority: authority, digest: digest,
		attempt: pending.Attempt, deviceHash: deviceBinding,
	}
}

func signLifecycleDeviceProof(t *testing.T, deviceKey *ecdsa.PrivateKey, transcript []byte) string {
	t.Helper()
	digest := sha256.Sum256(transcript)
	r, s, err := ecdsa.Sign(rand.Reader, deviceKey, digest[:])
	if err != nil {
		t.Fatalf("sign device proof: %v", err)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return hex.EncodeToString(signature[:])
}

func lifecycleDecode(t *testing.T, field, encoded string, size int) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != size || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		t.Fatalf("%s is not canonical %d-byte base64url", field, size)
	}
	return raw
}

func lifecycleRequireDistinct(t *testing.T, label string, values ...string) {
	t.Helper()
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if seen[value] {
			t.Fatalf("%s are not distinct", label)
		}
		seen[value] = true
	}
}

func newLifecyclePeer(t *testing.T) lifecyclePeer {
	t.Helper()
	kx, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return lifecyclePeer{kx: kx.PublicKey().Bytes(), publicKey: pub, privateKey: priv}
}

func checkLifecycleBootstrap(t *testing.T, boot *lifecycleBootstrap, reg *lifecycleRegistration, sid string,
	role tunnel.Role, origin, target string,
) {
	t.Helper()
	if boot == nil || boot.Role != role || boot.SID != sid || boot.Binding != reg.Binding ||
		boot.Purpose != tunnel.PurposeStaff || boot.ViewerOrigin != reg.ViewerOrigin || boot.HostOrigin != reg.HostOrigin ||
		boot.SourceOrigin != origin || boot.SocketTarget != target || boot.AuthorityPublicKey != reg.AuthorityPublicKey ||
		boot.HardExpiryMs != reg.HardExpiryMs {
		t.Fatalf("%s bootstrap does not match signed session scope", role)
	}
	lifecycleDecode(t, "control ticket", boot.Tickets.Control, 32)
	lifecycleDecode(t, "media ticket", boot.Tickets.Media, 32)
}

func connectLifecyclePeer(t *testing.T, ctx context.Context, addr string, boot *lifecycleBootstrap) *websocket.Conn {
	t.Helper()
	host := strings.TrimPrefix(boot.SocketTarget, "wss://")
	transport := &http.Transport{
		// Retain the configured Host header without resolving or dialing that name.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	dial := func(path, ticket string) *websocket.Conn {
		t.Helper()
		dialCtx, cancel := context.WithTimeout(ctx, lifecycleFrameWait)
		defer cancel()
		conn, resp, err := websocket.Dial(dialCtx, "ws://"+host+path, &websocket.DialOptions{
			HTTPClient: client, HTTPHeader: http.Header{"Origin": {boot.SourceOrigin}},
			CompressionMode: websocket.CompressionDisabled,
		})
		if err != nil {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("%s %s upgrade: %v", boot.Role, path, err)
		}
		t.Cleanup(func() { _ = conn.CloseNow() })
		conn.SetReadLimit(8192)
		admission, err := json.Marshal(map[string]string{"sid": boot.SID, "ticket": ticket})
		if err != nil {
			t.Fatalf("encode lane admission: %v", err)
		}
		if err := conn.Write(dialCtx, websocket.MessageText, admission); err != nil {
			t.Fatalf("%s %s admit: %v", boot.Role, path, err)
		}
		return conn
	}

	control := dial(tunnel.PathControl, boot.Tickets.Control)
	dial(tunnel.PathMedia, boot.Tickets.Media)
	return control
}

func activateLifecycleSession(t *testing.T, ctx context.Context, authority ed25519.PublicKey,
	viewer, host lifecyclePeer, want tunnel.Manifest,
) string {
	t.Helper()
	var digest string
	peers := []struct {
		role tunnel.Role
		lifecyclePeer
	}{
		{role: tunnel.RoleViewer, lifecyclePeer: viewer},
		{role: tunnel.RoleHost, lifecyclePeer: host},
	}
	for _, peer := range peers {
		manifest, body := lifecycleReadSigned[tunnel.Manifest](t, ctx, peer.control, authority)
		sum := sha256.Sum256(body)
		gotDigest := base64.RawURLEncoding.EncodeToString(sum[:])
		if manifest != want || (digest != "" && digest != gotDigest) {
			t.Fatalf("%s received a different signed manifest", peer.role)
		}
		digest = gotDigest
	}
	for _, peer := range peers {
		nonce := lifecycleReadChallenge(t, ctx, peer.control)
		lifecycleWriteSigned(t, ctx, peer.lifecyclePeer, tunnel.LeaseChallenge{
			Type: tunnel.TypeChallenge, Digest: digest, Role: peer.role, Seq: 1, Nonce: nonce,
		})
		lease, _ := lifecycleReadSigned[tunnel.Lease](t, ctx, peer.control, authority)
		if lease.Type != tunnel.TypeLease || lease.Digest != digest || lease.Role != peer.role || lease.Seq != 1 ||
			lease.Nonce != nonce || lease.TTLMs <= 0 || lease.TTLMs > tunnel.MaxLeaseTTLMs ||
			lease.ExpiresMs <= time.Now().UnixMilli() || lease.ExpiresMs > want.HardExpiryMs {
			t.Fatalf("invalid signed %s lease", peer.role)
		}
		if next := lifecycleReadChallenge(t, ctx, peer.control); next == nonce {
			t.Fatalf("%s received a repeated challenge", peer.role)
		}
	}
	for _, peer := range peers {
		var frame struct {
			Type string `json:"type"`
		}
		lifecycleReadJSON(t, ctx, peer.control, &frame)
		if frame.Type != tunnel.TypeServerReady {
			t.Fatalf("%s control frame = %q, want ready", peer.role, frame.Type)
		}
	}
	return digest
}

func lifecycleReadText(t *testing.T, ctx context.Context, conn *websocket.Conn) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, lifecycleFrameWait)
	defer cancel()
	typ, raw, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageText {
		t.Fatalf("read control frame: type = %v, error = %v", typ, err)
	}
	return raw
}

func lifecycleReadJSON(t *testing.T, ctx context.Context, conn *websocket.Conn, frame any) {
	t.Helper()
	if err := json.Unmarshal(lifecycleReadText(t, ctx, conn), frame); err != nil {
		t.Fatalf("parse control frame: %v", err)
	}
}

func lifecycleReadSigned[T any](t *testing.T, ctx context.Context, conn *websocket.Conn,
	authority ed25519.PublicKey,
) (T, []byte) {
	t.Helper()
	var payload T
	body, err := tunnel.VerifySigned(authority, lifecycleReadText(t, ctx, conn))
	if err != nil {
		t.Fatalf("verify signed %T: %v", payload, err)
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("parse signed %T: %v", payload, err)
	}
	return payload, body
}

func lifecycleWriteSigned(t *testing.T, ctx context.Context, peer lifecyclePeer, payload any) {
	t.Helper()
	body, err := tunnel.SignPayload(peer.privateKey, payload)
	if err != nil {
		t.Fatalf("sign %T: %v", payload, err)
	}
	ctx, cancel := context.WithTimeout(ctx, lifecycleFrameWait)
	defer cancel()
	if err := peer.control.Write(ctx, websocket.MessageText, body); err != nil {
		t.Fatalf("send signed %T: %v", payload, err)
	}
}

func lifecycleReadChallenge(t *testing.T, ctx context.Context, conn *websocket.Conn) string {
	t.Helper()
	var challenge struct {
		Type  string `json:"type"`
		Nonce string `json:"nonce"`
	}
	lifecycleReadJSON(t, ctx, conn, &challenge)
	if challenge.Type != tunnel.TypeServerChallenge {
		t.Fatalf("control frame = %q, want challenge", challenge.Type)
	}
	lifecycleDecode(t, "lease nonce", challenge.Nonce, 32)
	return challenge.Nonce
}

func lifecycleReadStop(t *testing.T, ctx context.Context, session lifecycleSession) tunnel.StopNotice {
	t.Helper()
	notice, _ := lifecycleReadSigned[tunnel.StopNotice](t, ctx, session.host.control, session.authority)
	now := time.Now()
	if notice.Type != tunnel.TypeStop || notice.Digest != session.digest ||
		notice.DeadlineMs <= now.UnixMilli() || notice.DeadlineMs > now.Add(tunnel.StopConfirmBudget).UnixMilli() {
		t.Fatal("host Stop notice does not match the active manifest or receipt window")
	}
	lifecycleDecode(t, "Stop challenge", notice.Challenge, 32)
	return notice
}

func lifecycleCheckEnded(t *testing.T, ctx context.Context, session lifecycleSession, hostNotice tunnel.StopNotice, confirmed bool) {
	t.Helper()
	viewerNotice, _ := lifecycleReadSigned[tunnel.StopNotice](t, ctx, session.viewer.control, session.authority)
	if viewerNotice != hostNotice {
		t.Fatal("viewer and host received different signed Stop notices")
	}
	viewerEnded, viewerBody := lifecycleReadSigned[tunnel.EndedNotice](t, ctx, session.viewer.control, session.authority)
	_, hostBody := lifecycleReadSigned[tunnel.EndedNotice](t, ctx, session.host.control, session.authority)
	wantReason := tunnel.ReasonStopConfirmed
	if !confirmed {
		wantReason = tunnel.ReasonStopUnconfirmed
	}
	if !bytes.Equal(viewerBody, hostBody) || viewerEnded.Type != tunnel.TypeEnded || viewerEnded.Digest != session.digest ||
		viewerEnded.Reason != wantReason || viewerEnded.Confirmed != confirmed || viewerEnded.EndedMs <= 0 ||
		viewerEnded.EndedMs > hostNotice.DeadlineMs || (!confirmed && viewerEnded.EndedMs != hostNotice.DeadlineMs) {
		t.Fatalf("host and viewer did not receive matching signed Ended frames for outcome %q", wantReason)
	}
}
