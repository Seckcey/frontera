package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const (
	relayTestViewerHost   = "viewer-relay.frontera.test"
	relayTestViewerOrigin = "https://viewer.frontera.test"
	relayTestHostHTTP     = "host-relay.frontera.test"
	relayTestHostOrigin   = "https://appassets.frontera.test"
)

type relayTestChallengeMsg struct {
	Type  string `json:"type"`
	Nonce string `json:"nonce"`
}

type relayTestReadyMsg struct {
	Type string `json:"type"`
}

type relayTestEnv struct {
	auth               *Authority
	relay              *Relay
	viewerSrv, hostSrv *httptest.Server
	viewerH            http.Handler
}

type relayTestPeer struct {
	ctrl, media *websocket.Conn
	signPriv    ed25519.PrivateKey
	nextNonce   string
}

func relayTestNewEnv(t *testing.T) *relayTestEnv {
	t.Helper()
	auth, err := NewAuthority()
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	r := NewRelay()
	vH, err := NewHandler(HandlerConfig{Relay: r, Role: RoleViewer, Host: relayTestViewerHost, Origin: relayTestViewerOrigin})
	if err != nil {
		t.Fatalf("NewHandler viewer: %v", err)
	}
	hH, err := NewHandler(HandlerConfig{Relay: r, Role: RoleHost, Host: relayTestHostHTTP, Origin: relayTestHostOrigin})
	if err != nil {
		t.Fatalf("NewHandler host: %v", err)
	}
	vSrv, hSrv := httptest.NewServer(vH), httptest.NewServer(hH)
	t.Cleanup(func() {
		_ = r.Close()
		vSrv.CloseClientConnections()
		hSrv.CloseClientConnections()
		vSrv.Close()
		hSrv.Close()
	})
	return &relayTestEnv{auth: auth, relay: r, viewerSrv: vSrv, hostSrv: hSrv, viewerH: vH}
}

func relayTestNewSession(t *testing.T, env *relayTestEnv) *Session {
	return relayTestNewPayloadSession(t, env, PayloadNone)
}

func relayTestNewPayloadSession(t *testing.T, env *relayTestEnv, payload Payload) *Session {
	t.Helper()
	var binding [32]byte
	binding[0] = 0x7a
	now := time.Now().UTC()
	sess, err := env.auth.NewSession(SessionConfig{
		Binding: binding, Purpose: PurposeStaff, Payload: payload,
		ViewerOrigin: relayTestViewerOrigin, HostOrigin: relayTestHostOrigin,
		HardExpiry: now.Add(2 * time.Minute),
	}, now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := env.relay.Add(sess); err != nil {
		t.Fatalf("Relay.Add: %v", err)
	}
	return sess
}

func relayTestGenKeys(t *testing.T) ([]byte, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	for {
		kxPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("X25519: %v", err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("Ed25519: %v", err)
		}
		if validateX25519PublicKey(kxPriv.PublicKey().Bytes()) == nil && validateEd25519PublicKey(pub) == nil {
			return kxPriv.PublicKey().Bytes(), pub, priv
		}
	}
}

func relayTestHTTPClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

func relayTestDial(t *testing.T, srv *httptest.Server, host, rawURI string, hdr http.Header, subprotos ...string) (*websocket.Conn, int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	conn, resp, err := websocket.Dial(ctx, "ws://"+host+rawURI, &websocket.DialOptions{
		HTTPClient: relayTestHTTPClient(t, srv), HTTPHeader: hdr,
		Subprotocols: subprotos, CompressionMode: websocket.CompressionDisabled,
	})
	code := 0
	if resp != nil {
		code = resp.StatusCode
		if resp.Body != nil && err != nil {
			_ = resp.Body.Close()
		}
	}
	if conn != nil {
		t.Cleanup(func() { _ = conn.CloseNow() })
	}
	return conn, code, err
}

func relayTestAdmit(t *testing.T, srv *httptest.Server, host, origin, path, sid, ticket string) *websocket.Conn {
	return relayTestAdmitWithOption(t, srv, host, origin, path, sid, ticket, "")
}

func relayTestAdmitWithOption(t *testing.T, srv *httptest.Server, host, origin, path, sid, ticket, option string) *websocket.Conn {
	t.Helper()
	conn, _, err := relayTestDial(t, srv, host, path, http.Header{"Origin": {origin}})
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	conn.SetReadLimit(MaxHostMediaBytes + 1024)
	relayTestWriteText(t, conn, []byte(`{"sid":"`+sid+`","ticket":"`+ticket+`"`+option+`}`))
	return conn
}

func relayTestWriteText(t *testing.T, conn *websocket.Conn, msg []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
		t.Fatalf("Write text: %v", err)
	}
}

func relayTestReadText(t *testing.T, conn *websocket.Conn, timeout time.Duration) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	typ, raw, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageText {
		t.Fatalf("Read text: typ=%v err=%v", typ, err)
	}
	return raw
}

func relayTestVerifySigned[T any](t *testing.T, pub ed25519.PublicKey, raw []byte) T {
	t.Helper()
	body, err := VerifySigned(pub, raw)
	if err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	return out
}

func relayTestAnswerChallenge(t *testing.T, authPub ed25519.PublicKey, p *relayTestPeer, role Role, digest, nonce string, seq uint64) Lease {
	t.Helper()
	wire, err := SignPayload(p.signPriv, LeaseChallenge{Type: TypeChallenge, Digest: digest, Role: role, Seq: seq, Nonce: nonce})
	if err != nil {
		t.Fatalf("SignPayload challenge: %v", err)
	}
	relayTestWriteText(t, p.ctrl, wire)
	lease := relayTestVerifySigned[Lease](t, authPub, relayTestReadText(t, p.ctrl, 3*time.Second))
	var next relayTestChallengeMsg
	if err := json.Unmarshal(relayTestReadText(t, p.ctrl, 3*time.Second), &next); err != nil || next.Type != TypeServerChallenge {
		t.Fatalf("expected next challenge: %+v err=%v", next, err)
	}
	p.nextNonce = next.Nonce
	return lease
}

func relayTestBootstrap(t *testing.T, env *relayTestEnv, sess *Session) (viewer, host relayTestPeer, digest string) {
	return relayTestBootstrapWithOption(t, env, sess, "")
}

func relayTestBootstrapWithOption(t *testing.T, env *relayTestEnv, sess *Session, option string) (viewer, host relayTestPeer, digest string) {
	t.Helper()
	vKX, vPub, vPriv := relayTestGenKeys(t)
	vTix, err := sess.Register(RoleViewer, vKX, vPub, time.Now().UTC())
	if err != nil {
		t.Fatalf("Register viewer: %v", err)
	}
	viewer.signPriv = vPriv
	viewer.ctrl = relayTestAdmitWithOption(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathControl, sess.IDString(), vTix.Control, option)
	viewer.media = relayTestAdmit(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathMedia, sess.IDString(), vTix.Media)

	hKX, hPub, hPriv := relayTestGenKeys(t)
	hTix, err := sess.Register(RoleHost, hKX, hPub, time.Now().UTC())
	if err != nil {
		t.Fatalf("Register host: %v", err)
	}
	if err := env.relay.Refresh(sess.ID(), time.Now().UTC()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	host.signPriv = hPriv
	host.media = relayTestAdmit(t, env.hostSrv, relayTestHostHTTP, relayTestHostOrigin, PathMedia, sess.IDString(), hTix.Media)
	host.ctrl = relayTestAdmit(t, env.hostSrv, relayTestHostHTTP, relayTestHostOrigin, PathControl, sess.IDString(), hTix.Control)

	authPub := env.auth.PublicKey()
	vMan := relayTestVerifySigned[Manifest](t, authPub, relayTestReadText(t, viewer.ctrl, 3*time.Second))
	hMan := relayTestVerifySigned[Manifest](t, authPub, relayTestReadText(t, host.ctrl, 3*time.Second))
	if vMan.Type != TypeManifest || hMan.SID != sess.IDString() || vMan.HostOrigin != relayTestHostOrigin {
		t.Fatalf("unexpected manifest: %+v", vMan)
	}
	digest, _ = sess.ManifestDigestString()

	var vCh1, hCh1 relayTestChallengeMsg
	_ = json.Unmarshal(relayTestReadText(t, viewer.ctrl, 3*time.Second), &vCh1)
	_ = json.Unmarshal(relayTestReadText(t, host.ctrl, 3*time.Second), &hCh1)

	vL1 := relayTestAnswerChallenge(t, authPub, &viewer, RoleViewer, digest, vCh1.Nonce, 1)
	if vL1.Seq != 1 || vL1.TTLMs <= 0 || vL1.TTLMs > sess.limits.lease.Milliseconds() || sess.CanForward(time.Now().UTC()) {
		t.Fatalf("viewer lease1 or premature forward: %+v", vL1)
	}
	if hL1 := relayTestAnswerChallenge(t, authPub, &host, RoleHost, digest, hCh1.Nonce, 1); hL1.Seq != 1 {
		t.Fatalf("host lease1: %+v", hL1)
	}
	for _, c := range []*websocket.Conn{viewer.ctrl, host.ctrl} {
		var rdy relayTestReadyMsg
		if err := json.Unmarshal(relayTestReadText(t, c, 3*time.Second), &rdy); err != nil || rdy.Type != TypeServerReady {
			t.Fatalf("expected ready, got %+v err=%v", rdy, err)
		}
	}
	return viewer, host, digest
}

func relayTestAssertBinaryRelay(t *testing.T, src, dst *websocket.Conn, frames ...[]byte) {
	t.Helper()
	for i, frame := range frames {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		wErrCh := make(chan error, 1)
		go func(b []byte) { wErrCh <- src.Write(ctx, websocket.MessageBinary, b) }(frame)
		typ, got, rErr := dst.Read(ctx)
		wErr := <-wErrCh
		cancel()
		if wErr != nil || rErr != nil || typ != websocket.MessageBinary || !bytes.Equal(got, frame) {
			t.Fatalf("binary frame %d mismatch: wErr=%v rErr=%v typ=%v len=%d", i, wErr, rErr, typ, len(got))
		}
	}
}

func TestRelayStrictHTTPAndInvalidAdmission(t *testing.T) {
	env := relayTestNewEnv(t)
	if _, err := NewHandler(HandlerConfig{Relay: env.relay, Role: RoleViewer, Host: "Viewer.Test", Origin: relayTestViewerOrigin}); !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("expected ErrInvalidHost, got %v", err)
	}
	if _, err := NewHandler(HandlerConfig{Relay: env.relay, Role: RoleViewer, Host: relayTestViewerHost, Origin: "https://viewer.frontera.test:443"}); !errors.Is(err, ErrInvalidOrigin) {
		t.Fatalf("expected ErrInvalidOrigin, got %v", err)
	}

	okHdr := http.Header{"Origin": {relayTestViewerOrigin}}
	spoofHdr := http.Header{"Origin": {relayTestViewerOrigin}, "X-Forwarded-Host": {relayTestViewerHost}, "Cookie": {"sid=x"}, "Authorization": {"Bearer x"}}
	httpRejects := []struct {
		host, uri string
		hdr       http.Header
		protos    []string
		wantCode  int
	}{
		{relayTestViewerHost, "/frontera/v2/other", okHdr, nil, http.StatusNotFound},
		{relayTestViewerHost, PathControl + "?ticket=x", okHdr, nil, http.StatusBadRequest},
		{relayTestViewerHost, PathControl, okHdr, []string{"secret"}, http.StatusBadRequest},
		{"wrong.frontera.test", PathControl, spoofHdr, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {"https://evil.frontera.test"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin, relayTestViewerOrigin}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "Cookie": {"sid=x"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "Authorization": {"Bearer x"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "Proxy-Authorization": {"Basic x"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "Forwarded": {"for=127.0.0.1;proto=https"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "X-Forwarded-For": {"127.0.0.1"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "X-Forwarded-Host": {relayTestViewerHost}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "X-Forwarded-Proto": {"https"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "X-Real-Ip": {"127.0.0.1"}}, nil, http.StatusForbidden},
		{relayTestViewerHost, PathControl, http.Header{"Origin": {relayTestViewerOrigin}, "Via": {"1.1 proxy"}}, nil, http.StatusForbidden},
	}
	for i, tc := range httpRejects {
		if _, code, err := relayTestDial(t, env.viewerSrv, tc.host, tc.uri, tc.hdr, tc.protos...); err == nil || code != tc.wantCode {
			t.Fatalf("http case %d: code=%d want=%d err=%v", i, code, tc.wantCode, err)
		}
	}

	resp, err := relayTestHTTPClient(t, env.viewerSrv).Post("http://"+relayTestViewerHost+PathControl, "text/plain", nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: status=%v err=%v", resp, err)
	}

	extReq := httptest.NewRequest(http.MethodGet, "http://"+relayTestViewerHost+PathControl, nil)
	extReq.RequestURI, extReq.Host, extReq.RemoteAddr = PathControl, relayTestViewerHost, "203.0.113.7:54321"
	extReq.Header.Set("Origin", relayTestViewerOrigin)
	extReq.Header.Set("X-Forwarded-For", "127.0.0.1")
	rec := httptest.NewRecorder()
	env.viewerH.ServeHTTP(rec, extReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback peer, got %d", rec.Code)
	}

	newValidWSReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://"+relayTestViewerHost+PathControl, nil)
		req.RequestURI, req.Host, req.RemoteAddr = PathControl, relayTestViewerHost, "127.0.0.1:54321"
		req.Header.Set("Origin", relayTestViewerOrigin)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		return req
	}
	if lane, code := validateUpgradeRequest(newValidWSReq(), relayTestViewerHost, relayTestViewerOrigin); code != 0 || lane != LaneControl {
		t.Fatalf("expected valid HTTP/1.1 websocket shape, got lane=%q code=%d", lane, code)
	}
	shapeMutations := []func(*http.Request){
		func(r *http.Request) { r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/1.0", 1, 0 },
		func(r *http.Request) { r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0 },
		func(r *http.Request) { r.ContentLength = 4 },
		func(r *http.Request) { r.ContentLength = -1 },
		func(r *http.Request) { r.Body = http.MaxBytesReader(httptest.NewRecorder(), http.NoBody, 1) },
		func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		func(r *http.Request) { r.Header.Set("Transfer-Encoding", "chunked") },
		func(r *http.Request) { r.Header.Set("Content-Length", "0") },
		func(r *http.Request) { r.Header.Set("Trailer", "X-Test") },
		func(r *http.Request) { r.Header.Del("Upgrade") },
		func(r *http.Request) { r.Header.Set("Upgrade", "websocket, h2c") },
		func(r *http.Request) { r.Header.Add("Upgrade", "websocket") },
		func(r *http.Request) { r.Header.Del("Connection") },
		func(r *http.Request) { r.Header.Set("Connection", "Upgrade, close") },
		func(r *http.Request) { r.Header.Set("Connection", "keep-alive") },
		func(r *http.Request) { r.Header.Add("Connection", "Upgrade") },
		func(r *http.Request) { r.Header.Del("Sec-WebSocket-Version") },
		func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", "8") },
		func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", "13, 8") },
		func(r *http.Request) { r.Header.Set("Sec-WebSocket-Version", " 13") },
		func(r *http.Request) { r.Header.Add("Sec-WebSocket-Version", "13") },
		func(r *http.Request) { r.Header.Del("Sec-WebSocket-Key") },
		func(r *http.Request) { r.Header.Set("Sec-WebSocket-Key", "bad-key") },
		func(r *http.Request) { r.Header.Add("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==") },
	}
	for i, mutate := range shapeMutations {
		req := newValidWSReq()
		mutate(req)
		w := httptest.NewRecorder()
		env.viewerH.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("shape case %d: got %d, want 400", i, w.Code)
		}
	}

	rawConn, err := net.DialTimeout("tcp", env.viewerSrv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = rawConn.Write([]byte("GET " + PathControl + " HTTP/1.1\r\n" +
		"Host: " + relayTestViewerHost + "\r\n" +
		"Origin: " + relayTestViewerOrigin + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"))
	var rawResp [256]byte
	n, _ := rawConn.Read(rawResp[:])
	_ = rawConn.Close()
	if !bytes.HasPrefix(rawResp[:n], []byte("HTTP/1.1 400 ")) {
		t.Fatalf("expected HTTP/1.1 400 for chunked GET upgrade, got %q", string(rawResp[:n]))
	}

	sess := relayTestNewSession(t, env)
	vKX, vPub, _ := relayTestGenKeys(t)
	vTix, _ := sess.Register(RoleViewer, vKX, vPub, time.Now().UTC())
	unknownSID := encodeB64URL([]byte("0123456789abcdef"))
	assertClosed := func(label string, idx int, conn *websocket.Conn) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _, rErr := conn.Read(ctx)
		ctxErr := ctx.Err()
		cancel()
		if rErr == nil {
			t.Fatalf("%s %d must fail and close socket", label, idx)
		}
		var timeoutErr interface{ Timeout() bool }
		if ctxErr != nil || errors.Is(rErr, context.DeadlineExceeded) || errors.Is(rErr, context.Canceled) || (errors.As(rErr, &timeoutErr) && timeoutErr != nil && timeoutErr.Timeout()) {
			t.Fatalf("%s %d timed out instead of closing socket: err=%v ctxErr=%v", label, idx, rErr, ctxErr)
		}
	}
	for i, tc := range []struct {
		srv                *httptest.Server
		host, origin, body string
	}{
		{env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, `{"sid":"` + unknownSID + `","ticket":"` + vTix.Control + `"}`},
		{env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, `{"sid":"` + sess.IDString() + `","ticket":"` + vTix.Media + `"}`},
		{env.hostSrv, relayTestHostHTTP, relayTestHostOrigin, `{"sid":"` + sess.IDString() + `","ticket":"` + vTix.Control + `"}`},
		{env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, `{"sid":"bad","ticket":"bad"}`},
	} {
		c, _, dErr := relayTestDial(t, tc.srv, tc.host, PathControl, http.Header{"Origin": {tc.origin}})
		if dErr != nil {
			t.Fatalf("bad admit dial %d: %v", i, dErr)
		}
		relayTestWriteText(t, c, []byte(tc.body))
		assertClosed("bad admit", i, c)
	}
	if st := sess.Status(time.Now().UTC()); st.State != StateJoining || st.ViewerControlReady {
		t.Fatalf("legitimate session altered by invalid joins: %+v", st)
	}
	good := relayTestAdmit(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathControl, sess.IDString(), vTix.Control)
	relayTestWaitUntil(t, 2*time.Second, func() bool {
		return sess.Status(time.Now().UTC()).ViewerControlReady
	})
	replay := relayTestAdmit(t, env.viewerSrv, relayTestViewerHost, relayTestViewerOrigin, PathControl, sess.IDString(), vTix.Control)
	assertClosed("replay", 0, replay)
	if st := sess.Status(time.Now().UTC()); st.State != StateJoining || !st.ViewerControlReady {
		t.Fatalf("replay must fail without terminating active session: %+v", st)
	}
	_ = good.CloseNow()
}

func TestLaneTotalsOnlyRefreshOnFleetGrant(t *testing.T) {
	for _, fleet := range []bool{false, true} {
		start := testBaseTime()
		cfg := validConfig(start)
		cfg.Payload, cfg.Renewable, cfg.GrantExpiry = PayloadConsoleV2, fleet, start.Add(time.Minute)
		if fleet {
			cfg.HardExpiry = time.UnixMilli(RenewableExpiryMs)
		}
		_, clock, sess, _, _, _ := setupActiveConfig(t, start, cfg)
		_, first := sess.inputWindow()
		frames := laneVolume{grant: first, frames: maxCtrlFrames}
		bytes := laneVolume{grant: first, bytes: maxMediaBytes}
		check := func(want bool) {
			t.Helper()
			_, grant := sess.inputWindow()
			if frames.take(grant, 1, maxCtrlFrames, maxCtrlBytes) != want ||
				bytes.take(grant, 1, maxMediaFrames, maxMediaBytes) != want {
				t.Fatalf("fleet=%t: lane totals should admit=%t", fleet, want)
			}
		}
		check(false)
		now := clock.Advance(time.Second)
		if err := sess.RefreshProgress(now); err != nil {
			t.Fatal(err)
		}
		check(false)
		if err := sess.ExtendGrant(now.Add(time.Minute), now); err != nil {
			t.Fatal(err)
		}
		check(fleet)
	}
}

func TestRelayTwoRoleProgressBinaryAndConfirmedStop(t *testing.T) {
	env := relayTestNewEnv(t)
	sess := relayTestNewSession(t, env)
	viewer, host, digest := relayTestBootstrap(t, env, sess)

	relayTestAssertBinaryRelay(t, host.media, viewer.media, []byte{0x01}, bytes.Repeat([]byte{0xab}, 4096), bytes.Repeat([]byte{0xfe}, MaxHostMediaBytes))
	relayTestAssertBinaryRelay(t, viewer.media, host.media, []byte{0x02}, bytes.Repeat([]byte{0x5c}, MaxViewerMediaBytes))

	timer := time.NewTimer(time.Second)
	<-timer.C
	if l := relayTestAnswerChallenge(t, env.auth.PublicKey(), &viewer, RoleViewer, digest, viewer.nextNonce, 2); l.Seq != 2 {
		t.Fatalf("viewer renew seq 2: %+v", l)
	}
	if l := relayTestAnswerChallenge(t, env.auth.PublicKey(), &host, RoleHost, digest, host.nextNonce, 2); l.Seq != 2 {
		t.Fatalf("host renew seq 2: %+v", l)
	}

	relayTestWriteText(t, viewer.ctrl, []byte(`{"type":"stop"}`))
	vStop := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, viewer.ctrl, 3*time.Second))
	hStop := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, host.ctrl, 3*time.Second))
	if vStop.Type != TypeStop || vStop.Challenge != hStop.Challenge || vStop.Digest != digest {
		t.Fatalf("stop notice mismatch: %+v vs %+v", vStop, hStop)
	}
	receipt, _ := SignPayload(host.signPriv, StopConfirmation{Type: TypeStopped, Digest: digest, Challenge: hStop.Challenge})
	relayTestWriteText(t, host.ctrl, receipt)

	for _, c := range []*websocket.Conn{viewer.ctrl, host.ctrl} {
		ended := relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), relayTestReadText(t, c, 3*time.Second))
		if ended.Type != TypeEnded || !ended.Confirmed || ended.Reason != ReasonStopConfirmed || ended.Digest != digest {
			t.Fatalf("expected confirmed ended, got %+v", ended)
		}
	}
	if confirmed, ok := <-sess.Result(); !ok || !confirmed {
		t.Fatalf("expected intact confirmed=true result, got %v ok=%v", confirmed, ok)
	}
}

// Over real sockets: both ends read the payload in the manifest that they check, and their leases have its length.
func TestRelayCarriesThePayloadToBothEnds(t *testing.T) {
	for _, test := range payloadTimes {
		env := relayTestNewEnv(t)
		sess := relayTestNewPayloadSession(t, env, test.payload)
		viewer, host, digest := relayTestBootstrap(t, env, sess)
		if wire, err := sess.SignedManifestBytes(); err != nil || relayTestVerifySigned[Manifest](t, env.auth.PublicKey(), wire).Payload != test.payload {
			t.Fatalf("manifest of %q: %v", test.payload, err)
		}
		for role, peer := range map[Role]*relayTestPeer{RoleViewer: &viewer, RoleHost: &host} {
			if lease := relayTestAnswerChallenge(t, env.auth.PublicKey(), peer, role, digest, peer.nextNonce, 2); lease.TTLMs != test.lease.Milliseconds() && lease.TTLMs != test.lease.Milliseconds()-1 {
				t.Fatalf("%q: lease of the %s with %d ms", test.payload, role, lease.TTLMs)
			}
		}
		relayTestAssertBinaryRelay(t, host.media, viewer.media, bytes.Repeat([]byte{0x31}, largestPicture))
		relayTestAssertBinaryRelay(t, viewer.media, host.media, []byte{0x41})
	}
}

func TestRelayLeaseExpiryAndUnconfirmedCleanup(t *testing.T) {
	t.Run("MalformedMediaAndUnconfirmedHostDrop", func(t *testing.T) {
		env := relayTestNewEnv(t)
		sess := relayTestNewSession(t, env)
		viewer, host, digest := relayTestBootstrap(t, env, sess)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = viewer.media.Write(ctx, websocket.MessageBinary, make([]byte, MaxViewerMediaBytes+1))
		cancel()

		vStop := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, viewer.ctrl, 3*time.Second))
		hStop := relayTestVerifySigned[StopNotice](t, env.auth.PublicKey(), relayTestReadText(t, host.ctrl, 3*time.Second))
		if vStop.Type != TypeStop || hStop.Digest != digest {
			t.Fatalf("expected signed stop notice: %+v", vStop)
		}
		_ = host.ctrl.CloseNow()

		ended := relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), relayTestReadText(t, viewer.ctrl, 3*time.Second))
		if ended.Type != TypeEnded || ended.Confirmed || ended.Reason != ReasonStopUnconfirmed {
			t.Fatalf("expected unconfirmed ended, got %+v", ended)
		}
		if confirmed, ok := <-sess.Result(); !ok || confirmed {
			t.Fatalf("expected intact confirmed=false result, got %v ok=%v", confirmed, ok)
		}
	})

	t.Run("LeaseExpiryHaltsRelay", func(t *testing.T) {
		env := relayTestNewEnv(t)
		sess := relayTestNewSession(t, env)
		viewer, host, digest := relayTestBootstrap(t, env, sess)

		time.Sleep(1500 * time.Millisecond)
		_ = env.relay.Refresh(sess.ID(), time.Now().UTC())

		for _, c := range []*websocket.Conn{viewer.ctrl, host.ctrl} {
			ended := relayTestVerifySigned[EndedNotice](t, env.auth.PublicKey(), relayTestReadText(t, c, 4*time.Second))
			if ended.Type != TypeEnded || ended.Confirmed || ended.Reason != ReasonLeaseExpired || ended.Digest != digest {
				t.Fatalf("expected lease_expired ended, got %+v", ended)
			}
		}
		if sess.CanForward(time.Now().UTC()) {
			t.Fatal("forwarding must be disabled after lease expiry")
		}
		if confirmed, ok := <-sess.Result(); !ok || confirmed {
			t.Fatalf("expected intact confirmed=false result, got %v ok=%v", confirmed, ok)
		}
	})
}
