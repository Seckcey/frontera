package tunnel

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fixtureCSRFHeader    = "X-Frontera-Fixture"
	fixtureCSRFValue     = "1"
	viewerCookieName     = "frontera_fixture_viewer"
	hostCookieName       = "frontera_fixture_host"
	maxFixtureAssetBytes = 8 << 20
	fixtureSessionTTL    = 90 * time.Second
	fixtureCookieTTL     = 2 * time.Minute
	fixtureHardTimeout   = 2 * time.Minute
	fixtureHTML          = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Frontera Fixture</title></head>\n<body>\n<div id=\"status\"></div>\n<canvas id=\"screen\" width=\"960\" height=\"600\"></canvas>\n<script type=\"module\" src=\"/fixture.js\"></script>\n</body>\n</html>\n"
)

type fixtureCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	URL      string `json:"url"`
	HTTPOnly bool   `json:"httpOnly"`
	Secure   bool   `json:"secure"`
	SameSite string `json:"sameSite"`
	Expires  int64  `json:"expires"`
}

type fixtureStartup struct {
	ViewerOrigin string        `json:"viewerOrigin"`
	HostOrigin   string        `json:"hostOrigin"`
	ViewerCookie fixtureCookie `json:"viewerCookie"`
	HostCookie   fixtureCookie `json:"hostCookie"`
}

type bootstrapTickets struct {
	Control string `json:"control"`
	Media   string `json:"media"`
}

type tunnelBootstrap struct {
	Role               Role             `json:"role"`
	SID                string           `json:"sid"`
	Binding            string           `json:"binding"`
	Purpose            string           `json:"purpose"`
	ViewerOrigin       string           `json:"viewerOrigin"`
	HostOrigin         string           `json:"hostOrigin"`
	SourceOrigin       string           `json:"sourceOrigin"`
	SocketTarget       string           `json:"socketTarget"`
	AuthorityPublicKey string           `json:"authorityPublicKey"`
	HardExpiryMs       int64            `json:"hardExpiryMs"`
	Tickets            bootstrapTickets `json:"tickets"`
}

type fixtureEnv struct {
	auth         *Authority
	authPub      []byte
	authPubB64   string
	relay        *Relay
	binding      [32]byte
	assetJS      []byte
	viewerOrigin string
	hostOrigin   string
	cookieExpiry time.Time
	backendErr   atomic.Pointer[error]

	mu   sync.Mutex
	sess *Session
}

func TestTunnelBrowserFixture(t *testing.T) {
	if os.Getenv("FRONTERA_TUNNEL_FIXTURE") != "1" {
		t.Skip("skipping browser fixture; set FRONTERA_TUNNEL_FIXTURE=1")
	}
	assetJS, err := loadFixtureAsset()
	if err != nil {
		t.Fatalf("fixture asset: %v", err)
	}
	auth, err := NewAuthority()
	if err != nil {
		t.Fatalf("authority: %v", err)
	}
	var binding [32]byte
	for isZero(binding[:]) {
		if _, err := rand.Read(binding[:]); err != nil {
			t.Fatalf("binding rng: %v", err)
		}
	}

	vTLS := newLoopbackTLSServer(t)
	hTLS := newLoopbackTLSServer(t)
	vHost := vTLS.Listener.Addr().String()
	hHost := hTLS.Listener.Addr().String()
	if vHost == hHost {
		_ = vTLS.Listener.Close()
		_ = hTLS.Listener.Close()
		t.Fatal("duplicate loopback listener port")
	}
	vOrigin, err1 := parseHTTPSOrigin("https://" + vHost)
	hOrigin, err2 := parseHTTPSOrigin("https://" + hHost)
	if err1 != nil || err2 != nil {
		_ = vTLS.Listener.Close()
		_ = hTLS.Listener.Close()
		t.Fatalf("invalid loopback origins: %v / %v", err1, err2)
	}

	relay := NewRelay()
	authPub := auth.PublicKey()
	cookieExp := time.Now().UTC().Add(fixtureCookieTTL)
	env := &fixtureEnv{
		auth:         auth,
		authPub:      authPub,
		authPubB64:   encodeB64URL(authPub),
		relay:        relay,
		binding:      binding,
		assetJS:      assetJS,
		viewerOrigin: vOrigin,
		hostOrigin:   hOrigin,
		cookieExpiry: cookieExp,
	}

	vRelayH, err := NewHandler(HandlerConfig{Relay: relay, Role: RoleViewer, Host: vHost, Origin: vOrigin})
	if err != nil {
		t.Fatalf("viewer relay handler: %v", err)
	}
	hRelayH, err := NewHandler(HandlerConfig{Relay: relay, Role: RoleHost, Host: hHost, Origin: hOrigin})
	if err != nil {
		t.Fatalf("host relay handler: %v", err)
	}
	vBackend := httptest.NewServer(env.wrapRelayBackend(vRelayH))
	hBackend := httptest.NewServer(env.wrapRelayBackend(hRelayH))
	if !strings.HasPrefix(vBackend.Listener.Addr().String(), "127.0.0.1:") || !strings.HasPrefix(hBackend.Listener.Addr().String(), "127.0.0.1:") {
		t.Fatal("relay backend must bind to 127.0.0.1")
	}

	vProxy, vProxyTr, err := newSanitizedProxy(vBackend.URL)
	if err != nil {
		t.Fatalf("viewer proxy: %v", err)
	}
	hProxy, hProxyTr, err := newSanitizedProxy(hBackend.URL)
	if err != nil {
		t.Fatalf("host proxy: %v", err)
	}

	vToken := randomToken32(t)
	hToken := randomToken32(t)
	for hToken == vToken {
		hToken = randomToken32(t)
	}
	vCookie := fixtureCookie{Name: viewerCookieName, Value: vToken, URL: vOrigin, HTTPOnly: true, Secure: true, SameSite: "Strict", Expires: cookieExp.Unix()}
	hCookie := fixtureCookie{Name: hostCookieName, Value: hToken, URL: hOrigin, HTTPOnly: true, Secure: true, SameSite: "Strict", Expires: cookieExp.Unix()}

	vTLS.Config.Handler = env.roleHandler(RoleViewer, vHost, vOrigin, vCookie, vProxy)
	hTLS.Config.Handler = env.roleHandler(RoleHost, hHost, hOrigin, hCookie, hProxy)
	vTLS.StartTLS()
	hTLS.StartTLS()

	t.Cleanup(func() {
		_ = relay.Close()
		vTLS.CloseClientConnections()
		vTLS.Close()
		hTLS.CloseClientConnections()
		hTLS.Close()
		vProxyTr.CloseIdleConnections()
		hProxyTr.CloseIdleConnections()
		vBackend.CloseClientConnections()
		vBackend.Close()
		hBackend.CloseClientConnections()
		hBackend.Close()
		if errPtr := env.backendErr.Load(); errPtr != nil {
			t.Errorf("backend sanitation violation: %v", *errPtr)
		}
	})

	startupRaw, err := json.Marshal(fixtureStartup{ViewerOrigin: vOrigin, HostOrigin: hOrigin, ViewerCookie: vCookie, HostCookie: hCookie})
	if err != nil {
		t.Fatalf("marshal startup: %v", err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "FRONTERA_FIXTURE=%s\n", startupRaw); err != nil {
		t.Fatalf("write startup: %v", err)
	}

	stdinDone := make(chan struct{})
	go func() {
		defer close(stdinDone)
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 256), 1024)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "quit" {
				return
			}
		}
	}()

	waitDur := fixtureHardTimeout
	if dl, ok := t.Deadline(); ok {
		if rem := time.Until(dl) - 2*time.Second; rem > 0 && rem < waitDur {
			waitDur = rem
		}
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-stdinDone:
	case <-timer.C:
		t.Fatal("fixture hard timeout reached without stdin quit/EOF")
	}
}

func (f *fixtureEnv) wrapRelayBackend(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Cookies()) != 0 {
			err := errors.New("cookie leaked to relay backend")
			f.backendErr.CompareAndSwap(nil, &err)
			http.Error(w, "forbidden header", http.StatusForbidden)
			return
		}
		for k := range r.Header {
			if isStripProxyHeader(k) {
				err := fmt.Errorf("forbidden header leaked to relay backend: %s", k)
				f.backendErr.CompareAndSwap(nil, &err)
				http.Error(w, "forbidden header", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (f *fixtureEnv) roleHandler(role Role, roleHost, roleOrigin string, cookie fixtureCookie, rp *httputil.ReverseProxy) http.Handler {
	socketTarget := "wss://" + roleHost
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.URL == nil {
			setSecurityHeaders(w, socketTarget)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case PathControl, PathMedia:
			if r.RequestURI != r.URL.Path {
				setSecurityHeaders(w, socketTarget)
				if strings.HasPrefix(r.RequestURI, r.URL.Path+"?") {
					http.Error(w, "bad query", http.StatusBadRequest)
					return
				}
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodGet {
				setSecurityHeaders(w, socketTarget)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			ing := r.Clone(r.Context())
			ing.Header.Set("X-Forwarded-For", "198.51.100.10")
			ing.Header.Set("X-Forwarded-Proto", "https")
			ing.Header.Set("X-Forwarded-Host", r.Host)
			ing.Header.Set("Forwarded", "for=198.51.100.10;proto=https")
			ing.Header.Set("X-Real-Ip", "198.51.100.10")
			ing.Header.Set("Via", "1.1 synthetic-ingress")
			if ing.Header.Get("Authorization") == "" {
				ing.Header.Set("Authorization", "Bearer synthetic-ingress")
			}
			rp.ServeHTTP(w, ing)
			return
		case "/", "/fixture.js", "/register", "/progress", "/stop":
			setSecurityHeaders(w, socketTarget)
			if r.RequestURI != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery {
				http.NotFound(w, r)
				return
			}
		default:
			setSecurityHeaders(w, socketTarget)
			http.NotFound(w, r)
			return
		}

		switch r.URL.Path {
		case "/", "/fixture.js":
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if !f.authorizeRole(r, roleHost, cookie) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(fixtureHTML))
				return
			}
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write(f.assetJS)
		case "/register":
			f.handleRegister(w, r, role, roleHost, roleOrigin, cookie)
		case "/progress":
			f.handleProgress(w, r, role, roleHost, roleOrigin, cookie)
		case "/stop":
			f.handleStop(w, r, roleHost, roleOrigin, cookie)
		}
	})
}

func (f *fixtureEnv) handleRegister(w http.ResponseWriter, r *http.Request, role Role, roleHost, roleOrigin string, cookie fixtureCookie) {
	body, ok := f.validateJSONPost(w, r, roleHost, roleOrigin, cookie, 512)
	if !ok {
		return
	}
	fields, err := decodeStrictObject(body, "kx", "sign")
	if err != nil {
		http.Error(w, "malformed body", http.StatusBadRequest)
		return
	}
	var kxB64, signB64 string
	if unmarshalStrictString(fields["kx"], &kxB64) != nil || unmarshalStrictString(fields["sign"], &signB64) != nil {
		http.Error(w, "malformed keys", http.StatusBadRequest)
		return
	}
	if string(body) != `{"kx":"`+kxB64+`","sign":"`+signB64+`"}` {
		http.Error(w, "non-canonical body", http.StatusBadRequest)
		return
	}
	kxPub, err1 := decodeB64URLFixed(kxB64, 32)
	signPub, err2 := decodeB64URLFixed(signB64, 32)
	if err1 != nil || err2 != nil ||
		validateX25519PublicKey(kxPub) != nil ||
		validateEd25519PublicKey(signPub) != nil ||
		bytes.Equal(kxPub, signPub) ||
		bytes.Equal(kxPub, f.authPub) ||
		bytes.Equal(signPub, f.authPub) {
		http.Error(w, "invalid keys", http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	now := time.Now().UTC()
	created := false
	if f.sess == nil {
		s, err := f.auth.NewSession(SessionConfig{
			Binding:      f.binding,
			Purpose:      PurposeStaff,
			ViewerOrigin: f.viewerOrigin,
			HostOrigin:   f.hostOrigin,
			HardExpiry:   now.Add(fixtureSessionTTL),
		}, now)
		if err != nil {
			f.mu.Unlock()
			http.Error(w, "session init failed", http.StatusInternalServerError)
			return
		}
		if err := f.relay.Add(s); err != nil {
			f.mu.Unlock()
			http.Error(w, "relay add failed", http.StatusInternalServerError)
			return
		}
		f.sess = s
		created = true
	}
	sess := f.sess
	tickets, err := sess.Register(role, kxPub, signPub, now)
	if err != nil && created {
		f.relay.Remove(sess.ID())
		f.sess = nil
	}
	f.mu.Unlock()

	if err != nil {
		code := http.StatusConflict
		if errors.Is(err, ErrInvalidKey) {
			code = http.StatusBadRequest
		}
		http.Error(w, "register rejected", code)
		return
	}

	writeJSON(w, tunnelBootstrap{
		Role:               role,
		SID:                sess.IDString(),
		Binding:            encodeB64URL(f.binding[:]),
		Purpose:            PurposeStaff,
		ViewerOrigin:       f.viewerOrigin,
		HostOrigin:         f.hostOrigin,
		SourceOrigin:       roleOrigin,
		SocketTarget:       "wss://" + roleHost,
		AuthorityPublicKey: f.authPubB64,
		HardExpiryMs:       sess.HardExpiry().UnixMilli(),
		Tickets:            bootstrapTickets{Control: tickets.Control, Media: tickets.Media},
	})
}

func (f *fixtureEnv) handleProgress(w http.ResponseWriter, r *http.Request, role Role, roleHost, roleOrigin string, cookie fixtureCookie) {
	body, ok := f.validateJSONPost(w, r, roleHost, roleOrigin, cookie, 16)
	if !ok {
		return
	}
	if string(body) != "{}" {
		http.Error(w, "non-canonical body", http.StatusBadRequest)
		return
	}
	if role != RoleViewer {
		http.Error(w, "viewer only", http.StatusForbidden)
		return
	}
	f.mu.Lock()
	sess := f.sess
	f.mu.Unlock()
	if sess == nil || f.relay.Refresh(sess.ID(), time.Now().UTC()) != nil {
		http.Error(w, "refresh rejected", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (f *fixtureEnv) handleStop(w http.ResponseWriter, r *http.Request, roleHost, roleOrigin string, cookie fixtureCookie) {
	body, ok := f.validateJSONPost(w, r, roleHost, roleOrigin, cookie, 16)
	if !ok {
		return
	}
	if string(body) != "{}" {
		http.Error(w, "non-canonical body", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	sess := f.sess
	f.mu.Unlock()
	if sess == nil {
		http.Error(w, "session not started", http.StatusConflict)
		return
	}
	_, _ = sess.Stop(time.Now().UTC())
	f.relay.Remove(sess.ID())
	writeJSON(w, map[string]bool{"ok": true})
}

func (f *fixtureEnv) validateJSONPost(w http.ResponseWriter, r *http.Request, roleHost, roleOrigin string, cookie fixtureCookie, maxBytes int64) ([]byte, bool) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return nil, false
	}
	if !f.authorizeRole(r, roleHost, cookie) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != roleOrigin {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return nil, false
	}
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
		http.Error(w, "cross-site rejected", http.StatusForbidden)
		return nil, false
	}
	if hdr := r.Header.Values(fixtureCSRFHeader); len(hdr) != 1 || hdr[0] != fixtureCSRFValue {
		http.Error(w, "missing custom header", http.StatusForbidden)
		return nil, false
	}
	cts := r.Header.Values("Content-Type")
	if len(cts) != 1 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return nil, false
	}
	mt, params, err := mime.ParseMediaType(cts[0])
	if err != nil || mt != "application/json" || (len(params) > 0 && !(len(params) == 1 && strings.EqualFold(params["charset"], "utf-8"))) {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil || len(body) == 0 || int64(len(body)) > maxBytes {
		http.Error(w, "invalid body size", http.StatusBadRequest)
		return nil, false
	}
	return body, true
}

func (f *fixtureEnv) authorizeRole(r *http.Request, roleHost string, expected fixtureCookie) bool {
	if r.TLS == nil || r.Host != roleHost || !time.Now().UTC().Before(f.cookieExpiry) {
		return false
	}
	if hosts := r.Header.Values("Host"); len(hosts) > 1 || (len(hosts) == 1 && hosts[0] != roleHost) {
		return false
	}
	if len(r.Header.Values("Cookie")) != 1 {
		return false
	}
	cookies := r.Cookies()
	if len(cookies) != 1 || cookies[0].Name != expected.Name {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookies[0].Value), []byte(expected.Value)) == 1
}

func newSanitizedProxy(targetURL string) (*httputil.ReverseProxy, *http.Transport, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, nil, err
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	tr := &http.Transport{ForceAttemptHTTP2: false, MaxIdleConns: 8, IdleConnTimeout: 10 * time.Second}
	rp.Transport = tr
	rp.ErrorLog = log.New(io.Discard, "", 0)
	baseDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origHost := req.Host
		origOrigins := slices.Clone(req.Header.Values("Origin"))
		baseDirector(req)
		req.Host = origHost
		req.Header.Del("Host")
		for k := range req.Header {
			if isStripProxyHeader(k) {
				delete(req.Header, k)
			}
		}
		delete(req.Header, "Origin")
		for _, v := range origOrigins {
			req.Header.Add("Origin", v)
		}
		req.Header["X-Forwarded-For"] = nil
	}
	return rp, tr, nil
}

func isStripProxyHeader(k string) bool {
	if isForbiddenProxyHeader(k) {
		return true
	}
	lk := strings.ToLower(k)
	return lk == "proxy-connection" || lk == "x-proxyuser-ip" || strings.HasPrefix(lk, "x-original-") || strings.HasPrefix(lk, "cf-")
}

func loadFixtureAsset() ([]byte, error) {
	p := os.Getenv("FRONTERA_TUNNEL_ASSET")
	if p == "" || !filepath.IsAbs(p) {
		return nil, errors.New("FRONTERA_TUNNEL_ASSET must be an absolute path")
	}
	lfi, err := os.Lstat(p)
	if err != nil || !lfi.Mode().IsRegular() {
		return nil, errors.New("FRONTERA_TUNNEL_ASSET must be a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxFixtureAssetBytes {
		return nil, errors.New("FRONTERA_TUNNEL_ASSET invalid mode or size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFixtureAssetBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxFixtureAssetBytes {
		return nil, errors.New("FRONTERA_TUNNEL_ASSET read out of bounds")
	}
	return data, nil
}

func newLoopbackTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1: %v", err)
	}
	srv := httptest.NewUnstartedServer(nil)
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Config.ReadHeaderTimeout = 5 * time.Second
	srv.Config.IdleTimeout = 30 * time.Second
	return srv
}

func randomToken32(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("token rng: %v", err)
	}
	return encodeB64URL(b[:])
}

func setSecurityHeaders(w http.ResponseWriter, socketTarget string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' "+socketTarget+"; img-src 'self' blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
}

func writeJSON(w http.ResponseWriter, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encode failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(raw)
}
