package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
)

const (
	maxSessions = 16
	maxSockets  = 48
)

type service struct {
	origin  *url.URL
	localIP netip.Addr
	web     string
	relay   *testRelay
	timing  sessionTiming
	pairing *pairingState

	mu           sync.Mutex
	sessions     map[string]*session
	closing      bool
	socketCount  int
	sockets      sync.WaitGroup
	createQuota  timeQuota
	upgradeQuota timeQuota
}

type timeQuota struct {
	start time.Time
	count int
}

func (quota *timeQuota) take(now time.Time, window time.Duration, limit int) bool {
	if now.Sub(quota.start) >= window {
		quota.start = now
		quota.count = 0
	}
	if quota.count >= limit {
		return false
	}
	quota.count++
	return true
}

func newService(origin *url.URL, localIP netip.Addr, web string, relay *testRelay) *service {
	return &service{
		origin: origin, localIP: localIP, web: web, relay: relay, sessions: make(map[string]*session),
		timing: sessionTiming{
			join: 2 * time.Minute, lifetime: 30 * time.Minute,
			lease: 60 * time.Second, renew: 20 * time.Second, receipt: 3 * time.Second,
		},
	}
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setResponseHeaders(w, s.origin)
	if r.Host != s.origin.Host || r.URL.IsAbs() || (r.TLS != nil) != (s.origin.Scheme == "https") {
		http.Error(w, "invalid host", http.StatusForbidden)
		return
	}
	if s.pairing != nil && !s.isLocalOperator(r) {
		http.Error(w, "operator access denied", http.StatusForbidden)
		return
	}
	if !allowRequestPath(w, r) {
		return
	}
	switch r.URL.Path {
	case "/api/sessions":
		s.createSession(w, r)
	case "/api/capabilities":
		s.operatorCapabilities(w, r)
	case "/ws":
		scope := labSocket
		if s.pairing != nil {
			scope = hostSocket
		}
		s.serveSocket(w, r, scope, s.origin.String(), nativeOrigin)
	default:
		if s.pairing != nil && strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		s.serveWeb(w, r)
	}
}

func setResponseHeaders(w http.ResponseWriter, origin *url.URL) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
	wsScheme := "ws"
	if origin.Scheme == "https" {
		wsScheme = "wss"
	}
	header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "+
		"img-src 'self' data:; media-src 'self' blob:; connect-src 'self' "+wsScheme+"://"+origin.Host+"; "+
		"base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
}

func allowRequestPath(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "query parameters are not accepted", http.StatusBadRequest)
		return false
	}
	return true
}

func hasForwardingHeaders(headers http.Header, strict bool) bool {
	for header := range headers {
		name := strings.ToLower(header)
		if strict {
			name = strings.ReplaceAll(name, "_", "-")
			if strings.HasPrefix(name, "tailscale-") {
				return true
			}
		}
		if strings.HasPrefix(name, "x-forwarded-") || strings.HasPrefix(name, "cf-connecting-") {
			return true
		}
		switch name {
		case "forwarded", "via", "cf-ray", "cf-visitor", "true-client-ip", "x-real-ip", "x-original-forwarded-for":
			return true
		}
	}
	return false
}

func (s *service) isLocalOperator(r *http.Request) bool {
	if hasForwardingHeaders(r.Header, s.pairing != nil) {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && (ip.Unmap().IsLoopback() || ip.Unmap() == s.localIP)
}

func (s *service) operatorCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && !s.isLocalOperator(r) {
		http.Error(w, "operator access denied", http.StatusForbidden)
		return
	}
	result := capabilities{Relay: s.relay != nil}
	if s.pairing != nil {
		result.Pairing = "operator"
		result.ViewerOrigin = s.pairing.config.origin.String()
	}
	serveCapabilities(w, r, s.origin.String(), result)
}

func serveCapabilities(w http.ResponseWriter, r *http.Request, origin string, result capabilities) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Origin")) != 0 && !allowsOrigin(r, origin) {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *service) createSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.isLocalOperator(r) || !allowsOrigin(r, s.origin.String()) {
		http.Error(w, "operator access denied", http.StatusForbidden)
		return
	}
	if !requireJSON(w, r) {
		return
	}
	now := time.Now()
	s.mu.Lock()
	allowed := !s.closing && s.createQuota.take(now, 10*time.Second, 12)
	s.mu.Unlock()
	if !allowed {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	fields, ok := readRequestObject(w, r, "session")
	if !ok {
		return
	}
	var relayRequested bool
	if len(fields) != 0 {
		var requested *bool
		if len(fields) != 1 || json.Unmarshal(fields["relay"], &requested) != nil || requested == nil {
			http.Error(w, "invalid session request", http.StatusBadRequest)
			return
		}
		relayRequested = *requested
	}
	if s.pairing != nil && !relayRequested {
		http.Error(w, "pairing requires relay", http.StatusBadRequest)
		return
	}
	if relayRequested && s.relay == nil {
		http.Error(w, "local TURN is unavailable", http.StatusServiceUnavailable)
		return
	}
	invite, ok := s.newInvitation(time.Now(), relayRequested)
	if !ok {
		http.Error(w, "session capacity reached", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusCreated, invite)
}

func requireJSON(w http.ResponseWriter, r *http.Request) bool {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || mediaType != "application/json" ||
		(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
		return false
	}
	return true
}

func readRequestObject(w http.ResponseWriter, r *http.Request, name string) (map[string]json.RawMessage, bool) {
	body := http.MaxBytesReader(w, r.Body, 256)
	payload, err := io.ReadAll(body)
	if err != nil {
		http.Error(w, "unable to read "+name+" request", http.StatusBadRequest)
		return nil, false
	}
	fields, err := readObject(bytes.NewReader(payload))
	if err != nil || !utf8.Valid(payload) {
		http.Error(w, "invalid "+name+" request", http.StatusBadRequest)
		return nil, false
	}
	return fields, true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func allowsOrigin(r *http.Request, accepted ...string) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		return false
	}
	for _, origin := range accepted {
		if origins[0] == origin {
			return true
		}
	}
	return false
}

func (s *service) serveWeb(w http.ResponseWriter, r *http.Request) {
	asset := strings.TrimPrefix(r.URL.Path, "/")
	if asset == "" {
		asset = "index.html"
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	if !fs.ValidPath(asset) || strings.HasPrefix(asset, ".") || strings.Contains(asset, "/.") ||
		strings.ContainsAny(asset, `\:`) {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(s.web)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	file, err := root.Open(asset)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, path.Base(asset), time.Time{}, file)
}

type peer struct {
	conn       *websocket.Conn
	queue      chan any
	overloaded chan struct{}
	scope      socketScope

	// The service lock guards fields below, along with queue sends and closure.
	session       *session
	role          participant
	requestedStop bool
	closed        bool
	slow          bool
}

type socketScope int

const (
	labSocket socketScope = iota
	hostSocket
	viewerSocket
	managedSocket
	managedHostSocket
	managedViewerSocket
	assignedViewerSocket
)

func (p *peer) send(message any) {
	if p == nil || p.closed || p.slow {
		return
	}
	select {
	case p.queue <- message:
	default:
		p.slow = true
		close(p.overloaded)
	}
}

func (p *peer) closeQueue() {
	p.session = nil
	p.closed = true
	close(p.queue)
}

func (s *service) serveSocket(w http.ResponseWriter, r *http.Request, scope socketScope, origins ...string) {
	if !allowsOrigin(r, origins...) {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	accepted := !s.closing && s.socketCount < maxSockets && s.upgradeQuota.take(time.Now(), 10*time.Second, maxSockets)
	if accepted {
		s.socketCount++
		s.sockets.Add(1)
	}
	s.mu.Unlock()
	if !accepted {
		http.Error(w, "signaling capacity reached", http.StatusTooManyRequests)
		return
	}
	defer func() {
		s.mu.Lock()
		s.socketCount--
		s.mu.Unlock()
		s.sockets.Done()
	}()

	var pingQuota timeQuota
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: origins,
		OnPingReceived: func(context.Context, []byte) bool {
			return pingQuota.take(time.Now(), time.Second, 4)
		},
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(maxFrameBytes)
	p := &peer{conn: conn, queue: make(chan any, 16), overloaded: make(chan struct{}), scope: scope}
	written := make(chan struct{})
	go func() {
		defer close(written)
		defer conn.CloseNow()
		p.write()
	}()
	p.read(s)
	s.disconnect(p)
	<-written
}

func (p *peer) read(s *service) {
	joinContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	kind, payload, err := p.conn.Read(joinContext)
	cancel()
	for err == nil {
		cmd, parseErr := readCommand(payload)
		if kind != websocket.MessageText || parseErr != nil {
			s.reject(p, "invalid message")
			return
		}
		if !s.apply(p, cmd) {
			return
		}
		kind, payload, err = p.conn.Read(context.Background())
	}
}

func (p *peer) write() {
	ping := time.NewTicker(10 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-p.overloaded:
			return
		case message, ok := <-p.queue:
			if !ok {
				return
			}
			payload, err := json.Marshal(message)
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err = p.conn.Write(ctx, websocket.MessageText, payload)
			cancel()
			if err != nil {
				return
			}
		case <-ping.C:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err := p.conn.Ping(ctx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

func (s *service) waitForSockets(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		s.sockets.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
