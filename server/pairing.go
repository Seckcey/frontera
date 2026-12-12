package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const viewerLoginEnv = "FRONTERA_VIEWER_LOGIN"

var (
	pairedLoopback = netip.MustParseAddr("127.0.0.1")
	tailscaleIPv6  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

type pairingConfig struct {
	listen    string
	origin    *url.URL
	viewerIP  netip.Addr
	viewerIP6 netip.Addr
	hostIP    netip.Addr
	relayIP   netip.Addr
	login     string
}

func validatePairing(opt options) (*pairingConfig, error) {
	if opt.viewerListen == "" && opt.viewerOrigin == "" && opt.viewerIP == "" && opt.viewerIP6 == "" &&
		opt.hostIP == "" && opt.relayIP == "" {
		return nil, nil
	}
	if opt.testTURN || opt.origin != "" || opt.cert != "" || opt.key != "" {
		return nil, errors.New("pairing requires -test-turn=false and the default HTTP origin without TLS flags")
	}
	primaryPort, primaryOK := pairingListenPort(opt.listen)
	viewerPort, viewerOK := pairingListenPort(opt.viewerListen)
	if !primaryOK || !viewerOK || primaryPort == viewerPort {
		return nil, errors.New("pairing requires distinct explicit 127.0.0.1 ports for -listen and -viewer-listen")
	}
	origin, err := browserOrigin(opt.viewerOrigin, "https", pairedLoopback, "8443")
	if err != nil || !validViewerDomain(origin.Hostname()) {
		return nil, errors.New("-viewer-origin must be https://<machine>.<tailnet>.ts.net:8443")
	}
	viewerIP, _ := netip.ParseAddr(opt.viewerIP)
	hostIP, _ := netip.ParseAddr(opt.hostIP)
	relayIP, _ := netip.ParseAddr(opt.relayIP)
	if !isTailscaleIPv4(viewerIP) || !isTailscaleIPv4(hostIP) || !isTailscaleIPv4(relayIP) {
		return nil, errors.New("-viewer-ip, -host-ip and -relay-ip require Tailscale IPv4 addresses")
	}
	var viewerIP6 netip.Addr
	if opt.viewerIP6 != "" {
		viewerIP6, err = netip.ParseAddr(opt.viewerIP6)
		if err != nil || viewerIP6.Zone() != "" || !tailscaleIPv6.Contains(viewerIP6) {
			return nil, errors.New("-viewer-ip6 requires a Tailscale IPv6 address")
		}
	}
	if opt.viewerLogin == "" || len(opt.viewerLogin) > 254 || strings.ContainsRune(opt.viewerLogin, ',') ||
		strings.IndexFunc(opt.viewerLogin, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return nil, errors.New("pairing requires one valid " + viewerLoginEnv + " value")
	}
	return &pairingConfig{
		listen: opt.viewerListen, origin: origin, viewerIP: viewerIP, viewerIP6: viewerIP6,
		hostIP: hostIP, relayIP: relayIP, login: opt.viewerLogin,
	}, nil
}

func pairingListenPort(address string) (uint64, bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != pairedLoopback.String() {
		return 0, false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return number, err == nil && number != 0 && port == strconv.FormatUint(number, 10)
}

func validViewerDomain(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) != 4 || labels[2] != "ts" || labels[3] != "net" {
		return false
	}
	for _, label := range labels[:2] {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, ch := range label {
			if ch != '-' && !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
				return false
			}
		}
	}
	return true
}

type pairingState struct {
	config pairingConfig
	// The service mutex protects codes and the redemption quota.
	codes map[[sha256.Size]byte]pairingCode
	quota timeQuota
}

type pairingCode struct {
	sessionID string
	expires   time.Time
	used      bool
}

func newPairingState(config pairingConfig) *pairingState {
	return &pairingState{config: config, codes: make(map[[sha256.Size]byte]pairingCode)}
}

func (p *pairingState) issueCode(current *session) (string, bool) {
	const possibleCodes = 10_000_000_000
	for range 8 {
		value, err := rand.Int(rand.Reader, big.NewInt(possibleCodes))
		if err != nil {
			return "", false
		}
		code := fmt.Sprintf("%010d", value.Uint64())
		hash := sha256.Sum256([]byte(code))
		if _, exists := p.codes[hash]; !exists {
			current.pairCodeHash = hash
			p.codes[hash] = pairingCode{sessionID: current.id, expires: current.joinDeadline}
			return code, true
		}
	}
	return "", false
}

func validPairingCode(code string) bool {
	if len(code) != 10 {
		return false
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

func (p *pairingState) revokeCode(current *session) {
	if code, ok := p.codes[current.pairCodeHash]; ok && code.sessionID == current.id && !code.used {
		// Retain the hash until the original expiry so a generated code cannot revive it.
		code.used = true
		p.codes[current.pairCodeHash] = code
	}
}

func (p *pairingState) expireCodes(now time.Time) {
	for hash, code := range p.codes {
		if !now.Before(code.expires) {
			delete(p.codes, hash)
		}
	}
}

func (s *service) redeemCode(code string) (viewerClaim, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return viewerClaim{}, false
	}
	now := time.Now()
	entry, exists := s.pairing.codes[sha256.Sum256([]byte(code))]
	if !exists || entry.used || !now.Before(entry.expires) {
		return viewerClaim{}, false
	}
	current := s.sessions[entry.sessionID]
	if current == nil || current.phase != joining || !now.Before(current.joinDeadline) {
		return viewerClaim{}, false
	}
	claim := viewerClaim{ID: current.id, ViewerKey: current.seats[viewer].issueKey()}
	s.pairing.revokeCode(current)
	return claim, true
}

func (p *pairingConfig) allowsViewer(r *http.Request) bool {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || remote.Addr() != pairedLoopback || r.Host != p.origin.Host || r.URL.IsAbs() || r.TLS != nil {
		return false
	}
	if !singleHeaderIs(r, "Tailscale-User-Login", p.login) || !singleHeaderIs(r, "X-Forwarded-Proto", "https") {
		return false
	}
	if !singleHeaderIs(r, "X-Forwarded-For", p.viewerIP.String()) &&
		(!p.viewerIP6.IsValid() || !singleHeaderIs(r, "X-Forwarded-For", p.viewerIP6.String())) {
		return false
	}
	if len(r.Header.Values("X-Forwarded-Host")) != 0 && !singleHeaderIs(r, "X-Forwarded-Host", p.origin.Host) {
		return false
	}
	return len(r.Header.Values("Tailscale-Funnel-Request")) == 0
}

func singleHeaderIs(r *http.Request, header, expected string) bool {
	values := r.Header.Values(header)
	return len(values) == 1 && values[0] == expected
}

func (s *service) servePrivateViewer(w http.ResponseWriter, r *http.Request) {
	config := &s.pairing.config
	setResponseHeaders(w, config.origin)
	if !config.allowsViewer(r) {
		http.Error(w, "viewer access denied", http.StatusForbidden)
		return
	}
	if !allowRequestPath(w, r) {
		return
	}
	origin := config.origin.String()
	switch r.URL.Path {
	case "/api/capabilities":
		serveCapabilities(w, r, origin, capabilities{Relay: true, Pairing: "viewer"})
	case "/api/claim":
		s.claimSession(w, r, origin)
	case "/ws":
		s.serveSocket(w, r, viewerSocket, origin)
	default:
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		s.serveWeb(w, r)
	}
}

func (s *service) claimSession(w http.ResponseWriter, r *http.Request, origin string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !allowsOrigin(r, origin) {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	if !requireJSON(w, r) {
		return
	}
	s.mu.Lock()
	allowed := !s.closing && s.pairing.quota.take(time.Now(), time.Minute, 6)
	s.mu.Unlock()
	if !allowed {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	fields, ok := readRequestObject(w, r, "pairing")
	if !ok {
		return
	}
	var code string
	if len(fields) != 1 || json.Unmarshal(fields["code"], &code) != nil || !validPairingCode(code) {
		http.Error(w, "invalid pairing request", http.StatusBadRequest)
		return
	}
	claim, ok := s.redeemCode(code)
	if !ok {
		http.Error(w, "pairing code unavailable", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, claim)
}
