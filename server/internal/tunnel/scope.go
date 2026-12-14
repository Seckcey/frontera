package tunnel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

const (
	maxJSSafeInt  = int64((1 << 53) - 1) // 9007199254740991
	maxDNSNameLen = 253
	maxDNSLabel   = 63
)

var (
	maxJSSafeTime   = time.UnixMilli(maxJSSafeInt).UTC()
	x25519CheckPriv = mustX25519CheckKey()
)

func mustX25519CheckKey() *ecdh.PrivateKey {
	var seed [32]byte
	seed[0] = 1
	k, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		panic(err)
	}
	return k
}

// validateX25519PublicKey requires exact 32-byte canonical field encoding
// (< 2^255-19 with top bit cleared) and non-low-order X25519 ECDH point.
func validateX25519PublicKey(kxPub []byte) error {
	if len(kxPub) != 32 {
		return ErrInvalidKey
	}
	fe, err := new(field.Element).SetBytes(kxPub)
	if err != nil || !bytes.Equal(fe.Bytes(), kxPub) {
		return ErrInvalidKey
	}
	pub, err := ecdh.X25519().NewPublicKey(kxPub)
	if err != nil {
		return ErrInvalidKey
	}
	if _, err := x25519CheckPriv.ECDH(pub); err != nil {
		return ErrInvalidKey
	}
	return nil
}

// validateEd25519PublicKey requires exact 32-byte canonical curve point encoding
// and rejects all small-order torsion points ([8]P == Identity).
func validateEd25519PublicKey(signPub []byte) error {
	if len(signPub) != ed25519.PublicKeySize {
		return ErrInvalidKey
	}
	p, err := edwards25519.NewIdentityPoint().SetBytes(signPub)
	if err != nil || !bytes.Equal(p.Bytes(), signPub) {
		return ErrInvalidKey
	}
	byCofactor := edwards25519.NewIdentityPoint().MultByCofactor(p)
	if byCofactor.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ErrInvalidKey
	}
	return nil
}

// parseHTTPSOrigin validates an exact HTTPS web origin (requiring raw lowercase
// "https://", no userinfo/path/query/fragment, canonical IPv6 via netip.Addr.String,
// RFC 1035 DNS label/domain limits, canonical dotted-quad IPv4 only, and default
// port 443 elision).
func parseHTTPSOrigin(raw string) (string, error) {
	const schemePrefix = "https://"
	if !strings.HasPrefix(raw, schemePrefix) {
		return "", ErrInvalidOrigin
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f || raw[i] == '\\' {
			return "", ErrInvalidOrigin
		}
	}
	rest := raw[len(schemePrefix):]
	if rest == "" || strings.ContainsAny(rest, "/?#@%") {
		return "", ErrInvalidOrigin
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrInvalidOrigin
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil {
		return "", ErrInvalidOrigin
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", ErrInvalidOrigin
	}
	if u.Host == "" || u.Host != rest {
		return "", ErrInvalidOrigin
	}

	var hostPart, portPart string
	if strings.HasPrefix(u.Host, "[") {
		if strings.HasSuffix(u.Host, "]") {
			hostPart = u.Host[1 : len(u.Host)-1]
		} else {
			h, p, err := net.SplitHostPort(u.Host)
			if err != nil || p == "" {
				return "", ErrInvalidOrigin
			}
			// Ensure u.Host was strictly "[" + h + "]:" + p with no extra brackets.
			if u.Host != "["+h+"]:"+p {
				return "", ErrInvalidOrigin
			}
			hostPart = h
			portPart = p
		}
		if hostPart == "" || strings.ContainsAny(hostPart, "%[]") {
			return "", ErrInvalidOrigin
		}
		addr, err := netip.ParseAddr(hostPart)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", ErrInvalidOrigin
		}
		hostPart = "[" + addr.String() + "]"
	} else {
		if strings.ContainsAny(u.Host, "[]") {
			return "", ErrInvalidOrigin
		}
		if strings.Contains(u.Host, ":") {
			h, p, err := net.SplitHostPort(u.Host)
			if err != nil || h == "" || p == "" || u.Host != h+":"+p {
				return "", ErrInvalidOrigin
			}
			hostPart = h
			portPart = p
		} else {
			hostPart = u.Host
		}
		if hostPart == "" ||
			len(hostPart) > maxDNSNameLen ||
			strings.HasPrefix(hostPart, ".") ||
			strings.HasSuffix(hostPart, ".") ||
			strings.Contains(hostPart, "..") {
			return "", ErrInvalidOrigin
		}
		hostPart = strings.ToLower(hostPart)
		if !isCanonicalIPv4(hostPart) && !isValidDNSHost(hostPart) {
			return "", ErrInvalidOrigin
		}
	}

	if portPart != "" {
		if portPart[0] == '0' {
			return "", ErrInvalidOrigin
		}
		for i := 0; i < len(portPart); i++ {
			if portPart[i] < '0' || portPart[i] > '9' {
				return "", ErrInvalidOrigin
			}
		}
		portNum, err := strconv.Atoi(portPart)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", ErrInvalidOrigin
		}
		if portNum == 443 {
			portPart = ""
		}
	}

	if portPart != "" {
		return "https://" + hostPart + ":" + portPart, nil
	}
	return "https://" + hostPart, nil
}

// isCanonicalIPv4 accepts only canonical 4-octet decimal IPv4 addresses (no leading
// zeros, octal, hex, or 1/2/3-part shorthand forms).
func isCanonicalIPv4(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		if len(p) > 1 && p[0] == '0' {
			return false
		}
		val := 0
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
			val = val*10 + int(p[i]-'0')
		}
		if val > 255 {
			return false
		}
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is4() && addr.String() == host
}

// isValidDNSHost validates a lowercase DNS host (total length <= 253, each label
// 1..63 of [a-z0-9-] without leading/trailing '-') and rejects any host ending in
// a numeric or 0x-hex label (which browsers/WHATWG parse as IPv4).
func isValidDNSHost(host string) bool {
	if len(host) == 0 || len(host) > maxDNSNameLen {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > maxDNSLabel {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if isAllDigits(last) || isHexLabel(last) {
		return false
	}
	return true
}

func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexLabel(s string) bool {
	if !strings.HasPrefix(s, "0x") {
		return false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// isValidEpochTime requires a non-zero timestamp whose floored Unix milliseconds
// fall within JS-safe positive integers [1, 2^53-1].
func isValidEpochTime(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	sec := t.Unix()
	if sec < 0 || sec > (maxJSSafeInt/1000)+1 {
		return false
	}
	ms := t.UnixMilli()
	return ms >= 1 && ms <= maxJSSafeInt
}

func stripMonoUTC(t time.Time) time.Time {
	return t.Round(0).UTC()
}

func validateCallerTime(now, createdAt time.Time) (time.Time, bool) {
	if !isValidEpochTime(now) {
		return time.Time{}, false
	}
	w := stripMonoUTC(now)
	if w.Before(createdAt) {
		return time.Time{}, false
	}
	return w, true
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func isZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
