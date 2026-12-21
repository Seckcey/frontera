package tunnel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

type testClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func newTestClock(base time.Time) *testClock {
	return &testClock{
		wall: base.Round(0).UTC(),
	}
}

func (c *testClock) Now() (time.Time, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall, c.mono
}

func (c *testClock) Set(ts time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ts = ts.Round(0).UTC()
	if d := ts.Sub(c.wall); d > 0 {
		c.mono += d
	}
	c.wall = ts
	return c.wall
}

func (c *testClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d > 0 {
		c.mono += d
	}
	c.wall = c.wall.Add(d)
	return c.wall
}

func (c *testClock) AdvanceMonoRollbackWall(monoAdv, wallBack time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if monoAdv > 0 {
		c.mono += monoAdv
	}
	c.wall = c.wall.Add(-wallBack)
	return c.wall
}

func newTestAuthority(t *testing.T, base time.Time) (*Authority, *testClock) {
	t.Helper()
	auth, err := NewAuthority()
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	clk := newTestClock(base)
	auth.clock = clk
	return auth, clk
}

type testEndpoint struct {
	kxPriv   *ecdh.PrivateKey
	kxPub    [32]byte
	signPub  ed25519.PublicKey
	signPriv ed25519.PrivateKey
	tickets  Tickets
}

func newTestEndpoint(t *testing.T, _ byte) testEndpoint {
	t.Helper()
	kxPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("x25519 keygen: %v", err)
	}
	var kx [32]byte
	copy(kx[:], kxPriv.PublicKey().Bytes())

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	return testEndpoint{
		kxPriv:   kxPriv,
		kxPub:    kx,
		signPub:  pub,
		signPriv: priv,
	}
}

// newDualValidKey generates a 32-byte public key that is simultaneously a valid
// canonical non-small-order Ed25519 public key and a valid canonical non-low-order
// X25519 public key, so cross-function collision checks are exercised directly.
func newDualValidKey(t *testing.T) ([32]byte, ed25519.PrivateKey) {
	t.Helper()
	for i := 0; i < 256; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519 keygen: %v", err)
		}
		if validateEd25519PublicKey(pub) == nil && validateX25519PublicKey(pub) == nil {
			var out [32]byte
			copy(out[:], pub)
			return out, priv
		}
	}
	t.Fatalf("failed to generate dual-valid 32-byte key")
	return [32]byte{}, nil
}

func mustHex32(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("invalid 32B hex %q: %v", s, err)
	}
	return b
}

func testBaseTime() time.Time {
	return time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
}

func validConfig(now time.Time) SessionConfig {
	var binding [32]byte
	for i := range binding {
		binding[i] = byte(i + 1)
	}
	return SessionConfig{
		Binding:      binding,
		Purpose:      PurposeStaff,
		ViewerOrigin: "https://viewer.staff.example.com",
		HostOrigin:   "https://host.staff.example.com",
		HardExpiry:   now.Add(15 * time.Minute),
	}
}

func TestIssuerStampAfterRollback(t *testing.T) {
	_, clock, sess, _, _, now := setupActiveSessionWithClock(t)
	wall := clock.AdvanceMonoRollbackWall(250*time.Millisecond, 5*time.Second)
	if got := sess.Status(wall).IssuerTime; !got.Equal(now.Add(250 * time.Millisecond)) {
		t.Fatalf("issuer time after rollback = %v", got)
	}
}

func setupActiveSessionWithClock(t *testing.T) (*Authority, *testClock, *Session, testEndpoint, testEndpoint, time.Time) {
	t.Helper()
	now := testBaseTime()
	return setupActiveConfig(t, now, validConfig(now))
}

func setupActiveConfig(t *testing.T, now time.Time, cfg SessionConfig) (*Authority, *testClock, *Session, testEndpoint, testEndpoint, time.Time) {
	t.Helper()
	auth, clk := newTestAuthority(t, now)
	sess, err := auth.NewSession(cfg, now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	viewer := newTestEndpoint(t, 0x10)
	host := newTestEndpoint(t, 0x20)

	vt, err := sess.Register(RoleViewer, viewer.kxPub[:], viewer.signPub, now)
	if err != nil {
		t.Fatalf("Register viewer: %v", err)
	}
	viewer.tickets = vt

	ht, err := sess.Register(RoleHost, host.kxPub[:], host.signPub, now)
	if err != nil {
		t.Fatalf("Register host: %v", err)
	}
	host.tickets = ht

	if err := sess.Admit(RoleViewer, LaneControl, vt.Control, now); err != nil {
		t.Fatalf("Admit viewer control: %v", err)
	}
	if err := sess.Admit(RoleViewer, LaneMedia, vt.Media, now); err != nil {
		t.Fatalf("Admit viewer media: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneControl, ht.Control, now); err != nil {
		t.Fatalf("Admit host control: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneMedia, ht.Media, now); err != nil {
		t.Fatalf("Admit host media: %v", err)
	}
	return auth, clk, sess, viewer, host, now
}

func setupActiveSession(t *testing.T) (*Authority, *Session, testEndpoint, testEndpoint, time.Time) {
	t.Helper()
	auth, _, sess, viewer, host, now := setupActiveSessionWithClock(t)
	return auth, sess, viewer, host, now
}

func acquireLeaseHelper(t *testing.T, authPub ed25519.PublicKey, sess *Session, role Role, ep testEndpoint, seq uint64, now time.Time) Lease {
	t.Helper()
	if sess.clock != nil {
		if tc, ok := sess.clock.(*testClock); ok {
			tc.Set(now)
		}
	}
	nonce, err := sess.IssueChallenge(role, now)
	if err != nil {
		t.Fatalf("IssueChallenge(%s): %v", role, err)
	}
	digest, err := sess.ManifestDigestString()
	if err != nil {
		t.Fatalf("ManifestDigestString: %v", err)
	}
	signedReq, err := SignPayload(ep.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   role,
		Seq:    seq,
		Nonce:  nonce,
	})
	if err != nil {
		t.Fatalf("SignPayload challenge: %v", err)
	}
	leaseWire, err := sess.IssueLease(role, signedReq, now)
	if err != nil {
		t.Fatalf("IssueLease(%s): %v", role, err)
	}
	bodyBytes, err := VerifySigned(authPub, leaseWire)
	if err != nil {
		t.Fatalf("VerifySigned lease: %v", err)
	}
	var lease Lease
	if err := json.Unmarshal(bodyBytes, &lease); err != nil {
		t.Fatalf("Unmarshal lease: %v", err)
	}
	if lease.Type != TypeLease || lease.Role != role || lease.Seq != seq || lease.Nonce != nonce || lease.Digest != digest {
		t.Fatalf("unexpected lease fields: %+v", lease)
	}
	if lease.TTLMs <= 0 || lease.TTLMs > sess.limits.lease.Milliseconds() {
		t.Fatalf("invalid lease ttlMs=%d", lease.TTLMs)
	}
	return lease
}

func TestScopeAndRegistrationValidation(t *testing.T) {
	now := testBaseTime()
	auth, _ := newTestAuthority(t, now)

	if got := fmt.Sprintf("%s %#v", auth.String(), auth); !strings.Contains(got, "REDACTED") {
		t.Fatalf("expected redacted authority formatting, got %q", got)
	}

	var nilAuth *Authority
	if _, err := nilAuth.NewSession(validConfig(now), now); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("expected ErrInvalidAuthority, got %v", err)
	}
	if _, err := auth.NewSession(validConfig(now), time.Time{}); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("expected ErrInvalidTime, got %v", err)
	}

	// Zero binding rejected.
	badCfg := validConfig(now)
	badCfg.Binding = [32]byte{}
	if _, err := auth.NewSession(badCfg, now); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope on zero binding, got %v", err)
	}

	// Non-staff purpose rejected.
	for _, p := range []string{"", "STAFF", " staff", "admin", "viewer"} {
		cfg := validConfig(now)
		cfg.Purpose = p
		if _, err := auth.NewSession(cfg, now); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("purpose %q should fail with ErrInvalidScope, got %v", p, err)
		}
	}

	label63 := strings.Repeat("a", 63)
	label64 := strings.Repeat("a", 64)
	// Build exact 253-char and 254-char valid-label domains:
	// 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 chars; +1 = 254 chars.
	domain253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61)
	domain254 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 62)

	// Origin validation & distinctness (raw lowercase https://, canonical IPv6, DNS limits,
	// ambiguous numeric IPv4 rejection, canonical port 443 and case folding).
	badOrigins := [][2]string{
		{"http://viewer.example.com", "https://host.example.com"},
		{"wss://viewer.example.com", "https://host.example.com"},
		{"HTTPS://viewer.example.com", "https://host.example.com"},
		{"Https://viewer.example.com", "https://host.example.com"},
		{"https://", "https://host.example.com"},
		{"https://viewer.example.com/", "https://host.example.com"},
		{"https://viewer.example.com/path", "https://host.example.com"},
		{"https://viewer.example.com?x=1", "https://host.example.com"},
		{"https://viewer.example.com?", "https://host.example.com"},
		{"https://viewer.example.com#frag", "https://host.example.com"},
		{"https://user@viewer.example.com", "https://host.example.com"},
		{"https://viewer.example.com:", "https://host.example.com"},
		{"https://viewer.example.com:0", "https://host.example.com"},
		{"https://viewer.example.com:0443", "https://host.example.com"},
		{"https://viewer.example.com:70000", "https://host.example.com"},
		{"https://-bad.example.com", "https://host.example.com"},
		{"https://bad-.example.com", "https://host.example.com"},
		{"https://bad$host.example.com", "https://host.example.com"},
		{"https://viewer..example.com", "https://host.example.com"},
		{"https://viewer.example.com.", "https://host.example.com"},
		{"https://" + label64 + ".example.com", "https://host.example.com"},
		{"https://" + domain254, "https://host.example.com"},
		// Ambiguous / noncanonical / browser octal, hex, short, and numeric-TLD IPv4 forms:
		{"https://127.1", "https://host.example.com"},
		{"https://127.0.1", "https://host.example.com"},
		{"https://2130706433", "https://host.example.com"},
		{"https://0177.0.0.1", "https://host.example.com"},
		{"https://127.0.0.01", "https://host.example.com"},
		{"https://127.000.000.001", "https://host.example.com"},
		{"https://017700000001", "https://host.example.com"},
		{"https://0x7f.0.0.1", "https://host.example.com"},
		{"https://0x7f000001", "https://host.example.com"},
		{"https://127.0.0.0x1", "https://host.example.com"},
		{"https://127.0.0.0x", "https://host.example.com"},
		{"https://256.0.0.1", "https://host.example.com"},
		{"https://1.2.3.4.5", "https://host.example.com"},
		{"https://viewer.123", "https://host.example.com"},
		{"https://[127.0.0.1]", "https://host.example.com"},
		{"https://[::1%25eth0]", "https://host.example.com"},
		// Canonical origin equality rejections across case, default port 443, IPv4, and expanded IPv6:
		{"https://viewer.example.com", "https://viewer.example.com"},
		{"https://viewer.example.com", "https://VIEWER.EXAMPLE.COM:443"},
		{"https://192.0.2.10", "https://192.0.2.10:443"},
		{"https://[0:0:0:0:0:0:0:1]:8443", "https://[::1]:8443"},
		{"https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:443", "https://[2001:db8::1]"},
	}
	for _, pair := range badOrigins {
		cfg := validConfig(now)
		cfg.ViewerOrigin = pair[0]
		cfg.HostOrigin = pair[1]
		if _, err := auth.NewSession(cfg, now); !errors.Is(err, ErrInvalidOrigin) {
			t.Fatalf("origins %v should fail with ErrInvalidOrigin, got %v", pair, err)
		}
	}

	// Valid expanded IPv6 canonicalized via netip.Addr.String + valid 253-char DNS + custom ports + 24h hard expiry.
	explicitID := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 10, 11, 12, 13, 14, 15, 16}
	ipv6Cfg := validConfig(now)
	ipv6Cfg.SessionID = explicitID
	ipv6Cfg.ViewerOrigin = "https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:8443"
	ipv6Cfg.HostOrigin = "https://" + domain253 + ":443"
	ipv6Cfg.HardExpiry = now.Add(MaxHardLifetime)
	sExplicit, err := auth.NewSession(ipv6Cfg, now)
	if err != nil {
		t.Fatalf("valid explicit session failed: %v", err)
	}
	if sExplicit.ID() != explicitID {
		t.Fatalf("explicit session ID mismatch")
	}
	if sExplicit.ViewerOrigin() != "https://[2001:db8::1]:8443" {
		t.Fatalf("expected canonical IPv6 origin, got %q", sExplicit.ViewerOrigin())
	}
	if sExplicit.HostOrigin() != "https://"+domain253 {
		t.Fatalf("expected canonical 253-char DNS origin, got %q", sExplicit.HostOrigin())
	}

	// Canonical dotted-quad IPv4 origin preserved.
	ipv4Cfg := validConfig(now)
	ipv4Cfg.ViewerOrigin = "https://127.0.0.1:8443"
	ipv4Cfg.HostOrigin = "https://192.0.2.25:443"
	sIPv4, err := auth.NewSession(ipv4Cfg, now)
	if err != nil {
		t.Fatalf("valid canonical IPv4 session failed: %v", err)
	}
	if sIPv4.ViewerOrigin() != "https://127.0.0.1:8443" || sIPv4.HostOrigin() != "https://192.0.2.25" {
		t.Fatalf("unexpected canonical IPv4 origins: %q vs %q", sIPv4.ViewerOrigin(), sIPv4.HostOrigin())
	}

	// Hard expiry <= now or > 24h rejected.
	for _, exp := range []time.Time{now, now.Add(-time.Second), now.Add(MaxHardLifetime + time.Millisecond)} {
		cfg := validConfig(now)
		cfg.HardExpiry = exp
		if _, err := auth.NewSession(cfg, now); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("hard expiry %v should fail, got %v", exp, err)
		}
	}

	// Random 16B session ID generated when omitted.
	sess, err := auth.NewSession(validConfig(now), now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if sess.ID() == ([16]byte{}) {
		t.Fatalf("expected nonzero random session ID")
	}

	v := newTestEndpoint(t, 0x11)
	h := newTestEndpoint(t, 0x22)
	zero32 := make([]byte, 32)
	dualV, _ := newDualValidKey(t)

	if _, err := sess.Register("admin", v.kxPub[:], v.signPub, now); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("expected ErrInvalidRole, got %v", err)
	}
	if _, err := sess.Register(RoleViewer, v.kxPub[:31], v.signPub, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey short kx, got %v", err)
	}
	if _, err := sess.Register(RoleViewer, zero32, v.signPub, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey zero kx, got %v", err)
	}
	if _, err := sess.Register(RoleViewer, v.kxPub[:], zero32, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey zero sign, got %v", err)
	}
	if _, err := sess.Register(RoleViewer, dualV[:], dualV[:], now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey identical dual-valid kx/sign, got %v", err)
	}
	if _, err := sess.Register(RoleViewer, v.kxPub[:], auth.PublicKey(), now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey sign==authPub, got %v", err)
	}

	if _, err := sess.Register(RoleViewer, dualV[:], v.signPub, now); err != nil {
		t.Fatalf("Register viewer: %v", err)
	}
	// Duplicate registration for viewer rejected.
	v2 := newTestEndpoint(t, 0x33)
	if _, err := sess.Register(RoleViewer, v2.kxPub[:], v2.signPub, now); !errors.Is(err, ErrAlreadyRegistered) {
		t.Fatalf("expected ErrAlreadyRegistered, got %v", err)
	}
	// Distinctness across viewer and host enforced across both key functions.
	if _, err := sess.Register(RoleHost, dualV[:], h.signPub, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey duplicate kx across roles, got %v", err)
	}
	if _, err := sess.Register(RoleHost, h.kxPub[:], v.signPub, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey duplicate sign across roles, got %v", err)
	}
	if _, err := sess.Register(RoleHost, h.kxPub[:], dualV[:], now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey cross host.sign==viewer.kx, got %v", err)
	}
}

func TestCryptographicKeyValidationAndCollisions(t *testing.T) {
	now := testBaseTime()
	goodV := newTestEndpoint(t, 0x01)
	goodH := newTestEndpoint(t, 0x02)

	// Build a dual-valid authority key so kx == authPub is tested with a key valid on X25519 too.
	dualAuthPub, dualAuthPriv := newDualValidKey(t)
	dualAuth := &Authority{
		pub:   bytes.Clone(dualAuthPub[:]),
		priv:  bytes.Clone(dualAuthPriv),
		clock: newTestClock(now),
	}

	highBitKX := goodV.kxPub
	highBitKX[31] |= 0x80

	badX25519 := [][]byte{
		nil,
		goodV.kxPub[:31],
		append(bytes.Clone(goodV.kxPub[:]), 0x00),
		make([]byte, 32), // u = 0 (low order)
		mustHex32(t, "0100000000000000000000000000000000000000000000000000000000000000"), // u = 1 (order 4)
		mustHex32(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"), // order 8
		mustHex32(t, "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"), // order 8
		mustHex32(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // u = p - 1 (twist order 4)
		mustHex32(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // u = p (non-canonical 0)
		mustHex32(t, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // u = p + 1 (non-canonical 1)
		mustHex32(t, "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // u = p + 9 (non-canonical basepoint)
		mustHex32(t, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // 2^255 - 1 (non-canonical)
		highBitKX[:], // top bit 255 set (non-canonical)
	}

	for _, role := range []Role{RoleViewer, RoleHost} {
		for i, badKX := range badX25519 {
			sess, err := dualAuth.NewSession(validConfig(now), now)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			if _, err := sess.Register(role, badKX, goodV.signPub, now); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("role=%s badX25519[%d] expected ErrInvalidKey, got %v", role, i, err)
			}
		}
	}

	// Verify our 8 canonical small-order Ed25519 test vectors decode as curve points in edwards25519
	// so we know MultByCofactor identity check (not merely SetBytes) rejects them.
	smallOrderEd25519 := [][]byte{
		mustHex32(t, "0100000000000000000000000000000000000000000000000000000000000000"), // order 1 (identity)
		mustHex32(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // order 2
		mustHex32(t, "0000000000000000000000000000000000000000000000000000000000000000"), // order 4 (+)
		mustHex32(t, "0000000000000000000000000000000000000000000000000000000000000080"), // order 4 (-)
		mustHex32(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), // order 8
		mustHex32(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"), // order 8
		mustHex32(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), // order 8
		mustHex32(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"), // order 8
	}
	for i, pt := range smallOrderEd25519 {
		if _, err := edwards25519.NewIdentityPoint().SetBytes(pt); err != nil {
			t.Fatalf("smallOrderEd25519[%d] expected valid curve point before cofactor check: %v", i, err)
		}
	}

	badEd25519 := append([][]byte(nil), smallOrderEd25519...)
	badEd25519 = append(badEd25519,
		nil,
		goodV.signPub[:31],
		append(bytes.Clone(goodV.signPub), 0x00),
		mustHex32(t, "0200000000000000000000000000000000000000000000000000000000000000"), // y = 2 (off-curve)
		mustHex32(t, "0100000000000000000000000000000000000000000000000000000000000080"), // y = 1 with -0 sign bit
		mustHex32(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), // y = -1 with -0 sign bit
		mustHex32(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // y = p (non-canonical)
		mustHex32(t, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // y = p + 1 (non-canonical)
	)

	dummyEnvelope, err := SignPayload(goodV.signPriv, map[string]string{"ok": "1"})
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	for _, role := range []Role{RoleViewer, RoleHost} {
		for i, badSign := range badEd25519 {
			sess, err := dualAuth.NewSession(validConfig(now), now)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			if _, err := sess.Register(role, goodV.kxPub[:], badSign, now); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("role=%s badEd25519[%d] expected ErrInvalidKey, got %v", role, i, err)
			}
			if _, err := VerifySigned(badSign, dummyEnvelope); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("VerifySigned badEd25519[%d] expected ErrInvalidKey, got %v", i, err)
			}
		}
	}

	// Collisions across BOTH roles (Viewer->Host and Host->Viewer) and BOTH key functions (kx and sign).
	dual1, _ := newDualValidKey(t)
	dual2, _ := newDualValidKey(t)
	for bytes.Equal(dual1[:], dual2[:]) || bytes.Equal(dual1[:], dualAuthPub[:]) || bytes.Equal(dual2[:], dualAuthPub[:]) {
		dual2, _ = newDualValidKey(t)
	}

	for _, firstRole := range []Role{RoleViewer, RoleHost} {
		secondRole := RoleHost
		if firstRole == RoleHost {
			secondRole = RoleViewer
		}

		// Same-role collisions: kx == sign, kx == authPub, sign == authPub.
		sSelf, _ := dualAuth.NewSession(validConfig(now), now)
		if _, err := sSelf.Register(firstRole, dual1[:], dual1[:], now); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("role=%s kx==sign expected ErrInvalidKey, got %v", firstRole, err)
		}
		if _, err := sSelf.Register(firstRole, dualAuthPub[:], goodV.signPub, now); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("role=%s kx==authPub expected ErrInvalidKey, got %v", firstRole, err)
		}
		if _, err := sSelf.Register(firstRole, goodV.kxPub[:], dualAuthPub[:], now); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("role=%s sign==authPub expected ErrInvalidKey, got %v", firstRole, err)
		}

		// Register firstRole with (kx=dual1, sign=dual2), then test all 4 cross-role key-function collisions on secondRole.
		sCross, _ := dualAuth.NewSession(validConfig(now), now)
		if _, err := sCross.Register(firstRole, dual1[:], dual2[:], now); err != nil {
			t.Fatalf("Register(%s) valid dual keys: %v", firstRole, err)
		}
		collisions := [][2][]byte{
			{dual1[:], goodH.signPub},  // second.kx == first.kx
			{goodH.kxPub[:], dual2[:]}, // second.sign == first.sign
			{dual2[:], goodH.signPub},  // second.kx == first.sign
			{goodH.kxPub[:], dual1[:]}, // second.sign == first.kx
		}
		for idx, pair := range collisions {
			if _, err := sCross.Register(secondRole, pair[0], pair[1], now); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("first=%s second=%s collision[%d] expected ErrInvalidKey, got %v", firstRole, secondRole, idx, err)
			}
		}
		// Valid distinct keys on secondRole still succeed because failed attempts did not mutate state.
		if _, err := sCross.Register(secondRole, goodH.kxPub[:], goodH.signPub, now); err != nil {
			t.Fatalf("Register(%s) after rejected collisions failed: %v", secondRole, err)
		}
	}
}

func TestKeyPathAdmissionWhileWaitingAndManifestOrdering(t *testing.T) {
	now := testBaseTime()
	auth, clk := newTestAuthority(t, now)
	cfg := validConfig(now)
	sess, err := auth.NewSession(cfg, now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	viewer := newTestEndpoint(t, 0x01)
	host := newTestEndpoint(t, 0x02)

	// Host registers first and admits both lanes while still waiting for Viewer.
	t1 := clk.Set(now.Add(time.Second))
	ht, err := sess.Register(RoleHost, host.kxPub[:], host.signPub, t1)
	if err != nil {
		t.Fatalf("Register host first: %v", err)
	}
	if ht.Control == ht.Media {
		t.Fatalf("control and media tickets must be distinct")
	}
	if _, err := sess.SignedManifest(); !errors.Is(err, ErrManifestNotReady) {
		t.Fatalf("manifest must not exist before both roles register, got %v", err)
	}
	t2 := clk.Set(now.Add(2 * time.Second))
	if err := sess.Admit(RoleHost, LaneControl, ht.Control, t2); err != nil {
		t.Fatalf("Admit host control while waiting: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneMedia, ht.Media, t2); err != nil {
		t.Fatalf("Admit host media while waiting: %v", err)
	}
	st := sess.Status(t2)
	if st.State != StateJoining || st.ForwardingAllowed || !st.HostControlReady || !st.HostMediaReady {
		t.Fatalf("unexpected joining status: %+v", st)
	}

	// Viewer registers second -> manifest frozen with viewer-then-host order.
	t3 := clk.Set(now.Add(3 * time.Second))
	vt, err := sess.Register(RoleViewer, viewer.kxPub[:], viewer.signPub, t3)
	if err != nil {
		t.Fatalf("Register viewer second: %v", err)
	}

	manifestWire, err := sess.SignedManifestBytes()
	if err != nil {
		t.Fatalf("SignedManifestBytes: %v", err)
	}
	bodyBytes, err := VerifySigned(auth.PublicKey(), manifestWire)
	if err != nil {
		t.Fatalf("VerifySigned manifest: %v", err)
	}
	sum := sha256.Sum256(bodyBytes)
	digest, err := sess.ManifestDigest()
	if err != nil {
		t.Fatalf("ManifestDigest: %v", err)
	}
	if !bytes.Equal(sum[:], digest) {
		t.Fatalf("manifest digest does not match SHA-256 of exact body bytes")
	}

	var m Manifest
	if err := json.Unmarshal(bodyBytes, &m); err != nil {
		t.Fatalf("Unmarshal manifest: %v", err)
	}
	if m.Type != TypeManifest ||
		m.Purpose != PurposeStaff ||
		m.ViewerOrigin != cfg.ViewerOrigin ||
		m.HostOrigin != cfg.HostOrigin ||
		m.ViewerKX != base64.RawURLEncoding.EncodeToString(viewer.kxPub[:]) ||
		m.HostKX != base64.RawURLEncoding.EncodeToString(host.kxPub[:]) ||
		m.ViewerSign != base64.RawURLEncoding.EncodeToString(viewer.signPub) ||
		m.HostSign != base64.RawURLEncoding.EncodeToString(host.signPub) ||
		m.HardExpiryMs != cfg.HardExpiry.UnixMilli() {
		t.Fatalf("unexpected manifest content: %+v", m)
	}

	// Still not active until Viewer's lanes are also admitted.
	if _, err := sess.IssueChallenge(RoleHost, t3); !errors.Is(err, ErrSessionNotActive) {
		t.Fatalf("expected ErrSessionNotActive before all 4 lanes admitted, got %v", err)
	}

	tActive := clk.Set(now.Add(4 * time.Second))
	if err := sess.Admit(RoleViewer, LaneControl, vt.Control, tActive); err != nil {
		t.Fatalf("Admit viewer control: %v", err)
	}
	if err := sess.Admit(RoleViewer, LaneMedia, vt.Media, tActive); err != nil {
		t.Fatalf("Admit viewer media: %v", err)
	}

	// First-lease bootstrap without deadlocking readiness: Active, not yet ForwardingAllowed.
	st = sess.Status(tActive)
	if st.State != StateActive || st.ForwardingAllowed || st.ViewerLeaseLive || st.HostLeaseLive {
		t.Fatalf("expected active session awaiting first leases, got %+v", st)
	}

	vLease1 := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, tActive)
	if vLease1.TTLMs != 3000 || vLease1.ExpiresMs != tActive.Add(3*time.Second).UnixMilli() {
		t.Fatalf("unexpected first viewer lease timing: %+v", vLease1)
	}
	// Viewer is live, Host not yet live -> no forwarding yet.
	tCheck := clk.Set(tActive.Add(500 * time.Millisecond))
	if sess.CanForward(tCheck) {
		t.Fatalf("forwarding must remain blocked until both leases are live")
	}

	hLease1 := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, tCheck)
	if hLease1.TTLMs != 3000 {
		t.Fatalf("unexpected first host lease ttl: %+v", hLease1)
	}
	tForward := clk.Set(tActive.Add(600 * time.Millisecond))
	if !sess.CanForward(tForward) {
		t.Fatalf("expected forwarding allowed once both leases are live")
	}

	// Manifest remains strictly immutable across lifecycle.
	manifestWireAfter, err := sess.SignedManifestBytes()
	if err != nil || !bytes.Equal(manifestWire, manifestWireAfter) {
		t.Fatalf("manifest changed after activation")
	}
}

func TestTicketRoleMixLaneMixSpentAndRevocation(t *testing.T) {
	now := testBaseTime()
	auth, clk := newTestAuthority(t, now)
	sess, err := auth.NewSession(validConfig(now), now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	v := newTestEndpoint(t, 0x10)
	h := newTestEndpoint(t, 0x20)
	vt, err := sess.Register(RoleViewer, v.kxPub[:], v.signPub, now)
	if err != nil {
		t.Fatalf("Register viewer: %v", err)
	}
	ht, err := sess.Register(RoleHost, h.kxPub[:], h.signPub, now)
	if err != nil {
		t.Fatalf("Register host: %v", err)
	}

	// Role mix rejected without burning valid tickets.
	if err := sess.Admit(RoleHost, LaneControl, vt.Control, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("role mix viewer->host should fail, got %v", err)
	}
	if err := sess.Admit(RoleViewer, LaneMedia, ht.Media, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("role mix host->viewer should fail, got %v", err)
	}
	// Lane mix rejected without burning valid tickets.
	if err := sess.Admit(RoleViewer, LaneMedia, vt.Control, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("lane mix control->media should fail, got %v", err)
	}
	if err := sess.Admit(RoleViewer, LaneControl, vt.Media, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("lane mix media->control should fail, got %v", err)
	}

	// Legitimate single-use redemption succeeds once, then spent ticket fails.
	if err := sess.Admit(RoleViewer, LaneControl, vt.Control, now); err != nil {
		t.Fatalf("valid viewer control admit failed: %v", err)
	}
	if err := sess.Admit(RoleViewer, LaneControl, vt.Control, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("spent ticket reuse during joining should fail, got %v", err)
	}

	if err := sess.Admit(RoleViewer, LaneMedia, vt.Media, now); err != nil {
		t.Fatalf("valid viewer media admit failed: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneControl, ht.Control, now); err != nil {
		t.Fatalf("valid host control admit failed: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneMedia, ht.Media, now); err != nil {
		t.Fatalf("valid host media admit failed: %v", err)
	}
	if err := sess.Admit(RoleHost, LaneMedia, ht.Media, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("spent ticket reuse during active should fail, got %v", err)
	}

	// Media disconnect on active session with host control remaining disables forwarding
	// synchronously, enters bounded signed Stop receipt window, and forbids reentry.
	acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, v, 1, now)
	acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, h, 1, now)
	if !sess.CanForward(now) {
		t.Fatalf("expected forwarding allowed before media drop")
	}
	tDrop := clk.Set(now.Add(time.Second))
	sess.Disconnect(RoleViewer, LaneMedia, tDrop)
	st := sess.Status(tDrop)
	if st.State != StateStopping || st.ForwardingAllowed || st.ViewerMediaReady {
		t.Fatalf("expected stopping with forwarding disabled on active media drop, got %+v", st)
	}
	if _, ok := sess.StopNotification(); !ok {
		t.Fatalf("expected signed stop notice on active media drop with host control admitted")
	}
	if err := sess.Admit(RoleViewer, LaneMedia, vt.Media, tDrop); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("expected no reentry after media disconnect, got %v", err)
	}

	// Lane drop while still in StateJoining expires permanently with ReasonLaneDropped.
	sJoinDrop, err := auth.NewSession(validConfig(tDrop), tDrop)
	if err != nil {
		t.Fatalf("NewSession join drop: %v", err)
	}
	vtJoin, _ := sJoinDrop.Register(RoleViewer, v.kxPub[:], v.signPub, tDrop)
	_ = sJoinDrop.Admit(RoleViewer, LaneControl, vtJoin.Control, tDrop)
	sJoinDrop.Disconnect(RoleViewer, LaneControl, tDrop)
	if stJoin := sJoinDrop.Status(tDrop); stJoin.State != StateExpired || stJoin.Reason != ReasonLaneDropped {
		t.Fatalf("expected expired lane_dropped during joining, got %+v", stJoin)
	}

	// Join budget shortened by hard expiry revokes unused tickets.
	tShortBase := clk.Set(now.Add(2 * time.Second))
	shortCfg := validConfig(tShortBase)
	shortCfg.HardExpiry = tShortBase.Add(4 * time.Second)
	sShort, err := auth.NewSession(shortCfg, tShortBase)
	if err != nil {
		t.Fatalf("NewSession short: %v", err)
	}
	vtShort, err := sShort.Register(RoleViewer, v.kxPub[:], v.signPub, tShortBase)
	if err != nil {
		t.Fatalf("Register short: %v", err)
	}
	tShortEnd := clk.Set(tShortBase.Add(4 * time.Second))
	if err := sShort.Admit(RoleViewer, LaneControl, vtShort.Control, tShortEnd); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("expected unused ticket revoked at shortened 4s join/hard deadline, got %v", err)
	}
}

func TestCrossSessionIsolation(t *testing.T) {
	auth1, clk, s1, v1, h1, now := setupActiveSessionWithClock(t)

	// Create s2 under the EXACT SAME Authority and same endpoint keys.
	s2, err := auth1.NewSession(validConfig(now), now)
	if err != nil {
		t.Fatalf("NewSession s2: %v", err)
	}
	vt2, err := s2.Register(RoleViewer, v1.kxPub[:], v1.signPub, now)
	if err != nil {
		t.Fatalf("s2 register viewer: %v", err)
	}
	ht2, err := s2.Register(RoleHost, h1.kxPub[:], h1.signPub, now)
	if err != nil {
		t.Fatalf("s2 register host: %v", err)
	}

	// Cross-session ticket rejected even before consumption on another fresh session s3.
	s3, err := auth1.NewSession(validConfig(now), now)
	if err != nil {
		t.Fatalf("NewSession s3: %v", err)
	}
	if _, err := s3.Register(RoleViewer, v1.kxPub[:], v1.signPub, now); err != nil {
		t.Fatalf("s3 register viewer: %v", err)
	}
	if err := s3.Admit(RoleViewer, LaneControl, vt2.Control, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("cross-session ticket must fail, got %v", err)
	}

	if err := s2.Admit(RoleViewer, LaneControl, vt2.Control, now); err != nil {
		t.Fatalf("s2 admit vc: %v", err)
	}
	if err := s2.Admit(RoleViewer, LaneMedia, vt2.Media, now); err != nil {
		t.Fatalf("s2 admit vm: %v", err)
	}
	if err := s2.Admit(RoleHost, LaneControl, ht2.Control, now); err != nil {
		t.Fatalf("s2 admit hc: %v", err)
	}
	if err := s2.Admit(RoleHost, LaneMedia, ht2.Media, now); err != nil {
		t.Fatalf("s2 admit hm: %v", err)
	}

	// Cross-session lease challenge rejected (s1 signed challenge replayed against s2).
	n1, err := s1.IssueChallenge(RoleViewer, now)
	if err != nil {
		t.Fatalf("s1 challenge: %v", err)
	}
	n2, err := s2.IssueChallenge(RoleViewer, now)
	if err != nil {
		t.Fatalf("s2 challenge: %v", err)
	}
	d1, _ := s1.ManifestDigestString()
	reqFromS1, err := SignPayload(v1.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: d1,
		Role:   RoleViewer,
		Seq:    1,
		Nonce:  n1,
	})
	if err != nil {
		t.Fatalf("sign s1 challenge: %v", err)
	}
	if _, err := s2.IssueLease(RoleViewer, reqFromS1, now); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected cross-session challenge rejection, got %v", err)
	}
	// Even with s2's nonce, s1's manifest digest must be rejected on s2.
	reqMixedDigest, err := SignPayload(v1.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: d1,
		Role:   RoleViewer,
		Seq:    1,
		Nonce:  n2,
	})
	if err != nil {
		t.Fatalf("sign mixed challenge: %v", err)
	}
	if _, err := s2.IssueLease(RoleViewer, reqMixedDigest, now); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected wrong-digest rejection, got %v", err)
	}

	// Cross-session stop receipt rejected.
	stop1, err := s1.Stop(now)
	if err != nil {
		t.Fatalf("s1 Stop: %v", err)
	}
	if _, err := s2.Stop(now); err != nil {
		t.Fatalf("s2 Stop: %v", err)
	}
	stop1Body, err := VerifySigned(auth1.PublicKey(), stop1)
	if err != nil {
		t.Fatalf("verify stop1: %v", err)
	}
	var sn1 StopNotice
	if err := json.Unmarshal(stop1Body, &sn1); err != nil {
		t.Fatalf("unmarshal stop1: %v", err)
	}
	receipt1, err := SignPayload(h1.signPriv, StopConfirmation{
		Type:      TypeStopped,
		Digest:    sn1.Digest,
		Challenge: sn1.Challenge,
	})
	if err != nil {
		t.Fatalf("sign receipt1: %v", err)
	}
	tConfirm := clk.Set(now.Add(time.Second))
	if _, err := s2.ConfirmStop(receipt1, tConfirm); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("cross-session stop confirmation must fail on s2, got %v", err)
	}
}

func TestForgedSignatureMalformedFieldsAndRoleSwap(t *testing.T) {
	auth, sess, viewer, host, now := setupActiveSession(t)
	impostor := newTestEndpoint(t, 0x99)

	nonceV, err := sess.IssueChallenge(RoleViewer, now)
	if err != nil {
		t.Fatalf("IssueChallenge viewer: %v", err)
	}
	nonceH, err := sess.IssueChallenge(RoleHost, now)
	if err != nil {
		t.Fatalf("IssueChallenge host: %v", err)
	}
	digest, _ := sess.ManifestDigestString()

	// 1. Forged signature (signed by impostor key).
	forgedReq, err := SignPayload(impostor.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    1,
		Nonce:  nonceV,
	})
	if err != nil {
		t.Fatalf("SignPayload forged: %v", err)
	}
	if _, err := sess.IssueLease(RoleViewer, forgedReq, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for impostor key, got %v", err)
	}

	// 2. Tampered body inside valid Signed wrapper.
	validReq, err := SignPayload(viewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    1,
		Nonce:  nonceV,
	})
	if err != nil {
		t.Fatalf("SignPayload valid: %v", err)
	}
	var env Signed
	if err := json.Unmarshal(validReq, &env); err != nil {
		t.Fatalf("unmarshal env: %v", err)
	}
	tamperedBody, _ := json.Marshal(LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    2,
		Nonce:  nonceV,
	})
	tamperedWire, _ := json.Marshal(Signed{
		Body:      base64.RawURLEncoding.EncodeToString(tamperedBody),
		Signature: env.Signature,
	})
	if _, err := sess.IssueLease(RoleViewer, tamperedWire, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered body, got %v", err)
	}
	if _, err := VerifySigned(auth.PublicKey(), tamperedWire); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifySigned must reject tampered authority envelope, got %v", err)
	}

	// 3. Role swap on lane (viewer-signed challenge sent on host lane).
	if _, err := sess.IssueLease(RoleHost, validReq, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("viewer-signed challenge on host lane must fail, got %v", err)
	}

	// 4. Role swap inside signed payload (viewer signs role:"host" on viewer lane).
	roleClaimSwap, _ := SignPayload(viewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleHost,
		Seq:    1,
		Nonce:  nonceV,
	})
	if _, err := sess.IssueLease(RoleViewer, roleClaimSwap, now); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("expected ErrInvalidRole on inner role swap, got %v", err)
	}

	// 5. Cross-role nonce swap (host signs viewer's current nonce).
	nonceSwap, _ := SignPayload(host.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleHost,
		Seq:    1,
		Nonce:  nonceV,
	})
	if _, err := sess.IssueLease(RoleHost, nonceSwap, now); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge on cross-role nonce swap, got %v", err)
	}

	// 6. Malformed envelopes and strict JSON payload fields.
	badEnvelopes := [][]byte{
		[]byte(`not-json`),
		[]byte(`{"body":"abc"}`),
		[]byte(`{"body":"abc","signature":"def","extra":1}`),
		[]byte(`{"Body":"` + env.Body + `","signature":"` + env.Signature + `"}`),
		append(bytes.Clone(validReq), []byte(` {}`)...),
	}
	for i, bad := range badEnvelopes {
		if _, err := sess.IssueLease(RoleViewer, bad, now); !errors.Is(err, ErrMalformedEnvelope) {
			t.Fatalf("bad envelope %d expected ErrMalformedEnvelope, got %v", i, err)
		}
	}

	signRawBody := func(rawJSON string) []byte {
		b := []byte(rawJSON)
		sig := ed25519.Sign(host.signPriv, b)
		w, _ := json.Marshal(Signed{
			Body:      base64.RawURLEncoding.EncodeToString(b),
			Signature: base64.RawURLEncoding.EncodeToString(sig),
		})
		return w
	}

	badBodies := []string{
		fmt.Sprintf(`{"type":"wrong-type","digest":%q,"role":"host","seq":1,"nonce":%q}`, digest, nonceH),
		fmt.Sprintf(`{"Type":"frontera-challenge-v2","digest":%q,"role":"host","seq":1,"nonce":%q}`, digest, nonceH),
		fmt.Sprintf(`{"type":"frontera-challenge-v2","digest":%q,"role":"host","seq":1,"nonce":%q,"extra":true}`, digest, nonceH),
		fmt.Sprintf(`{"type":"frontera-challenge-v2","type":"frontera-challenge-v2","digest":%q,"role":"host","seq":1,"nonce":%q}`, digest, nonceH),
		fmt.Sprintf(`{"type":"frontera-challenge-v2","digest":%q,"role":"host","seq":0,"nonce":%q}`, digest, nonceH),
		fmt.Sprintf(`{"type":"frontera-challenge-v2","digest":%q,"role":"host","seq":-1,"nonce":%q}`, digest, nonceH),
		fmt.Sprintf(`{"type":"frontera-challenge-v2","digest":%q,"role":"host","seq":1.0,"nonce":%q}`, digest, nonceH),
		fmt.Sprintf(`{"type":"frontera-challenge-v2","digest":%q,"role":"host","seq":"1","nonce":%q}`, digest, nonceH),
		fmt.Sprintf(`{"type":"frontera-challenge-v2","digest":"short","role":"host","seq":1,"nonce":%q}`, nonceH),
	}
	for i, rawBody := range badBodies {
		if _, err := sess.IssueLease(RoleHost, signRawBody(rawBody), now); !errors.Is(err, ErrMalformedPayload) {
			t.Fatalf("bad body %d expected ErrMalformedPayload, got %v", i, err)
		}
	}

	// Valid viewer & host challenges still work because failed attempts do not burn valid pending nonces.
	if _, err := sess.IssueLease(RoleViewer, validReq, now); err != nil {
		t.Fatalf("valid viewer lease should still succeed: %v", err)
	}
}

func TestStaleNonceReplayAndMonotoneSequence(t *testing.T) {
	auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
	digest, _ := sess.ManifestDigestString()

	// Challenge before IssueChallenge must fail.
	fakeNonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	unissuedReq, _ := SignPayload(viewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    1,
		Nonce:  fakeNonce,
	})
	if _, err := sess.IssueLease(RoleViewer, unissuedReq, now); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("unissued nonce must fail, got %v", err)
	}

	// Issue two challenges for Viewer; first becomes stale, Host's challenge stays independent.
	staleViewerNonce, err := sess.IssueChallenge(RoleViewer, now)
	if err != nil {
		t.Fatalf("first viewer challenge: %v", err)
	}
	hostNonce, err := sess.IssueChallenge(RoleHost, now)
	if err != nil {
		t.Fatalf("host challenge: %v", err)
	}
	freshViewerNonce, err := sess.IssueChallenge(RoleViewer, now)
	if err != nil {
		t.Fatalf("second viewer challenge: %v", err)
	}

	staleReq, _ := SignPayload(viewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    1,
		Nonce:  staleViewerNonce,
	})
	if _, err := sess.IssueLease(RoleViewer, staleReq, now); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("stale viewer nonce must fail, got %v", err)
	}

	// Host challenge remains unaffected by viewer's new challenge.
	hostReq, _ := SignPayload(host.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleHost,
		Seq:    1,
		Nonce:  hostNonce,
	})
	if _, err := sess.IssueLease(RoleHost, hostReq, now); err != nil {
		t.Fatalf("host lease with unaffected nonce should succeed: %v", err)
	}

	// Fresh viewer nonce succeeds at seq=3, then replay fails.
	freshReq, _ := SignPayload(viewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    3,
		Nonce:  freshViewerNonce,
	})
	leaseWire, err := sess.IssueLease(RoleViewer, freshReq, now)
	if err != nil {
		t.Fatalf("fresh viewer lease failed: %v", err)
	}
	if _, err := VerifySigned(auth.PublicKey(), leaseWire); err != nil {
		t.Fatalf("verify lease: %v", err)
	}
	if _, err := sess.IssueLease(RoleViewer, freshReq, now); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("replayed signed challenge must fail, got %v", err)
	}

	// Stale/non-increasing sequence numbers rejected even with a brand new nonce.
	tNext := clk.Set(now.Add(time.Second))
	nextNonce, err := sess.IssueChallenge(RoleViewer, tNext)
	if err != nil {
		t.Fatalf("third viewer challenge: %v", err)
	}
	for _, staleSeq := range []uint64{2, 3} {
		badSeqReq, _ := SignPayload(viewer.signPriv, LeaseChallenge{
			Type:   TypeChallenge,
			Digest: digest,
			Role:   RoleViewer,
			Seq:    staleSeq,
			Nonce:  nextNonce,
		})
		if _, err := sess.IssueLease(RoleViewer, badSeqReq, tNext); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("stale seq=%d must fail, got %v", staleSeq, err)
		}
	}

	// Strictly higher sequence number succeeds.
	goodSeqReq, _ := SignPayload(viewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    4,
		Nonce:  nextNonce,
	})
	if _, err := sess.IssueLease(RoleViewer, goodSeqReq, tNext); err != nil {
		t.Fatalf("monotone seq=4 should succeed: %v", err)
	}
}

func TestProgressLeaseJoinAndHardExpiryNoRevival(t *testing.T) {
	t.Run("InitialJoinTimeoutNotExtendedByProgress", func(t *testing.T) {
		now := testBaseTime()
		auth, clk := newTestAuthority(t, now)
		sess, _ := auth.NewSession(validConfig(now), now)
		v := newTestEndpoint(t, 0x10)
		h := newTestEndpoint(t, 0x20)
		vt, _ := sess.Register(RoleViewer, v.kxPub[:], v.signPub, now)
		ht, _ := sess.Register(RoleHost, h.kxPub[:], h.signPub, now)
		t1 := clk.Set(now.Add(time.Second))
		_ = sess.Admit(RoleViewer, LaneControl, vt.Control, t1)
		_ = sess.Admit(RoleViewer, LaneMedia, vt.Media, t1)
		_ = sess.Admit(RoleHost, LaneControl, ht.Control, t1)

		// Broker keeps refreshing progress, yet Host never admits media lane within 12s.
		if err := sess.RefreshProgress(clk.Set(now.Add(6 * time.Second))); err != nil {
			t.Fatalf("RefreshProgress at 6s: %v", err)
		}
		if err := sess.RefreshProgress(clk.Set(now.Add(11 * time.Second))); err != nil {
			t.Fatalf("RefreshProgress at 11s: %v", err)
		}

		t12 := clk.Set(now.Add(12 * time.Second))
		if err := sess.Admit(RoleHost, LaneMedia, ht.Media, t12); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected ErrSessionEnded at 12s join deadline, got %v", err)
		}
		st := sess.Status(t12)
		if st.State != StateExpired || st.Reason != ReasonJoinTimeout {
			t.Fatalf("expected join_timeout, got %+v", st)
		}
		if err := sess.RefreshProgress(t12); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("RefreshProgress must not revive after join lapse")
		}
		if confirmed := <-sess.Result(); confirmed {
			t.Fatalf("expired session result must be false")
		}
	})

	t.Run("ZeroLeasesAfterFourAdmissionsStillBoundedByJoinDeadline", func(t *testing.T) {
		_, clk, sess, viewer, _, now := setupActiveSessionWithClock(t)

		// All 4 lanes admitted at t0; challenge issuance is permitted meanwhile.
		if _, err := sess.IssueChallenge(RoleViewer, clk.Set(now.Add(2*time.Second))); err != nil {
			t.Fatalf("IssueChallenge before 12s join bound: %v", err)
		}
		// Broker refreshes 8s progress continuously at 5s and 10s (extending progress to 18s),
		// yet neither role acquires a first lease.
		if err := sess.RefreshProgress(clk.Set(now.Add(5 * time.Second))); err != nil {
			t.Fatalf("RefreshProgress at 5s: %v", err)
		}
		if err := sess.RefreshProgress(clk.Set(now.Add(10 * time.Second))); err != nil {
			t.Fatalf("RefreshProgress at 10s: %v", err)
		}
		// Still active just before 12s.
		nonce11, err := sess.IssueChallenge(RoleViewer, clk.Set(now.Add(11900*time.Millisecond)))
		if err != nil {
			t.Fatalf("IssueChallenge at 11.9s: %v", err)
		}

		// At exact 12s deadline (and beyond at 13.5s), join timeout fires despite ongoing progress!
		t12 := clk.Set(now.Add(12 * time.Second))
		if err := sess.RefreshProgress(t12); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected ErrSessionEnded on RefreshProgress at 12s with 0 leases, got %v", err)
		}
		digest, _ := sess.ManifestDigestString()
		lateReq, _ := SignPayload(viewer.signPriv, LeaseChallenge{
			Type:   TypeChallenge,
			Digest: digest,
			Role:   RoleViewer,
			Seq:    1,
			Nonce:  nonce11,
		})
		if _, err := sess.IssueLease(RoleViewer, lateReq, clk.Set(now.Add(13500*time.Millisecond))); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected ErrSessionEnded on IssueLease beyond 12s with 0 leases, got %v", err)
		}
		st := sess.Status(clk.Set(now.Add(14 * time.Second)))
		if st.State != StateExpired || st.Reason != ReasonJoinTimeout || st.ForwardingAllowed {
			t.Fatalf("expected join_timeout with 0 leases after 4 admissions, got %+v", st)
		}
	})

	t.Run("OneLeaseAfterFourAdmissionsStillBoundedByJoinDeadline", func(t *testing.T) {
		for _, activeRole := range []Role{RoleViewer, RoleHost} {
			auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
			activeEP := viewer
			missingRole := RoleHost
			missingEP := host
			if activeRole == RoleHost {
				activeEP = host
				missingRole = RoleViewer
				missingEP = viewer
			}

			// activeRole acquires and continuously renews its lease across 1s..11s (expiry 14s),
			// while broker continuously refreshes progress at 5s and 10s (progress deadline 18s),
			// and missingRole never completes its first lease.
			seq := uint64(1)
			for _, ms := range []int64{1000, 3500, 6000, 8500, 11000} {
				ts := clk.Set(now.Add(time.Duration(ms) * time.Millisecond))
				if ms == 6000 || ms == 11000 {
					if err := sess.RefreshProgress(ts); err != nil {
						t.Fatalf("role=%s RefreshProgress at %dms: %v", activeRole, ms, err)
					}
				}
				acquireLeaseHelper(t, auth.PublicKey(), sess, activeRole, activeEP, seq, ts)
				seq++
				if sess.CanForward(ts) {
					t.Fatalf("role=%s CanForward must be false with only one role leased", activeRole)
				}
			}
			// missingRole even fetches a challenge at 11.5s, but misses 12s deadline.
			lateNonce, err := sess.IssueChallenge(missingRole, clk.Set(now.Add(11500*time.Millisecond)))
			if err != nil {
				t.Fatalf("IssueChallenge(%s) at 11.5s: %v", missingRole, err)
			}
			digest, _ := sess.ManifestDigestString()
			lateReq, _ := SignPayload(missingEP.signPriv, LeaseChallenge{
				Type:   TypeChallenge,
				Digest: digest,
				Role:   missingRole,
				Seq:    1,
				Nonce:  lateNonce,
			})

			// At/beyond 12s (test 12s on Viewer case, 12.6s beyond deadline on Host case):
			checkAt := now.Add(12 * time.Second)
			if activeRole == RoleHost {
				checkAt = now.Add(12600 * time.Millisecond)
			}
			clk.Set(checkAt)
			if _, err := sess.IssueLease(missingRole, lateReq, checkAt); !errors.Is(err, ErrSessionEnded) {
				t.Fatalf("active=%s expected ErrSessionEnded at %v when second lease missing, got %v", activeRole, checkAt.Sub(now), err)
			}
			if err := sess.RefreshProgress(clk.Set(now.Add(13 * time.Second))); !errors.Is(err, ErrSessionEnded) {
				t.Fatalf("active=%s RefreshProgress beyond 12s must fail with ErrSessionEnded, got %v", activeRole, err)
			}
			st := sess.Status(clk.Set(now.Add(13 * time.Second)))
			if st.State != StateExpired || st.Reason != ReasonJoinTimeout || st.ForwardingAllowed {
				t.Fatalf("active=%s expected join_timeout with only one lease, got %+v", activeRole, st)
			}
			if confirmed := <-sess.Result(); confirmed {
				t.Fatalf("active=%s expected Result() false on join_timeout", activeRole)
			}
		}
	})

	t.Run("IndependentEightSecondProgressAndBothFirstLeasesClearJoinBound", func(t *testing.T) {
		// 1. Without RefreshProgress, 8s progress expires at 8s (< 12s join bound) even with 0 leases.
		_, clk1, sess1, _, _, now1 := setupActiveSessionWithClock(t)
		st1 := sess1.Status(clk1.Set(now1.Add(8 * time.Second)))
		if st1.State != StateExpired || st1.Reason != ReasonProgressTimeout {
			t.Fatalf("expected independent 8s progress_timeout at 8s, got %+v", st1)
		}

		// 2. When both first leases exist before 12s (e.g. at 10.5s and 11.5s), session runs past 12s.
		auth2, clk2, sess2, viewer2, host2, now2 := setupActiveSessionWithClock(t)
		_ = sess2.RefreshProgress(clk2.Set(now2.Add(6 * time.Second)))
		_ = sess2.RefreshProgress(clk2.Set(now2.Add(10 * time.Second)))
		acquireLeaseHelper(t, auth2.PublicKey(), sess2, RoleViewer, viewer2, 1, clk2.Set(now2.Add(10500*time.Millisecond)))
		acquireLeaseHelper(t, auth2.PublicKey(), sess2, RoleHost, host2, 1, clk2.Set(now2.Add(11500*time.Millisecond)))

		t125 := clk2.Set(now2.Add(12500 * time.Millisecond))
		if !sess2.CanForward(t125) {
			t.Fatalf("expected session with both first leases before 12s to forward at 12.5s")
		}
	})

	t.Run("ProgressAllowanceBoundsLeasesAndDoesNotRefreshFromChallenges", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)

		// Renew leases twice WITHOUT calling RefreshProgress; challenges/leases must NOT extend 8s progress budget.
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, clk.Set(now.Add(time.Second)))
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, clk.Set(now.Add(time.Second)))
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 2, clk.Set(now.Add(3500*time.Millisecond)))
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 2, clk.Set(now.Add(3500*time.Millisecond)))

		// At t0 + 6.2s, only 1.8s of the 8s progress budget remains -> lease TTL clamped to 1800ms.
		t62 := clk.Set(now.Add(6200 * time.Millisecond))
		clamped := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 3, t62)
		if clamped.TTLMs != 1800 || clamped.ExpiresMs != now.Add(8*time.Second).UnixMilli() {
			t.Fatalf("expected lease bounded by 8s progress deadline (ttl=1800), got %+v", clamped)
		}
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 3, t62)

		// Jump directly to t0 + 8.5s and attempt broker RefreshProgress -> no revival!
		t85 := clk.Set(now.Add(8500 * time.Millisecond))
		if err := sess.RefreshProgress(t85); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("expected ErrSessionEnded after progress lapse, got %v", err)
		}
		st := sess.Status(t85)
		if st.State != StateExpired || st.Reason != ReasonProgressTimeout || st.ForwardingAllowed {
			t.Fatalf("expected progress_timeout expired state, got %+v", st)
		}
	})

	t.Run("IndependentRoleLeaseExpiryNoRevival", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, clk.Set(now.Add(500*time.Millisecond)))

		// Viewer renews at 2s and broker refreshes progress at 2s, while Host fails to renew before 3.5s.
		t2 := clk.Set(now.Add(2 * time.Second))
		if err := sess.RefreshProgress(t2); err != nil {
			t.Fatalf("RefreshProgress: %v", err)
		}
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 2, t2)

		// At 3.4s, both Viewer [2s..5s) and Host [0.5s..3.5s) are still live.
		if !sess.CanForward(clk.Set(now.Add(3400 * time.Millisecond))) {
			t.Fatalf("expected forwarding allowed at 3.4s")
		}

		// At 3.5s, Host's individual active lease has lapsed! Broker progress at 3.6s must NOT revive.
		t36 := clk.Set(now.Add(3600 * time.Millisecond))
		if err := sess.RefreshProgress(t36); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("broker progress must not revive after host lease lapsed, got %v", err)
		}
		st := sess.Status(t36)
		if st.State != StateExpired || st.Reason != ReasonLeaseExpired || st.ForwardingAllowed {
			t.Fatalf("expected lease_expired, got %+v", st)
		}
	})

	t.Run("HardExpiryBoundsLeaseAndEndsSession", func(t *testing.T) {
		now := testBaseTime()
		auth, clk := newTestAuthority(t, now)
		cfg := validConfig(now)
		cfg.HardExpiry = now.Add(5 * time.Second)
		sess, err := auth.NewSession(cfg, now)
		if err != nil {
			t.Fatalf("NewSession: %v", err)
		}
		v := newTestEndpoint(t, 0x10)
		h := newTestEndpoint(t, 0x20)
		vt, _ := sess.Register(RoleViewer, v.kxPub[:], v.signPub, now)
		ht, _ := sess.Register(RoleHost, h.kxPub[:], h.signPub, now)
		_ = sess.Admit(RoleViewer, LaneControl, vt.Control, now)
		_ = sess.Admit(RoleViewer, LaneMedia, vt.Media, now)
		_ = sess.Admit(RoleHost, LaneControl, ht.Control, now)
		_ = sess.Admit(RoleHost, LaneMedia, ht.Media, now)

		t38 := clk.Set(now.Add(3800 * time.Millisecond))
		_ = sess.RefreshProgress(t38)
		leaseV := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, v, 1, t38)
		if leaseV.TTLMs != 1200 || leaseV.ExpiresMs != cfg.HardExpiry.UnixMilli() {
			t.Fatalf("expected lease bounded by hard expiry (ttl=1200), got %+v", leaseV)
		}
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, h, 1, t38)

		clk.Set(cfg.HardExpiry)
		st := sess.Status(cfg.HardExpiry)
		if st.State != StateExpired || st.Reason != ReasonHardExpiry || st.ForwardingAllowed {
			t.Fatalf("expected hard_expiry at HardExpiry, got %+v", st)
		}
		endedWire, ok := sess.EndedNotification(cfg.HardExpiry)
		if !ok {
			t.Fatalf("expected authority-signed ended notification")
		}
		endedBody, err := VerifySigned(auth.PublicKey(), endedWire)
		if err != nil {
			t.Fatalf("VerifySigned ended: %v", err)
		}
		var en EndedNotice
		if err := json.Unmarshal(endedBody, &en); err != nil {
			t.Fatalf("Unmarshal ended: %v", err)
		}
		digest, _ := sess.ManifestDigestString()
		if en.Type != TypeEnded || en.Digest != digest || en.Confirmed || en.Reason != ReasonHardExpiry {
			t.Fatalf("unexpected ended notice: %+v", en)
		}
	})
}

func TestSubMillisecondLeaseFlooringAndStopDeadlineExactness(t *testing.T) {
	if MaxLeaseTTLMs != int64(MaxLeaseTTL/time.Millisecond) {
		t.Fatalf("MaxLeaseTTLMs must be derived from MaxLeaseTTL")
	}

	// 1. Sub-millisecond lease ttlMs must floor time remaining to the signed floored millisecond expiry,
	// never rounding up from wall timestamps.
	auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
	// Refresh progress at t0 + 800µs -> progressDeadline = t0 + 8000ms + 800µs.
	tProg := clk.Set(now.Add(800 * time.Microsecond))
	if err := sess.RefreshProgress(tProg); err != nil {
		t.Fatalf("RefreshProgress: %v", err)
	}

	// Unclamped lease at t0 + 1000ms + 900µs:
	// bound = t0 + 4000ms + 900µs -> signed expiresMs = t0 + 4000ms.
	// Remaining to signed floored expiry = 4000.0ms - 1000.9ms = 2999.1ms -> ttlMs MUST be 2999 (not 3000!).
	tSub1 := clk.Set(now.Add(1000*time.Millisecond + 900*time.Microsecond))
	vLease := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, tSub1)
	wantExp1 := now.Add(4000 * time.Millisecond).UnixMilli()
	if vLease.ExpiresMs != wantExp1 || vLease.TTLMs != 2999 {
		t.Fatalf("expected floored ExpiresMs=%d TTLMs=2999, got %+v", wantExp1, vLease)
	}
	acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, tSub1)

	// Renew at 3.5s, then test progress-clamped sub-ms lease at t0 + 6200ms + 200µs:
	// progressDeadline is t0 + 8000ms + 800µs -> signed expiresMs = t0 + 8000ms.
	// Note: bound.Sub(effNow) is 1800.6ms and 8000-6200 is 1800, BUT time remaining to signed
	// floored 8000.0ms expiry is 8000.0ms - 6200.2ms = 1799.8ms -> ttlMs MUST be 1799!
	t35 := clk.Set(now.Add(3500 * time.Millisecond))
	acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 2, t35)
	acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 2, t35)

	tSub2 := clk.Set(now.Add(6200*time.Millisecond + 200*time.Microsecond))
	vClamped := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 3, tSub2)
	wantExp2 := now.Add(8000 * time.Millisecond).UnixMilli()
	if vClamped.ExpiresMs != wantExp2 || vClamped.TTLMs != 1799 {
		t.Fatalf("expected floored progress-clamped ExpiresMs=%d TTLMs=1799, got %+v", wantExp2, vClamped)
	}

	// 2. Stop deadline and signed stop milliseconds must be identical (floored once).
	// Stop at t0 + 1000ms + 900µs -> raw = t0 + 4000ms + 900µs -> floored once = t0 + 4000ms.
	// ConfirmStop at t0 + 4000ms + 100µs (which is < raw 4000.9ms, but >= signed 4000ms) MUST fail!
	authS, clkS, sessS, _, hostS, nowS := setupActiveSessionWithClock(t)
	tStop := clkS.Set(nowS.Add(1000*time.Millisecond + 900*time.Microsecond))
	stopWire, err := sessS.Stop(tStop)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	stopBody, err := VerifySigned(authS.PublicKey(), stopWire)
	if err != nil {
		t.Fatalf("VerifySigned stop: %v", err)
	}
	var sn StopNotice
	_ = json.Unmarshal(stopBody, &sn)
	wantStopMs := nowS.Add(4000 * time.Millisecond).UnixMilli()
	if sn.DeadlineMs != wantStopMs {
		t.Fatalf("expected signed DeadlineMs=%d, got %d", wantStopMs, sn.DeadlineMs)
	}
	receipt, _ := SignPayload(hostS.signPriv, StopConfirmation{
		Type:      TypeStopped,
		Digest:    sn.Digest,
		Challenge: sn.Challenge,
	})
	tPastFloored := clkS.Set(nowS.Add(4000*time.Millisecond + 100*time.Microsecond))
	if _, err := sessS.ConfirmStop(receipt, tPastFloored); !errors.Is(err, ErrSessionNotStopping) {
		t.Fatalf("ConfirmStop at 4000.1ms past signed 4000ms deadline must fail, got %v", err)
	}
	if confirmed := <-sessS.Result(); confirmed {
		t.Fatalf("expected unconfirmed stop when receipt arrived past floored DeadlineMs")
	}

	// And 1µs BEFORE the floored deadline (3999ms + 999µs) succeeds.
	authOk, clkOk, sessOk, _, hostOk, nowOk := setupActiveSessionWithClock(t)
	stopWireOk, _ := sessOk.Stop(clkOk.Set(nowOk.Add(1000*time.Millisecond + 900*time.Microsecond)))
	stopBodyOk, _ := VerifySigned(authOk.PublicKey(), stopWireOk)
	var snOk StopNotice
	_ = json.Unmarshal(stopBodyOk, &snOk)
	receiptOk, _ := SignPayload(hostOk.signPriv, StopConfirmation{
		Type:      TypeStopped,
		Digest:    snOk.Digest,
		Challenge: snOk.Challenge,
	})
	if _, err := sessOk.ConfirmStop(receiptOk, clkOk.Set(nowOk.Add(3999*time.Millisecond+999*time.Microsecond))); err != nil {
		t.Fatalf("ConfirmStop 1us before floored DeadlineMs should succeed: %v", err)
	}
}

func TestClockInvalidTimeRollbackConcurrencyAndPostDeadline(t *testing.T) {
	t.Run("InvalidTimeNeverAuthorizesStatusOrCanForward", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		tValid := clk.Set(now.Add(100 * time.Millisecond))
		if !sess.CanForward(tValid) {
			t.Fatalf("expected forwarding allowed at valid timestamp")
		}

		invalidTimes := []time.Time{
			{},
			now.Add(-time.Millisecond),
			now.Add(-24 * time.Hour),
			time.Unix(0, 0).UTC(),
			time.Unix(-10, 0).UTC(),
			time.UnixMilli(maxJSSafeInt + 1).UTC(),
		}
		for i, badNow := range invalidTimes {
			if sess.CanForward(badNow) {
				t.Fatalf("invalidTimes[%d]=%v must never authorize CanForward", i, badNow)
			}
			st := sess.Status(badNow)
			if st.ForwardingAllowed || st.ViewerLeaseLive || st.HostLeaseLive {
				t.Fatalf("invalidTimes[%d]=%v must never authorize Status: %+v", i, badNow, st)
			}
		}
		// Valid timestamp immediately afterward still works because invalid Status queries did not corrupt clock.
		if !sess.CanForward(tValid) {
			t.Fatalf("valid CanForward after invalid queries should still succeed")
		}
	})

	t.Run("SyntheticWallRollbackAndStaleCallerCannotProlongLeaseOrConfirmLateStop", func(t *testing.T) {
		// 1. Lease expiry enforced via monotonic elapsed time despite wall rollback & stale caller time.
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		// Advance monotonic by +3s (reaching 3s lease expiry) while rolling wall clock BACK by 10s!
		clk.AdvanceMonoRollbackWall(3*time.Second, 10*time.Second)
		staleCaller := now.Add(500 * time.Millisecond)
		if sess.CanForward(staleCaller) {
			t.Fatalf("stale caller + rolled-back wall clock must not prolong expired lease")
		}
		st := sess.Status(staleCaller)
		if st.State != StateExpired || st.Reason != ReasonLeaseExpired || st.ForwardingAllowed {
			t.Fatalf("expected lease_expired via monotonic time, got %+v", st)
		}

		// 2. Late Stop confirmation rejected via monotonic elapsed time despite wall rollback & stale caller time.
		auth2, clk2, sess2, _, host2, now2 := setupActiveSessionWithClock(t)
		tStop := clk2.Set(now2.Add(time.Second))
		stopWire, err := sess2.Stop(tStop)
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		stopBody, _ := VerifySigned(auth2.PublicKey(), stopWire)
		var sn StopNotice
		_ = json.Unmarshal(stopBody, &sn)
		validReceipt, _ := SignPayload(host2.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})

		// Advance monotonic by +3s (reaching 3s stop deadline) while rolling wall clock BACK by 5s!
		clk2.AdvanceMonoRollbackWall(3*time.Second, 5*time.Second)
		staleBeforeDeadline := now2.Add(1500 * time.Millisecond) // < tStop + 3s (t0 + 4s)
		if _, err := sess2.ConfirmStop(validReceipt, staleBeforeDeadline); !errors.Is(err, ErrSessionNotStopping) {
			t.Fatalf("late ConfirmStop with rolled-back wall and stale caller time must fail, got %v", err)
		}
		if confirmed := <-sess2.Result(); confirmed {
			t.Fatalf("post-deadline stop result must be false")
		}
		if st2 := sess2.Status(staleBeforeDeadline); st2.State != StateStopped || st2.StopConfirmed || st2.Reason != ReasonStopUnconfirmed {
			t.Fatalf("expected unconfirmed stopped state, got %+v", st2)
		}
	})

	t.Run("RealTimeNowMonotonicBaselineDefeatsStaleCallerTimestamp", func(t *testing.T) {
		// Real NewAuthority() (no synthetic clock hook): retains real Go time.Now() monotonic baseline.
		realAuth, err := NewAuthority()
		if err != nil {
			t.Fatalf("NewAuthority: %v", err)
		}
		t0 := time.Now()
		cfg := validConfig(t0)
		cfg.HardExpiry = t0.Add(35 * time.Millisecond)
		sess, err := realAuth.NewSession(cfg, t0)
		if err != nil {
			t.Fatalf("NewSession real clock: %v", err)
		}
		v := newTestEndpoint(t, 0x10)
		h := newTestEndpoint(t, 0x20)
		vt, err := sess.Register(RoleViewer, v.kxPub[:], v.signPub, t0)
		if err != nil {
			t.Fatalf("Register viewer: %v", err)
		}
		ht, err := sess.Register(RoleHost, h.kxPub[:], h.signPub, t0)
		if err != nil {
			t.Fatalf("Register host: %v", err)
		}
		_ = sess.Admit(RoleViewer, LaneControl, vt.Control, t0)
		_ = sess.Admit(RoleViewer, LaneMedia, vt.Media, t0)
		_ = sess.Admit(RoleHost, LaneControl, ht.Control, t0)
		_ = sess.Admit(RoleHost, LaneMedia, ht.Media, t0)

		stopWire, err := sess.Stop(time.Now())
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		stopBody, _ := VerifySigned(realAuth.PublicKey(), stopWire)
		var sn StopNotice
		_ = json.Unmarshal(stopBody, &sn)
		receipt, _ := SignPayload(h.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})

		// Wait past the 35ms bound in real monotonic time, then pass stale t0 (< deadline).
		time.Sleep(45 * time.Millisecond)
		if _, err := sess.ConfirmStop(receipt, t0); !errors.Is(err, ErrSessionNotStopping) {
			t.Fatalf("real monotonic elapsed time must reject stale-timestamp ConfirmStop, got %v", err)
		}
		if confirmed := <-sess.Result(); confirmed {
			t.Fatalf("expected unconfirmed Result() false after real deadline")
		}
	})

	t.Run("ReorderedConcurrentTimestampsNotMistakenForRollback", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		tLater := clk.Set(now.Add(1500 * time.Millisecond))
		tEarlier := now.Add(1100 * time.Millisecond) // >= createdAt, < maxNow (simulates reordered goroutine)

		// First observe tLater under lock.
		_ = sess.Status(tLater)

		// Now perform operations passing tEarlier; none should fail with ErrInvalidTime.
		if err := sess.RefreshProgress(tEarlier); err != nil {
			t.Fatalf("reordered RefreshProgress failed: %v", err)
		}
		nonceV, err := sess.IssueChallenge(RoleViewer, tEarlier)
		if err != nil {
			t.Fatalf("reordered IssueChallenge viewer failed: %v", err)
		}
		digest, _ := sess.ManifestDigestString()
		reqV, _ := SignPayload(viewer.signPriv, LeaseChallenge{
			Type:   TypeChallenge,
			Digest: digest,
			Role:   RoleViewer,
			Seq:    1,
			Nonce:  nonceV,
		})
		if _, err := sess.IssueLease(RoleViewer, reqV, tEarlier); err != nil {
			t.Fatalf("reordered IssueLease viewer failed: %v", err)
		}
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, tLater)
		if !sess.CanForward(tEarlier) {
			t.Fatalf("reordered CanForward should succeed while leases are live at serialized time")
		}
	})
}

func TestConfirmedVsUnconfirmedStopAndIdempotency(t *testing.T) {
	t.Run("ConfirmedHostStop", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)
		if !sess.CanForward(clk.Set(now.Add(100 * time.Millisecond))) {
			t.Fatalf("expected forwarding active before Stop")
		}

		// Stop at t0+2s (with only 1s remaining on initial 3s leases); host gets full 3s confirmation window.
		stopAt := clk.Set(now.Add(2 * time.Second))
		stopWire1, err := sess.Stop(stopAt)
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if sess.CanForward(stopAt) {
			t.Fatalf("Stop must immediately prevent forwarding")
		}
		if _, err := sess.IssueChallenge(RoleViewer, stopAt); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("Stop must prevent new challenges, got %v", err)
		}

		// Idempotent second Stop call returns identical signed notice without resetting deadline.
		stopWire2, err := sess.Stop(clk.Set(stopAt.Add(500 * time.Millisecond)))
		if err != nil || !bytes.Equal(stopWire1, stopWire2) {
			t.Fatalf("Stop must be idempotent and return identical notice")
		}

		stopBody, err := VerifySigned(auth.PublicKey(), stopWire1)
		if err != nil {
			t.Fatalf("VerifySigned stop notice: %v", err)
		}
		var notice StopNotice
		if err := json.Unmarshal(stopBody, &notice); err != nil {
			t.Fatalf("Unmarshal stop notice: %v", err)
		}
		digest, _ := sess.ManifestDigestString()
		if notice.Type != TypeStop || notice.Digest != digest || notice.DeadlineMs != stopAt.Add(3*time.Second).UnixMilli() {
			t.Fatalf("unexpected stop notice: %+v", notice)
		}

		// Viewer signature, random challenge, and malformed payload must NOT confirm.
		t1s := clk.Set(stopAt.Add(time.Second))
		viewerSignedStop, _ := SignPayload(viewer.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    digest,
			Challenge: notice.Challenge,
		})
		if _, err := sess.ConfirmStop(viewerSignedStop, t1s); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("viewer must not be able to confirm host-only stop, got %v", err)
		}
		wrongChalStop, _ := SignPayload(host.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    digest,
			Challenge: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32)),
		})
		if _, err := sess.ConfirmStop(wrongChalStop, t1s); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("wrong stop challenge must fail, got %v", err)
		}
		select {
		case v := <-sess.Result():
			t.Fatalf("invalid receipts must not resolve Result(), got %v", v)
		default:
		}

		// Host confirms after cleanup at stopAt + 2.4s (after old 3s lease timestamp t0+3s, within 3s stop window).
		validReceipt, err := SignPayload(host.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    digest,
			Challenge: notice.Challenge,
		})
		if err != nil {
			t.Fatalf("SignPayload valid receipt: %v", err)
		}
		tConfirm := clk.Set(stopAt.Add(2400 * time.Millisecond))
		endedWire, err := sess.ConfirmStop(validReceipt, tConfirm)
		if err != nil {
			t.Fatalf("ConfirmStop valid: %v", err)
		}

		select {
		case confirmed, ok := <-sess.Result():
			if !ok || !confirmed {
				t.Fatalf("expected Result() true, got confirmed=%v ok=%v", confirmed, ok)
			}
		default:
			t.Fatalf("expected Result() ready immediately upon ConfirmStop")
		}

		st := sess.Status(tConfirm)
		if st.State != StateStopped || !st.StopConfirmed || st.Reason != ReasonStopConfirmed {
			t.Fatalf("expected confirmed stopped status, got %+v", st)
		}

		endedBody, err := VerifySigned(auth.PublicKey(), endedWire)
		if err != nil {
			t.Fatalf("VerifySigned ended notice: %v", err)
		}
		var en EndedNotice
		if err := json.Unmarshal(endedBody, &en); err != nil {
			t.Fatalf("Unmarshal ended notice: %v", err)
		}
		if en.Type != TypeEnded || en.Digest != digest || !en.Confirmed || en.Reason != ReasonStopConfirmed {
			t.Fatalf("unexpected confirmed ended notice: %+v", en)
		}

		// Duplicate ConfirmStop fails cleanly; idempotent Stop returns ended notice.
		tAfter := clk.Set(stopAt.Add(2500 * time.Millisecond))
		if _, err := sess.ConfirmStop(validReceipt, tAfter); !errors.Is(err, ErrSessionNotStopping) {
			t.Fatalf("duplicate ConfirmStop must fail, got %v", err)
		}
		stopAfter, err := sess.Stop(tAfter)
		if err != nil || !bytes.Equal(stopAfter, endedWire) {
			t.Fatalf("Stop after completion must idempotently return ended notice")
		}
	})

	t.Run("UnconfirmedLateReceiptAndPreJoinStop", func(t *testing.T) {
		auth, clk, sess, _, host, now := setupActiveSessionWithClock(t)
		stopWire, err := sess.Stop(clk.Set(now.Add(time.Second)))
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		stopBody, _ := VerifySigned(auth.PublicKey(), stopWire)
		var notice StopNotice
		_ = json.Unmarshal(stopBody, &notice)

		lateReceipt, _ := SignPayload(host.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    notice.Digest,
			Challenge: notice.Challenge,
		})
		// Exactly 3s after Stop -> window has elapsed; late receipt must NOT confirm!
		tLate := clk.Set(now.Add(4 * time.Second))
		if _, err := sess.ConfirmStop(lateReceipt, tLate); !errors.Is(err, ErrSessionNotStopping) {
			t.Fatalf("late receipt at +3s must fail, got %v", err)
		}
		if confirmed := <-sess.Result(); confirmed {
			t.Fatalf("late receipt must resolve Result() to false")
		}
		if st := sess.Status(tLate); st.State != StateStopped || st.StopConfirmed {
			t.Fatalf("expected unconfirmed stopped state, got %+v", st)
		}
		endedWire, ok := sess.EndedNotification(tLate)
		if !ok {
			t.Fatalf("expected ended notification on unconfirmed stop")
		}
		endedBody, err := VerifySigned(auth.PublicKey(), endedWire)
		if err != nil {
			t.Fatalf("VerifySigned unconfirmed ended: %v", err)
		}
		var en EndedNotice
		_ = json.Unmarshal(endedBody, &en)
		if en.Confirmed || en.Reason != ReasonStopUnconfirmed || en.Digest != notice.Digest {
			t.Fatalf("unexpected unconfirmed ended notice: %+v", en)
		}

		// Stop before host registers revokes viewer tickets and resolves false immediately.
		sEarly, _ := auth.NewSession(validConfig(tLate), tLate)
		v := newTestEndpoint(t, 0x33)
		vt, _ := sEarly.Register(RoleViewer, v.kxPub[:], v.signPub, tLate)
		if _, err := sEarly.Stop(tLate); err != nil {
			t.Fatalf("early Stop: %v", err)
		}
		if err := sEarly.Admit(RoleViewer, LaneControl, vt.Control, tLate); !errors.Is(err, ErrSessionEnded) {
			t.Fatalf("unused viewer ticket must be revoked by Stop, got %v", err)
		}
		if confirmed := <-sEarly.Result(); confirmed {
			t.Fatalf("early Stop result must be false")
		}
	})
}

func TestMediaDropAndStopReconciliation(t *testing.T) {
	t.Run("StopThenMediaDropKeepsDeadlineAndAllowsHostConfirmation", func(t *testing.T) {
		auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
		acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

		tStop := clk.Set(now.Add(time.Second))
		stopWire, err := sess.Stop(tStop)
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if sess.CanForward(tStop) {
			t.Fatalf("forwarding must be disabled synchronously on Stop")
		}

		// Media lanes and viewer control lane drop after Stop while host control remains.
		sess.Disconnect(RoleViewer, LaneMedia, clk.Set(tStop.Add(200*time.Millisecond)))
		sess.Disconnect(RoleHost, LaneMedia, clk.Set(tStop.Add(300*time.Millisecond)))
		sess.Disconnect(RoleViewer, LaneControl, clk.Set(tStop.Add(400*time.Millisecond)))

		stopAfterDrops, ok := sess.StopNotification()
		if !ok || !bytes.Equal(stopWire, stopAfterDrops) {
			t.Fatalf("expected unchanged stop notice after media/viewer drops")
		}
		var sn StopNotice
		snBody, _ := VerifySigned(auth.PublicKey(), stopWire)
		_ = json.Unmarshal(snBody, &sn)
		if sn.DeadlineMs != tStop.Add(3*time.Second).UnixMilli() {
			t.Fatalf("expected deadline unchanged at +3s")
		}

		// Only host can sign receipt after cleanup.
		badViewerReceipt, _ := SignPayload(viewer.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})
		if _, err := sess.ConfirmStop(badViewerReceipt, clk.Set(tStop.Add(800*time.Millisecond))); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("viewer must not confirm stop, got %v", err)
		}

		hostReceipt, _ := SignPayload(host.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn.Digest,
			Challenge: sn.Challenge,
		})
		ended1, err := sess.ConfirmStop(hostReceipt, clk.Set(tStop.Add(1500*time.Millisecond)))
		if err != nil {
			t.Fatalf("host ConfirmStop after media drop failed: %v", err)
		}
		if confirmed := <-sess.Result(); !confirmed {
			t.Fatalf("expected Result() true")
		}
		// Delayed Stop cannot revive session and EndedNotice remains stable.
		ended2, err := sess.Stop(clk.Set(tStop.Add(2 * time.Second)))
		if err != nil || !bytes.Equal(ended1, ended2) {
			t.Fatalf("expected stable ended notice on delayed Stop")
		}
	})

	t.Run("MediaDropFirstEntersStopWindowUnchangedByDelayedStop", func(t *testing.T) {
		for _, dropRole := range []Role{RoleViewer, RoleHost} {
			auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, 1, now)
			acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, 1, now)

			tDrop := clk.Set(now.Add(1200 * time.Millisecond))
			sess.Disconnect(dropRole, LaneMedia, tDrop)
			if sess.CanForward(tDrop) {
				t.Fatalf("dropRole=%s forwarding must disable synchronously on media drop", dropRole)
			}
			st := sess.Status(tDrop)
			if st.State != StateStopping || st.ForwardingAllowed {
				t.Fatalf("dropRole=%s expected StateStopping on media drop, got %+v", dropRole, st)
			}

			stopFromDrop, ok := sess.StopNotification()
			if !ok {
				t.Fatalf("dropRole=%s expected signed StopNotice from media drop", dropRole)
			}
			snBody, err := VerifySigned(auth.PublicKey(), stopFromDrop)
			if err != nil {
				t.Fatalf("VerifySigned stopFromDrop: %v", err)
			}
			var sn StopNotice
			_ = json.Unmarshal(snBody, &sn)
			if sn.DeadlineMs != tDrop.Add(3*time.Second).UnixMilli() {
				t.Fatalf("dropRole=%s unexpected stop deadline %d", dropRole, sn.DeadlineMs)
			}

			// Delayed & repeated Stop calls return identical notice without extending deadline or reviving.
			stopDelayed1, err := sess.Stop(clk.Set(tDrop.Add(700 * time.Millisecond)))
			if err != nil || !bytes.Equal(stopFromDrop, stopDelayed1) {
				t.Fatalf("dropRole=%s delayed Stop must return identical StopNotice", dropRole)
			}
			stopDelayed2, err := sess.Stop(clk.Set(tDrop.Add(1400 * time.Millisecond)))
			if err != nil || !bytes.Equal(stopFromDrop, stopDelayed2) {
				t.Fatalf("dropRole=%s repeated Stop must return identical StopNotice", dropRole)
			}

			// Viewer signing rejected; Host signing confirms cleanly.
			vReceipt, _ := SignPayload(viewer.signPriv, StopConfirmation{
				Type:      TypeStopped,
				Digest:    sn.Digest,
				Challenge: sn.Challenge,
			})
			if _, err := sess.ConfirmStop(vReceipt, clk.Set(tDrop.Add(1800*time.Millisecond))); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("dropRole=%s viewer receipt must fail, got %v", dropRole, err)
			}

			hReceipt, _ := SignPayload(host.signPriv, StopConfirmation{
				Type:      TypeStopped,
				Digest:    sn.Digest,
				Challenge: sn.Challenge,
			})
			ended1, err := sess.ConfirmStop(hReceipt, clk.Set(tDrop.Add(2200*time.Millisecond)))
			if err != nil {
				t.Fatalf("dropRole=%s host ConfirmStop failed: %v", dropRole, err)
			}
			if confirmed := <-sess.Result(); !confirmed {
				t.Fatalf("dropRole=%s expected confirmed Result() true", dropRole)
			}
			ended2, err := sess.Stop(clk.Set(tDrop.Add(2900 * time.Millisecond)))
			if err != nil || !bytes.Equal(ended1, ended2) {
				t.Fatalf("dropRole=%s ended notice must remain stable", dropRole)
			}
		}
	})

	t.Run("LostPeerAndTimeoutAndLateReceiptAreUnconfirmedWithStableEndedNotice", func(t *testing.T) {
		// 1. Media drop followed by lost host control -> immediately unconfirmed, stable EndedNotice.
		auth1, clk1, sess1, viewer1, host1, now1 := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth1.PublicKey(), sess1, RoleViewer, viewer1, 1, now1)
		acquireLeaseHelper(t, auth1.PublicKey(), sess1, RoleHost, host1, 1, now1)

		tDrop1 := clk1.Set(now1.Add(time.Second))
		sess1.Disconnect(RoleHost, LaneMedia, tDrop1)
		stopWire1, _ := sess1.StopNotification()
		var sn1 StopNotice
		snBody1, _ := VerifySigned(auth1.PublicKey(), stopWire1)
		_ = json.Unmarshal(snBody1, &sn1)

		tLostHC := clk1.Set(tDrop1.Add(400 * time.Millisecond))
		sess1.Disconnect(RoleHost, LaneControl, tLostHC)
		st1 := sess1.Status(tLostHC)
		if st1.State != StateStopped || st1.StopConfirmed || st1.Reason != ReasonStopUnconfirmed {
			t.Fatalf("expected unconfirmed stop on lost host control, got %+v", st1)
		}
		if confirmed := <-sess1.Result(); confirmed {
			t.Fatalf("lost host control must resolve false")
		}
		ended1, ok := sess1.EndedNotification(tLostHC)
		if !ok {
			t.Fatalf("expected ended notice after lost host control")
		}
		// Late receipt or delayed Stop after host control drop cannot confirm or alter EndedNotice.
		receipt1, _ := SignPayload(host1.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn1.Digest,
			Challenge: sn1.Challenge,
		})
		if _, err := sess1.ConfirmStop(receipt1, clk1.Set(tLostHC.Add(100*time.Millisecond))); !errors.Is(err, ErrSessionNotStopping) {
			t.Fatalf("ConfirmStop after lost host control must fail, got %v", err)
		}
		stopAfterLost, err := sess1.Stop(clk1.Set(tLostHC.Add(200 * time.Millisecond)))
		if err != nil || !bytes.Equal(ended1, stopAfterLost) {
			t.Fatalf("EndedNotice must remain stable after delayed Stop")
		}

		// 2. Host control lost FIRST during active session, followed by media drop & delayed Stop -> unconfirmed & stable.
		auth2, clk2, sess2, viewer2, host2, now2 := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth2.PublicKey(), sess2, RoleViewer, viewer2, 1, now2)
		acquireLeaseHelper(t, auth2.PublicKey(), sess2, RoleHost, host2, 1, now2)

		tHCFirst := clk2.Set(now2.Add(time.Second))
		sess2.Disconnect(RoleHost, LaneControl, tHCFirst)
		if sess2.CanForward(tHCFirst) {
			t.Fatalf("lost host control must synchronously disable forwarding")
		}
		st2 := sess2.Status(tHCFirst)
		if st2.State != StateStopped || st2.StopConfirmed || st2.Reason != ReasonStopUnconfirmed {
			t.Fatalf("expected immediate unconfirmed stop when host control drops first, got %+v", st2)
		}
		ended2a, ok := sess2.EndedNotification(tHCFirst)
		if !ok {
			t.Fatalf("expected ended notice on host control drop")
		}
		sess2.Disconnect(RoleHost, LaneMedia, clk2.Set(tHCFirst.Add(50*time.Millisecond)))
		ended2b, err := sess2.Stop(clk2.Set(tHCFirst.Add(100 * time.Millisecond)))
		if err != nil || !bytes.Equal(ended2a, ended2b) || sess2.CanForward(clk2.Set(tHCFirst.Add(100*time.Millisecond))) {
			t.Fatalf("delayed media drop / Stop must not revive or mutate EndedNotice")
		}

		// 3. Unchanged deadline & late receipt proof: media drop at t=1s (deadline 4s), delayed Stop at t=2.5s
		// must NOT push deadline to 5.5s; receipt at t=4.2s MUST be rejected as late!
		auth3, clk3, sess3, viewer3, host3, now3 := setupActiveSessionWithClock(t)
		acquireLeaseHelper(t, auth3.PublicKey(), sess3, RoleViewer, viewer3, 1, now3)
		acquireLeaseHelper(t, auth3.PublicKey(), sess3, RoleHost, host3, 1, now3)

		tMediaDrop := clk3.Set(now3.Add(time.Second))
		sess3.Disconnect(RoleViewer, LaneMedia, tMediaDrop)
		// Viewer control also drops ("lost viewer peer") while host control remains.
		sess3.Disconnect(RoleViewer, LaneControl, clk3.Set(tMediaDrop.Add(100*time.Millisecond)))

		// Delayed Stop at t0 + 2.5s (tMediaDrop + 1.5s) must leave deadline at tMediaDrop + 3s (t0 + 4s).
		stopWire3, err := sess3.Stop(clk3.Set(tMediaDrop.Add(1500 * time.Millisecond)))
		if err != nil {
			t.Fatalf("delayed Stop: %v", err)
		}
		var sn3 StopNotice
		snBody3, _ := VerifySigned(auth3.PublicKey(), stopWire3)
		_ = json.Unmarshal(snBody3, &sn3)
		if sn3.DeadlineMs != tMediaDrop.Add(3*time.Second).UnixMilli() {
			t.Fatalf("delayed Stop altered media-drop deadline: got %d", sn3.DeadlineMs)
		}

		lateReceipt3, _ := SignPayload(host3.signPriv, StopConfirmation{
			Type:      TypeStopped,
			Digest:    sn3.Digest,
			Challenge: sn3.Challenge,
		})
		tLate3 := clk3.Set(tMediaDrop.Add(3200 * time.Millisecond)) // 3.2s after media drop, 1.7s after delayed Stop
		if _, err := sess3.ConfirmStop(lateReceipt3, tLate3); !errors.Is(err, ErrSessionNotStopping) {
			t.Fatalf("late receipt after original media-drop deadline must fail, got %v", err)
		}
		if confirmed := <-sess3.Result(); confirmed {
			t.Fatalf("timeout after media drop must resolve Result() false")
		}
		ended3a, ok := sess3.EndedNotification(tLate3)
		if !ok {
			t.Fatalf("expected ended notice after media-drop stop timeout")
		}
		var en3 EndedNotice
		enBody3, _ := VerifySigned(auth3.PublicKey(), ended3a)
		_ = json.Unmarshal(enBody3, &en3)
		if en3.Confirmed || en3.Reason != ReasonStopUnconfirmed || en3.EndedMs != sn3.DeadlineMs {
			t.Fatalf("unexpected timeout ended notice: %+v", en3)
		}
		ended3b, _ := sess3.Stop(clk3.Set(tLate3.Add(500 * time.Millisecond)))
		if !bytes.Equal(ended3a, ended3b) {
			t.Fatalf("EndedNotice changed after repeated post-timeout Stop")
		}
	})
}

func TestWireBoundsUTF8PrecheckAndJSSafeIntegers(t *testing.T) {
	auth, clk, sess, viewer, host, now := setupActiveSessionWithClock(t)
	if sess.auth != auth {
		t.Fatalf("expected Session to reference shared Authority without duplicating private key")
	}

	// 1. Envelope size bound (> maxSignedEnvelopeBytes) rejected before JSON parse.
	hugePadding := bytes.Repeat([]byte{' '}, maxSignedEnvelopeBytes+1)
	if _, err := VerifySigned(viewer.signPub, hugePadding); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("expected ErrMalformedEnvelope on oversized outer envelope, got %v", err)
	}
	if _, err := sess.IssueLease(RoleViewer, hugePadding, now); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("IssueLease expected ErrMalformedEnvelope on oversized outer envelope, got %v", err)
	}

	// 2. Signed body size bound (> maxSignedBodyBytes, while outer envelope <= maxSignedEnvelopeBytes).
	oversizedBody := []byte(`{"pad":"` + strings.Repeat("a", maxSignedBodyBytes+100) + `"}`)
	oversizedSig := ed25519.Sign(viewer.signPriv, oversizedBody)
	oversizedBodyEnv, _ := json.Marshal(Signed{
		Body:      base64.RawURLEncoding.EncodeToString(oversizedBody),
		Signature: base64.RawURLEncoding.EncodeToString(oversizedSig),
	})
	if len(oversizedBodyEnv) > maxSignedEnvelopeBytes {
		t.Fatalf("test fixture outer envelope %d should be <= %d to test inner body limit", len(oversizedBodyEnv), maxSignedEnvelopeBytes)
	}
	if _, err := VerifySigned(viewer.signPub, oversizedBodyEnv); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("VerifySigned expected ErrMalformedEnvelope on oversized signed body, got %v", err)
	}
	if _, err := sess.IssueLease(RoleViewer, oversizedBodyEnv, now); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("IssueLease expected ErrMalformedEnvelope on oversized signed body, got %v", err)
	}

	// 3. Exact encoded length prechecks on fixed-size fields (signature 86, ticket/digest/nonce/challenge 43)
	// and canonical base64url trailing-bit checks.
	shortSigEnv, _ := json.Marshal(Signed{
		Body:      base64.RawURLEncoding.EncodeToString([]byte(`{"a":1}`)),
		Signature: strings.Repeat("A", 85),
	})
	if _, err := VerifySigned(viewer.signPub, shortSigEnv); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("expected ErrMalformedEnvelope on 85-char signature, got %v", err)
	}
	longTicket := strings.Repeat("A", 10000)
	if err := sess.Admit(RoleViewer, LaneControl, longTicket, now); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("expected ErrInvalidTicket on non-43-char ticket, got %v", err)
	}

	// 4. Invalid UTF-8 and unpaired UTF-16 surrogate rejection on outer envelope and inner signed body.
	rawBadUTF8Env := []byte("{\"body\":\"e30\",\"signature\":\"" + strings.Repeat("A", 85) + "\xff\"}")
	if _, err := VerifySigned(viewer.signPub, rawBadUTF8Env); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("expected ErrMalformedEnvelope on invalid UTF-8 outer envelope, got %v", err)
	}
	surrogateEnv := []byte(`{"body":"\ud800","signature":"` + strings.Repeat("A", 86) + `"}`)
	if _, err := VerifySigned(viewer.signPub, surrogateEnv); !errors.Is(err, ErrMalformedEnvelope) {
		t.Fatalf("expected ErrMalformedEnvelope on unpaired surrogate in outer envelope, got %v", err)
	}

	badUTF8Body := []byte("{\"type\":\"\xff\"}")
	badUTF8Sig := ed25519.Sign(viewer.signPriv, badUTF8Body)
	signedBadUTF8, _ := json.Marshal(Signed{
		Body:      base64.RawURLEncoding.EncodeToString(badUTF8Body),
		Signature: base64.RawURLEncoding.EncodeToString(badUTF8Sig),
	})
	if _, err := VerifySigned(viewer.signPub, signedBadUTF8); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("VerifySigned must reject invalid UTF-8 in signed body, got %v", err)
	}
	if _, err := sess.IssueLease(RoleViewer, signedBadUTF8, now); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("IssueLease must reject invalid UTF-8 in signed body, got %v", err)
	}

	nonceV, _ := sess.IssueChallenge(RoleViewer, now)
	digest, _ := sess.ManifestDigestString()
	surrogateBody := []byte(fmt.Sprintf(`{"type":"\ud800","digest":%q,"role":"viewer","seq":1,"nonce":%q}`, digest, nonceV))
	surrogateSig := ed25519.Sign(viewer.signPriv, surrogateBody)
	signedSurrogateBody, _ := json.Marshal(Signed{
		Body:      base64.RawURLEncoding.EncodeToString(surrogateBody),
		Signature: base64.RawURLEncoding.EncodeToString(surrogateSig),
	})
	if _, err := sess.IssueLease(RoleViewer, signedSurrogateBody, now); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("IssueLease must reject unpaired surrogate in signed body, got %v", err)
	}

	// 5. Wire seq capped to JS-safe positive integers [1, 9007199254740991].
	for _, unsafeSeq := range []string{"9007199254740992", "9007199254740993", "18446744073709551615"} {
		rawUnsafe := []byte(fmt.Sprintf(`{"type":%q,"digest":%q,"role":"viewer","seq":%s,"nonce":%q}`, TypeChallenge, digest, unsafeSeq, nonceV))
		sigUnsafe := ed25519.Sign(viewer.signPriv, rawUnsafe)
		wireUnsafe, _ := json.Marshal(Signed{
			Body:      base64.RawURLEncoding.EncodeToString(rawUnsafe),
			Signature: base64.RawURLEncoding.EncodeToString(sigUnsafe),
		})
		if _, err := sess.IssueLease(RoleViewer, wireUnsafe, now); !errors.Is(err, ErrMalformedPayload) {
			t.Fatalf("unsafe JS seq=%s must fail with ErrMalformedPayload, got %v", unsafeSeq, err)
		}
	}
	// Exact maxJSSafeInt (2^53 - 1 = 9007199254740991) succeeds!
	maxJSReq, err := SignPayload(viewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    uint64(maxJSSafeInt),
		Nonce:  nonceV,
	})
	if err != nil {
		t.Fatalf("SignPayload maxJSSafeInt: %v", err)
	}
	if _, err := sess.IssueLease(RoleViewer, maxJSReq, now); err != nil {
		t.Fatalf("seq=maxJSSafeInt should succeed: %v", err)
	}

	// StopConfirmation bounds/UTF-8 check as well.
	_, _ = sess.Stop(clk.Set(now.Add(time.Second)))
	badStopUTF8, _ := json.Marshal(Signed{
		Body:      base64.RawURLEncoding.EncodeToString([]byte("{\"type\":\"frontera-stopped-v2\",\"digest\":\"\xff\",\"challenge\":\"x\"}")),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(host.signPriv, []byte("{\"type\":\"frontera-stopped-v2\",\"digest\":\"\xff\",\"challenge\":\"x\"}"))),
	})
	if _, err := sess.ConfirmStop(badStopUTF8, clk.Set(now.Add(1500*time.Millisecond))); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("ConfirmStop must reject invalid UTF-8 body, got %v", err)
	}

	// 6. Epoch bounds: non-positive epochs (<= 0ms) and > maxJSSafeInt epochs rejected.
	epochZero := time.UnixMilli(0).UTC()
	authZero, _ := newTestAuthority(t, now)
	if _, err := authZero.NewSession(validConfig(now), epochZero); !errors.Is(err, ErrInvalidTime) {
		t.Fatalf("expected ErrInvalidTime for epoch 0ms, got %v", err)
	}
	tooFarFuture := time.UnixMilli(maxJSSafeInt - 1000).UTC()
	authFar, _ := newTestAuthority(t, tooFarFuture)
	farCfg := validConfig(tooFarFuture)
	farCfg.HardExpiry = time.UnixMilli(maxJSSafeInt + 1).UTC()
	if _, err := authFar.NewSession(farCfg, tooFarFuture); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope when HardExpiry exceeds JS-safe integer ms, got %v", err)
	}
}

func TestMaterialNotAliased(t *testing.T) {
	now := testBaseTime()
	auth, clk := newTestAuthority(t, now)

	pub1 := auth.PublicKey()
	origPub := bytes.Clone(pub1)
	for i := range pub1 {
		pub1[i] ^= 0xff
	}
	if !bytes.Equal(auth.PublicKey(), origPub) {
		t.Fatalf("Authority.PublicKey() returned aliased backing slice")
	}

	sess, err := auth.NewSession(validConfig(now), now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	sPub := sess.AuthorityPublicKey()
	sPub[0] ^= 0xff
	if !bytes.Equal(sess.AuthorityPublicKey(), origPub) {
		t.Fatalf("Session.AuthorityPublicKey() returned aliased slice")
	}

	v := newTestEndpoint(t, 0x10)
	h := newTestEndpoint(t, 0x20)
	vKXInput := bytes.Clone(v.kxPub[:])
	vSignInput := bytes.Clone(v.signPub)
	vt, err := sess.Register(RoleViewer, vKXInput, vSignInput, now)
	if err != nil {
		t.Fatalf("Register viewer: %v", err)
	}
	// Mutate caller's slices after Register.
	clear(vKXInput)
	clear(vSignInput)

	ht, err := sess.Register(RoleHost, h.kxPub[:], h.signPub, now)
	if err != nil {
		t.Fatalf("Register host: %v", err)
	}
	_ = sess.Admit(RoleViewer, LaneControl, vt.Control, now)
	_ = sess.Admit(RoleViewer, LaneMedia, vt.Media, now)
	_ = sess.Admit(RoleHost, LaneControl, ht.Control, now)
	_ = sess.Admit(RoleHost, LaneMedia, ht.Media, now)

	// Verify manifest still carries original viewer keys and returned slices are defensive copies.
	mWire1, _ := sess.SignedManifestBytes()
	origMWire := bytes.Clone(mWire1)
	mWire1[0] ^= 0xff
	mWire2, _ := sess.SignedManifestBytes()
	if !bytes.Equal(mWire2, origMWire) {
		t.Fatalf("SignedManifestBytes() returned aliased slice")
	}
	mBody, err := VerifySigned(origPub, mWire2)
	if err != nil {
		t.Fatalf("VerifySigned manifest after caller mutation: %v", err)
	}
	var m Manifest
	_ = json.Unmarshal(mBody, &m)
	if m.ViewerKX != base64.RawURLEncoding.EncodeToString(v.kxPub[:]) ||
		m.ViewerSign != base64.RawURLEncoding.EncodeToString(v.signPub) {
		t.Fatalf("caller key slice mutation corrupted stored registration keys")
	}

	// Viewer challenge signature still verifies against uncorrupted stored viewerSign key.
	acquireLeaseHelper(t, origPub, sess, RoleViewer, v, 1, now)

	d1, _ := sess.ManifestDigest()
	origDigest := bytes.Clone(d1)
	d1[0] ^= 0xff
	d2, _ := sess.ManifestDigest()
	if !bytes.Equal(d2, origDigest) {
		t.Fatalf("ManifestDigest() returned aliased slice")
	}

	stop1, _ := sess.Stop(now)
	origStop := bytes.Clone(stop1)
	stop1[0] ^= 0xff
	stop2, ok := sess.StopNotification()
	if !ok || !bytes.Equal(stop2, origStop) {
		t.Fatalf("Stop / StopNotification returned aliased slice")
	}
	stop2[0] ^= 0xff
	stop3, _ := sess.Stop(now)
	if !bytes.Equal(stop3, origStop) {
		t.Fatalf("StopNotification mutated internal stop notice")
	}

	var sn StopNotice
	snBody, _ := VerifySigned(origPub, origStop)
	_ = json.Unmarshal(snBody, &sn)
	receipt, _ := SignPayload(h.signPriv, StopConfirmation{
		Type:      TypeStopped,
		Digest:    sn.Digest,
		Challenge: sn.Challenge,
	})
	tConfirm := clk.Set(now.Add(time.Second))
	ended1, err := sess.ConfirmStop(receipt, tConfirm)
	if err != nil {
		t.Fatalf("ConfirmStop: %v", err)
	}
	origEnded := bytes.Clone(ended1)
	ended1[0] ^= 0xff
	ended2, ok := sess.EndedNotification(tConfirm)
	if !ok || !bytes.Equal(ended2, origEnded) {
		t.Fatalf("ConfirmStop / EndedNotification returned aliased slice")
	}
}

func TestConcurrentAtomicTransitions(t *testing.T) {
	now := testBaseTime()
	auth, clk := newTestAuthority(t, now)
	sess, err := auth.NewSession(validConfig(now), now)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	const contenders = 8
	viewerCandidates := make([]testEndpoint, contenders)
	hostCandidates := make([]testEndpoint, contenders)
	for i := 0; i < contenders; i++ {
		viewerCandidates[i] = newTestEndpoint(t, byte(0x10+i))
		hostCandidates[i] = newTestEndpoint(t, byte(0x40+i))
	}

	// 1. Atomic once-only registration race for both roles concurrently.
	var vWins, hWins atomic.Int32
	var winViewer, winHost testEndpoint
	var regMu sync.Mutex
	var wg sync.WaitGroup
	startGate := make(chan struct{})
	for i := 0; i < contenders; i++ {
		wg.Add(2)
		go func(ep testEndpoint) {
			defer wg.Done()
			<-startGate
			tk, err := sess.Register(RoleViewer, ep.kxPub[:], ep.signPub, now)
			if err == nil {
				vWins.Add(1)
				ep.tickets = tk
				regMu.Lock()
				winViewer = ep
				regMu.Unlock()
			}
		}(viewerCandidates[i])
		go func(ep testEndpoint) {
			defer wg.Done()
			<-startGate
			tk, err := sess.Register(RoleHost, ep.kxPub[:], ep.signPub, now)
			if err == nil {
				hWins.Add(1)
				ep.tickets = tk
				regMu.Lock()
				winHost = ep
				regMu.Unlock()
			}
		}(hostCandidates[i])
	}
	close(startGate)
	wg.Wait()

	if vWins.Load() != 1 || hWins.Load() != 1 {
		t.Fatalf("expected exactly 1 registration win per role, got viewer=%d host=%d", vWins.Load(), hWins.Load())
	}

	// 2. Atomic single-use ticket admission race across all 4 lanes.
	type laneAttempt struct {
		role   Role
		lane   Lane
		ticket string
	}
	attempts := []laneAttempt{
		{RoleViewer, LaneControl, winViewer.tickets.Control},
		{RoleViewer, LaneMedia, winViewer.tickets.Media},
		{RoleHost, LaneControl, winHost.tickets.Control},
		{RoleHost, LaneMedia, winHost.tickets.Media},
	}
	admitGate := make(chan struct{})
	var admitWins [4]atomic.Int32
	for idx, att := range attempts {
		for g := 0; g < contenders; g++ {
			wg.Add(1)
			go func(slot int, a laneAttempt) {
				defer wg.Done()
				<-admitGate
				if err := sess.Admit(a.role, a.lane, a.ticket, now); err == nil {
					admitWins[slot].Add(1)
				}
			}(idx, att)
		}
	}
	close(admitGate)
	wg.Wait()
	for i := range admitWins {
		if admitWins[i].Load() != 1 {
			t.Fatalf("lane %d expected exactly 1 ticket redemption win, got %d", i, admitWins[i].Load())
		}
	}
	if st := sess.Status(now); st.State != StateActive {
		t.Fatalf("expected StateActive after atomic admissions, got %+v", st)
	}

	// 3. Atomic single-use challenge/lease replay race.
	nonce, err := sess.IssueChallenge(RoleViewer, now)
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	digest, _ := sess.ManifestDigestString()
	req, err := SignPayload(winViewer.signPriv, LeaseChallenge{
		Type:   TypeChallenge,
		Digest: digest,
		Role:   RoleViewer,
		Seq:    1,
		Nonce:  nonce,
	})
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	leaseGate := make(chan struct{})
	var leaseWins atomic.Int32
	for g := 0; g < contenders; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-leaseGate
			if _, err := sess.IssueLease(RoleViewer, req, now); err == nil {
				leaseWins.Add(1)
			}
		}()
	}
	close(leaseGate)
	wg.Wait()
	if leaseWins.Load() != 1 {
		t.Fatalf("expected exactly 1 lease win on concurrent replay, got %d", leaseWins.Load())
	}

	// 4. Concurrent Stop, Disconnect (media drop), ConfirmStop, Status, and RefreshProgress race.
	tStop := clk.Set(now.Add(time.Second))
	stopWire, err := sess.Stop(tStop)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	stopBody, _ := VerifySigned(auth.PublicKey(), stopWire)
	var sn StopNotice
	_ = json.Unmarshal(stopBody, &sn)
	validReceipt, _ := SignPayload(winHost.signPriv, StopConfirmation{
		Type:      TypeStopped,
		Digest:    sn.Digest,
		Challenge: sn.Challenge,
	})

	stopGate := make(chan struct{})
	var confirmWins atomic.Int32
	for g := 0; g < contenders; g++ {
		wg.Add(4)
		go func(offset int) {
			defer wg.Done()
			<-stopGate
			_, _ = sess.Stop(tStop.Add(time.Duration(offset) * time.Millisecond))
		}(g)
		go func(offset int) {
			defer wg.Done()
			<-stopGate
			sess.Disconnect(RoleViewer, LaneMedia, tStop.Add(time.Duration(offset)*time.Millisecond))
		}(g)
		go func(offset int) {
			defer wg.Done()
			<-stopGate
			if _, err := sess.ConfirmStop(validReceipt, tStop.Add(time.Duration(offset)*time.Millisecond)); err == nil {
				confirmWins.Add(1)
			}
		}(g)
		go func(offset int) {
			defer wg.Done()
			<-stopGate
			_ = sess.Status(tStop.Add(time.Duration(offset) * time.Millisecond))
			_ = sess.RefreshProgress(tStop.Add(time.Duration(offset) * time.Millisecond))
		}(g)
	}
	close(stopGate)
	wg.Wait()

	if confirmWins.Load() != 1 {
		t.Fatalf("expected exactly 1 ConfirmStop win, got %d", confirmWins.Load())
	}
	confirmed, ok := <-sess.Result()
	if !ok || !confirmed {
		t.Fatalf("expected single true value on Result(), got confirmed=%v ok=%v", confirmed, ok)
	}
	finalStatus := sess.Status(clk.Set(now.Add(2 * time.Second)))
	if finalStatus.State != StateStopped || !finalStatus.StopConfirmed {
		t.Fatalf("expected terminal confirmed stopped state, got %+v", finalStatus)
	}
}

func TestRenewableConsoleNeedsShortLiveGrant(t *testing.T) {
	now := testBaseTime()
	auth, _ := newTestAuthority(t, now)
	cfg := validConfig(now)
	cfg.Payload = PayloadConsoleV2
	cfg.HardExpiry = time.UnixMilli(RenewableExpiryMs).UTC()
	cfg.GrantExpiry = now.Add(time.Minute)
	cfg.Renewable = true
	for name, change := range map[string]func(*SessionConfig){
		"fixed":      func(c *SessionConfig) { c.Renewable = false },
		"plain":      func(c *SessionConfig) { c.Payload = PayloadNone },
		"no grant":   func(c *SessionConfig) { c.GrantExpiry = time.Time{} },
		"long grant": func(c *SessionConfig) { c.GrantExpiry = c.GrantExpiry.Add(time.Millisecond) },
		"other end":  func(c *SessionConfig) { c.HardExpiry = c.HardExpiry.Add(-time.Millisecond) },
	} {
		bad := cfg
		change(&bad)
		if _, err := auth.NewSession(bad, now); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	s, err := auth.NewSession(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ExtendGrant(now.Add(time.Minute+time.Millisecond), now); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("extended beyond one minute: %v", err)
	}
}

// Maintain both media leases and progress. Only the Milepost grant stops
// advancing, so the last signed lease must be clipped to that grant.
func TestFleetGrantLapseIsFinal(t *testing.T) {
	start := testBaseTime()
	cfg := validConfig(start)
	cfg.Payload, cfg.Renewable = PayloadConsoleV2, true
	cfg.HardExpiry, cfg.GrantExpiry = time.UnixMilli(RenewableExpiryMs), start.Add(time.Minute)
	auth, clock, sess, viewer, host, now := setupActiveConfig(t, start, cfg)
	end := start.Add(31 * time.Minute)
	var seq uint64
	keepAlive := func() {
		t.Helper()
		if err := sess.RefreshProgress(now); err != nil {
			t.Fatal(err)
		}
		seq++
		v := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleViewer, viewer, seq, now)
		h := acquireLeaseHelper(t, auth.PublicKey(), sess, RoleHost, host, seq, now)
		if v.ExpiresMs > end.UnixMilli() || h.ExpiresMs > end.UnixMilli() || !sess.CanForward(now) {
			t.Fatal("media outside the grant")
		}
	}
	for now.Before(end) {
		if now.Sub(start)%(30*time.Second) == 0 && !now.Add(time.Minute).After(end) {
			if err := sess.ExtendGrant(now.Add(time.Minute), now); err != nil {
				t.Fatal(err)
			}
		}
		keepAlive()
		now = clock.Advance(5 * time.Second)
	}
	if s := sess.Status(now); s.State != StateExpired || s.Reason != ReasonLeaseExpired || s.ForwardingAllowed {
		t.Fatalf("access survived loss of grant: %+v", s)
	}
	if sess.ExtendGrant(now.Add(time.Minute), now) == nil || sess.RefreshProgress(now) == nil || sess.CanForward(now) {
		t.Fatal("late authority revived an expired connection")
	}
}
