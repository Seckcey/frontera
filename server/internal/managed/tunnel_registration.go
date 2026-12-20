package managed

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

const (
	staffTunnelScopeDomain            = "frontera-staff-scope-v2\x00"
	staffTunnelConsoleScopeDomain     = "frontera-staff-scope-console-v1\x00"
	staffTunnelRegistrationDomain     = "frontera-staff-host-registration-v2\x00"
	staffTunnelHostOrigin             = "https://frontera-host.invalid"
	staffTunnelRegistrationLifetime   = 12 * time.Second
	staffTunnelRoleAdmin              = byte(1)
	staffTunnelRoleTech               = byte(2)
	staffTunnelHostKeyBytes           = 32
	maxStaffTunnelTargetBytes         = 512
	staffTunnelScopeFixedBytes        = len(staffTunnelScopeDomain) + 5*8 + 1 + sha256.Size + milepostAttemptBytes + sessionIDBytes + sha256.Size + ed25519.PublicKeySize + 8 + 3*2
	staffTunnelRegistrationFixedBytes = len(staffTunnelRegistrationDomain) + sha256.Size + sha256.Size + 8 + 2*staffTunnelHostKeyBytes
)

var (
	errInvalidStaffTunnelScope         = errors.New("invalid staff tunnel scope")
	errInvalidStaffTunnelOrigin        = errors.New("invalid staff tunnel origin")
	errInvalidStaffTunnelChallenge     = errors.New("invalid staff tunnel registration challenge")
	errStaffTunnelScopeMismatch        = errors.New("staff tunnel scope mismatch")
	errInvalidStaffTunnelHostKeys      = errors.New("invalid staff tunnel host keys")
	errInvalidStaffTunnelProof         = errors.New("invalid staff tunnel device proof")
	errStaffTunnelRegistrationExpired  = errors.New("staff tunnel registration expired")
	errStaffTunnelRegistrationInvalid  = errors.New("staff tunnel registration invalidated")
	errStaffTunnelRegistrationConsumed = errors.New("staff tunnel registration already consumed")
)

// staffTunnelScope is an immutable, comparable v2 staff tunnel authorization scope.
type staffTunnelScope struct {
	staffID          StaffID
	enrollment       Enrollment
	sessionID        [sessionIDBytes]byte
	hardDeadlineMs   int64
	role             Role
	attempt          [milepostAttemptBytes]byte
	launchNonce      [sha256.Size]byte
	authorityKey     [ed25519.PublicKeySize]byte
	viewerOrigin     string
	hostOrigin       string
	hostSocketTarget string

	// Only of a session that follows the Windows screen.
	payload           tunnel.Payload
	candidate         [sha256.Size]byte
	admissionRevision uint64
}

func (s staffTunnelScope) withConsole(payload tunnel.Payload, candidate [sha256.Size]byte, admissionRevision uint64) staffTunnelScope {
	s.payload, s.candidate, s.admissionRevision = payload, candidate, admissionRevision
	return s
}

func newStaffTunnelScope(
	grant Grant,
	role Role,
	attempt [milepostAttemptBytes]byte,
	launch DeviceChallenge,
	authorityKey [ed25519.PublicKeySize]byte,
	viewerOrigin, hostOrigin, hostSocketTarget string,
) (staffTunnelScope, error) {
	if _, ok := staffTunnelRoleCode(role); !ok {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	binding := grant.Binding
	if binding.StaffID <= 0 || !binding.Enrollment.valid() {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	rawSessionID, ok := decodeCanonicalSessionID(binding.ID)
	if !ok {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	if attempt == ([milepostAttemptBytes]byte{}) || authorityKey == ([ed25519.PublicKeySize]byte{}) {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	if launch.Operation != LaunchDeviceProof ||
		launch.StaffID != binding.StaffID ||
		launch.Enrollment != binding.Enrollment ||
		launch.SessionID != ([sessionIDBytes]byte{}) ||
		launch.Nonce == ([sha256.Size]byte{}) {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	renewal := grant.RenewalChallenge
	if renewal.Operation != RenewDeviceProof ||
		renewal.StaffID != binding.StaffID ||
		renewal.Enrollment != binding.Enrollment ||
		renewal.SessionID != rawSessionID ||
		renewal.Nonce == ([sha256.Size]byte{}) {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	hardDeadlineMs, ok := floorPositiveMillis(binding.HardDeadline)
	if !ok {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	grantExpiryMs, ok := floorPositiveMillis(grant.ExpiresAt)
	if !ok || grant.ExpiresAt.After(binding.HardDeadline) || grantExpiryMs > hardDeadlineMs {
		return staffTunnelScope{}, errInvalidStaffTunnelScope
	}
	if !validStaffTunnelOrigins(viewerOrigin, hostOrigin, hostSocketTarget) {
		return staffTunnelScope{}, errInvalidStaffTunnelOrigin
	}
	return staffTunnelScope{
		staffID:          binding.StaffID,
		enrollment:       binding.Enrollment,
		sessionID:        rawSessionID,
		hardDeadlineMs:   hardDeadlineMs,
		role:             role,
		attempt:          attempt,
		launchNonce:      launch.Nonce,
		authorityKey:     authorityKey,
		viewerOrigin:     viewerOrigin,
		hostOrigin:       hostOrigin,
		hostSocketTarget: hostSocketTarget,
	}, nil
}

func (s staffTunnelScope) valid() bool {
	_, roleOK := staffTunnelRoleCode(s.role)
	return roleOK &&
		s.staffID > 0 &&
		s.enrollment.valid() &&
		s.sessionID != ([sessionIDBytes]byte{}) &&
		s.hardDeadlineMs > 0 &&
		s.attempt != ([milepostAttemptBytes]byte{}) &&
		s.launchNonce != ([sha256.Size]byte{}) &&
		s.authorityKey != ([ed25519.PublicKeySize]byte{}) &&
		s.payload.Valid() &&
		s.payload.Console() == (s.candidate != ([sha256.Size]byte{})) &&
		s.payload.Console() == (s.admissionRevision != 0) &&
		validStaffTunnelOrigins(s.viewerOrigin, s.hostOrigin, s.hostSocketTarget)
}

func (s staffTunnelScope) bindingBytes() [sha256.Size]byte {
	roleByte, ok := staffTunnelRoleCode(s.role)
	if !ok || !s.valid() {
		return [sha256.Size]byte{}
	}
	total := staffTunnelScopeFixedBytes + len(s.viewerOrigin) + len(s.hostOrigin) + len(s.hostSocketTarget)
	buf := make([]byte, 0, total)
	if s.payload.Console() {
		buf = append(buf, staffTunnelConsoleScopeDomain...)
	} else {
		buf = append(buf, staffTunnelScopeDomain...)
	}
	for _, field := range [...]uint64{
		uint64(s.staffID),
		uint64(s.enrollment.TenantID),
		uint64(s.enrollment.ClientID),
		uint64(s.enrollment.AgentID),
		s.enrollment.Generation,
	} {
		buf = binary.BigEndian.AppendUint64(buf, field)
	}
	buf = append(buf, roleByte)
	buf = append(buf, s.enrollment.DeviceKeyHash[:]...)
	buf = append(buf, s.attempt[:]...)
	buf = append(buf, s.sessionID[:]...)
	buf = append(buf, s.launchNonce[:]...)
	buf = append(buf, s.authorityKey[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(s.hardDeadlineMs))
	for _, target := range [...]string{s.viewerOrigin, s.hostOrigin, s.hostSocketTarget} {
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(target)))
		buf = append(buf, target...)
	}
	if s.payload.Console() { // The payload is in it by name, so the two kinds never have the same digest.
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(s.payload)))
		buf = append(buf, s.payload...)
		buf = append(buf, s.candidate[:]...)
		buf = binary.BigEndian.AppendUint64(buf, s.admissionRevision)
	}
	return sha256.Sum256(buf)
}

func (s staffTunnelScope) staff() StaffID                                  { return s.staffID }
func (s staffTunnelScope) deviceEnrollment() Enrollment                    { return s.enrollment }
func (s staffTunnelScope) rawSessionID() [sessionIDBytes]byte              { return s.sessionID }
func (s staffTunnelScope) hardExpiryMillis() int64                         { return s.hardDeadlineMs }
func (s staffTunnelScope) staffRole() Role                                 { return s.role }
func (s staffTunnelScope) attemptID() [milepostAttemptBytes]byte           { return s.attempt }
func (s staffTunnelScope) launchChallengeNonce() [sha256.Size]byte         { return s.launchNonce }
func (s staffTunnelScope) authorityPublicKey() [ed25519.PublicKeySize]byte { return s.authorityKey }
func (s staffTunnelScope) origins() (viewer, host, socketTarget string) {
	return s.viewerOrigin, s.hostOrigin, s.hostSocketTarget
}

// staffTunnelChallenge exposes immutable registration challenge parameters by value.
type staffTunnelChallenge struct {
	binding      [sha256.Size]byte
	nonce        [sha256.Size]byte
	registerByMs int64
}

func (c staffTunnelChallenge) bindingBytes() [sha256.Size]byte { return c.binding }
func (c staffTunnelChallenge) nonceBytes() [sha256.Size]byte   { return c.nonce }
func (c staffTunnelChallenge) registerByMillis() int64         { return c.registerByMs }

// staffTunnelRegistration holds concurrency-safe one-use host key registration challenge state.
type staffTunnelRegistration struct {
	scope        staffTunnelScope
	binding      [sha256.Size]byte
	nonce        [sha256.Size]byte
	registerByMs int64
	registerBy   time.Time
	issuedAt     time.Time
	anchorWall   time.Time
	now          func() time.Time
	mono         func() time.Duration
	monoStart    time.Duration

	mu            sync.Mutex
	monoLast      time.Duration
	highWater     time.Time
	highWaterMono time.Duration
	expired       bool
	invalidated   bool
	consumed      bool
}

func newStaffTunnelRegistration(
	scope staffTunnelScope,
	onlineExpiry, grantExpiry, issuedAt time.Time,
) (*staffTunnelRegistration, error) {
	created := time.Now()
	return newStaffTunnelRegistrationAt(
		scope,
		onlineExpiry,
		grantExpiry,
		issuedAt,
		created,
		0,
		time.Now,
		func() time.Duration { return time.Since(created) },
	)
}

func newStaffTunnelRegistrationWithClocks(
	scope staffTunnelScope,
	onlineExpiry, grantExpiry, issuedAt time.Time,
	now func() time.Time,
	mono func() time.Duration,
) (*staffTunnelRegistration, error) {
	if now == nil || mono == nil {
		return nil, errInvalidStaffTunnelChallenge
	}
	return newStaffTunnelRegistrationAt(
		scope,
		onlineExpiry,
		grantExpiry,
		issuedAt,
		now(),
		mono(),
		now,
		mono,
	)
}

func newStaffTunnelRegistrationAt(
	scope staffTunnelScope,
	onlineExpiry, grantExpiry, issuedAt, createdNow time.Time,
	monoStart time.Duration,
	now func() time.Time,
	mono func() time.Duration,
) (*staffTunnelRegistration, error) {
	if !scope.valid() {
		return nil, errInvalidStaffTunnelScope
	}
	if now == nil || mono == nil {
		return nil, errInvalidStaffTunnelChallenge
	}
	if _, ok := floorPositiveMillis(issuedAt); !ok {
		return nil, errInvalidStaffTunnelChallenge
	}
	if _, ok := floorPositiveMillis(createdNow); !ok {
		return nil, errInvalidStaffTunnelChallenge
	}
	if monoStart < 0 {
		return nil, errStaffTunnelRegistrationExpired
	}
	windowDeadlineMs, ok := floorPositiveMillis(issuedAt.Add(staffTunnelRegistrationLifetime))
	if !ok {
		return nil, errInvalidStaffTunnelChallenge
	}
	onlineMs, ok := floorPositiveMillis(onlineExpiry)
	if !ok {
		return nil, errInvalidStaffTunnelChallenge
	}
	grantMs, ok := floorPositiveMillis(grantExpiry)
	if !ok {
		return nil, errInvalidStaffTunnelChallenge
	}
	registerByMs := min(windowDeadlineMs, onlineMs, grantMs, scope.hardDeadlineMs)
	registerBy := time.UnixMilli(registerByMs)
	anchorWall := issuedAt.Round(0)
	if createdWall := createdNow.Round(0); createdWall.After(anchorWall) {
		anchorWall = createdWall
	}
	if !anchorWall.Before(onlineExpiry.Round(0)) ||
		!anchorWall.Before(grantExpiry.Round(0)) ||
		!anchorWall.Before(registerBy) {
		return nil, errStaffTunnelRegistrationExpired
	}
	binding := scope.bindingBytes()
	if binding == ([sha256.Size]byte{}) {
		return nil, errInvalidStaffTunnelScope
	}
	var nonce [sha256.Size]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == ([sha256.Size]byte{}) {
		return nil, errInvalidStaffTunnelChallenge
	}
	return &staffTunnelRegistration{
		scope:         scope,
		binding:       binding,
		nonce:         nonce,
		registerByMs:  registerByMs,
		registerBy:    registerBy,
		issuedAt:      issuedAt,
		anchorWall:    anchorWall,
		now:           now,
		mono:          mono,
		monoStart:     monoStart,
		monoLast:      monoStart,
		highWater:     anchorWall,
		highWaterMono: monoStart,
	}, nil
}

func (r *staffTunnelRegistration) initialized() bool {
	return r != nil &&
		r.scope.valid() &&
		r.binding != ([sha256.Size]byte{}) &&
		r.nonce != ([sha256.Size]byte{}) &&
		r.registerByMs > 0 &&
		!r.issuedAt.IsZero() &&
		!r.anchorWall.IsZero() &&
		r.now != nil &&
		r.mono != nil
}

func (r *staffTunnelRegistration) challenge() staffTunnelChallenge {
	if !r.initialized() {
		return staffTunnelChallenge{}
	}
	return staffTunnelChallenge{
		binding:      r.binding,
		nonce:        r.nonce,
		registerByMs: r.registerByMs,
	}
}

func (r *staffTunnelRegistration) bindingBytes() [sha256.Size]byte {
	if !r.initialized() {
		return [sha256.Size]byte{}
	}
	return r.binding
}

func (r *staffTunnelRegistration) nonceBytes() [sha256.Size]byte {
	if !r.initialized() {
		return [sha256.Size]byte{}
	}
	return r.nonce
}

func (r *staffTunnelRegistration) registerByMillis() int64 {
	if !r.initialized() {
		return 0
	}
	return r.registerByMs
}

func (r *staffTunnelRegistration) tunnelScope() staffTunnelScope {
	if !r.initialized() {
		return staffTunnelScope{}
	}
	return r.scope
}

func (r *staffTunnelRegistration) invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.invalidated = true
	r.mu.Unlock()
}

func (r *staffTunnelRegistration) consume(
	now time.Time,
	expectedScope staffTunnelScope,
	hostX25519Pub, hostEd25519Pub [staffTunnelHostKeyBytes]byte,
	proof DeviceProof,
) error {
	if !r.initialized() {
		return errInvalidStaffTunnelChallenge
	}
	if _, ok := floorPositiveMillis(now); !ok {
		return errInvalidStaffTunnelChallenge
	}

	r.mu.Lock()
	if err := r.checkUsableLocked(now, expectedScope); err != nil {
		r.mu.Unlock()
		return err
	}
	scope := r.scope
	binding := r.binding
	nonce := r.nonce
	registerByMs := r.registerByMs
	r.mu.Unlock()

	if !validStaffTunnelHostKeys(hostX25519Pub, hostEd25519Pub, scope.authorityKey) {
		return errInvalidStaffTunnelHostKeys
	}
	transcript := staffTunnelRegistrationSigningBytes(binding, nonce, registerByMs, hostX25519Pub, hostEd25519Pub)
	if !proof.verifiesTranscript(scope.enrollment.DeviceKeyHash, transcript) {
		return errInvalidStaffTunnelProof
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.checkUsableLocked(now, expectedScope); err != nil {
		return err
	}
	r.consumed = true
	return nil
}

func (r *staffTunnelRegistration) checkUsableLocked(callerNow time.Time, expectedScope staffTunnelScope) error {
	expired := r.checkExpiredLocked(callerNow)
	switch {
	case r.invalidated:
		return errStaffTunnelRegistrationInvalid
	case r.consumed:
		return errStaffTunnelRegistrationConsumed
	case expired:
		return errStaffTunnelRegistrationExpired
	case !expectedScope.valid() || expectedScope != r.scope:
		return errStaffTunnelScopeMismatch
	default:
		return nil
	}
}

func (r *staffTunnelRegistration) checkExpiredLocked(callerNow time.Time) bool {
	if r.expired {
		return true
	}
	liveNow := r.now()
	monoNow := r.mono()
	if _, ok := floorPositiveMillis(liveNow); !ok {
		r.expired = true
		return true
	}
	if monoNow < r.monoStart || monoNow < r.monoLast {
		r.expired = true
		return true
	}
	elapsed := monoNow - r.monoStart
	if elapsed < 0 {
		r.expired = true
		return true
	}
	delta := monoNow - r.highWaterMono
	if delta < 0 {
		r.expired = true
		return true
	}
	r.monoLast = monoNow

	effective := callerNow.Round(0)
	if liveWall := liveNow.Round(0); liveWall.After(effective) {
		effective = liveWall
	}
	if monoWall := r.anchorWall.Add(elapsed); monoWall.After(effective) {
		effective = monoWall
	}
	if projectedHighWater := r.highWater.Add(delta); projectedHighWater.After(effective) {
		effective = projectedHighWater
	}
	r.highWater = effective
	r.highWaterMono = monoNow

	if !effective.Before(r.registerBy) {
		r.expired = true
		return true
	}
	return false
}

func staffTunnelRegistrationSigningBytes(
	binding, nonce [sha256.Size]byte,
	registerByMs int64,
	hostX25519Pub, hostEd25519Pub [staffTunnelHostKeyBytes]byte,
) []byte {
	buf := make([]byte, 0, staffTunnelRegistrationFixedBytes)
	buf = append(buf, staffTunnelRegistrationDomain...)
	buf = append(buf, binding[:]...)
	buf = append(buf, nonce[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(registerByMs))
	buf = append(buf, hostX25519Pub[:]...)
	return append(buf, hostEd25519Pub[:]...)
}

func validStaffTunnelHostKeys(
	hostX25519Pub, hostEd25519Pub [staffTunnelHostKeyBytes]byte,
	authorityKey [ed25519.PublicKeySize]byte,
) bool {
	return hostX25519Pub != ([staffTunnelHostKeyBytes]byte{}) &&
		hostEd25519Pub != ([staffTunnelHostKeyBytes]byte{}) &&
		hostX25519Pub != hostEd25519Pub &&
		hostX25519Pub != authorityKey &&
		hostEd25519Pub != authorityKey
}

func staffTunnelRoleCode(role Role) (byte, bool) {
	switch role {
	case RoleAdmin:
		return staffTunnelRoleAdmin, true
	case RoleTech:
		return staffTunnelRoleTech, true
	default:
		return 0, false
	}
}

func decodeCanonicalSessionID(encoded string) ([sessionIDBytes]byte, bool) {
	var raw [sessionIDBytes]byte
	if len(encoded) != base64.RawURLEncoding.EncodedLen(sessionIDBytes) {
		return raw, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != sessionIDBytes {
		return raw, false
	}
	copy(raw[:], decoded)
	if raw == ([sessionIDBytes]byte{}) || base64.RawURLEncoding.EncodeToString(raw[:]) != encoded {
		return [sessionIDBytes]byte{}, false
	}
	return raw, true
}

func floorPositiveMillis(t time.Time) (int64, bool) {
	if t.IsZero() {
		return 0, false
	}
	sec := t.Unix()
	if sec < 0 || sec > (math.MaxInt64-999)/1000 {
		return 0, false
	}
	ms := sec*1000 + int64(t.Nanosecond()/int(time.Millisecond))
	if ms <= 0 {
		return 0, false
	}
	return ms, true
}

func validStaffTunnelOrigins(viewerOrigin, hostOrigin, hostSocketTarget string) bool {
	if !validStaffTunnelHostOrigin(hostOrigin) {
		return false
	}
	viewerAuth, viewerHost, viewerPort, viewerLoopback, ok := parseCanonicalAuthorityEndpoint(viewerOrigin, "https")
	if !ok || isInvalidReservedDomain(viewerHost) {
		return false
	}
	targetAuth, targetHost, targetPort, targetLoopback, ok := parseCanonicalAuthorityEndpoint(hostSocketTarget, "wss")
	if !ok || isInvalidReservedDomain(targetHost) {
		return false
	}
	if viewerAuth == targetAuth {
		return false
	}
	if viewerLoopback && targetLoopback && viewerPort == targetPort {
		return false
	}
	return true
}

func validStaffTunnelViewerOrigin(origin string) bool {
	_, host, _, _, ok := parseCanonicalAuthorityEndpoint(origin, "https")
	return ok && !isInvalidReservedDomain(host)
}

func validStaffTunnelHostOrigin(origin string) bool {
	return origin == staffTunnelHostOrigin
}

func validStaffTunnelHostSocketTarget(target string) bool {
	_, host, _, _, ok := parseCanonicalAuthorityEndpoint(target, "wss")
	return ok && !isInvalidReservedDomain(host)
}

func isInvalidReservedDomain(host string) bool {
	return host == "invalid" || strings.HasSuffix(host, ".invalid")
}

func parseCanonicalAuthorityEndpoint(raw, wantScheme string) (authority, host, effectivePort string, loopback, ok bool) {
	if len(raw) == 0 || len(raw) > maxStaffTunnelTargetBytes {
		return "", "", "", false, false
	}
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '?' || c == '#' || c == '@' || c == '\\' || c == '%' {
			return "", "", "", false, false
		}
	}
	scheme, rest, found := strings.Cut(raw, "://")
	if !found || scheme != wantScheme || rest == "" || strings.IndexByte(rest, '/') >= 0 {
		return "", "", "", false, false
	}
	u, err := url.Parse(raw)
	if err != nil ||
		u.Scheme != wantScheme ||
		u.Opaque != "" ||
		u.User != nil ||
		u.Path != "" ||
		u.RawPath != "" ||
		u.RawQuery != "" ||
		u.ForceQuery ||
		u.Fragment != "" ||
		u.Host != rest {
		return "", "", "", false, false
	}
	host, port, hasPort, ok := splitCanonicalHostPort(rest)
	if !ok || host == "" {
		return "", "", "", false, false
	}
	switch {
	case host == "localhost" || host == "127.0.0.1" || host == "[::1]":
		loopback = true
	case validCanonicalDNS(host) && !strings.HasSuffix(host, ".localhost"):
		loopback = false
	default:
		return "", "", "", false, false
	}
	if hasPort {
		if !validNonDefaultTLSOriginPort(port) {
			return "", "", "", false, false
		}
		effectivePort = port
	} else {
		effectivePort = "443"
	}
	return rest, host, effectivePort, loopback, true
}

func splitCanonicalHostPort(authority string) (host, port string, hasPort, ok bool) {
	if authority[0] == '[' {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx < 0 {
			return "", "", false, false
		}
		host = authority[:closeIdx+1]
		rem := authority[closeIdx+1:]
		if rem == "" {
			return host, "", false, true
		}
		if rem[0] != ':' || len(rem) == 1 {
			return "", "", false, false
		}
		return host, rem[1:], true, true
	}
	if strings.IndexByte(authority, '[') >= 0 || strings.IndexByte(authority, ']') >= 0 {
		return "", "", false, false
	}
	colon := strings.IndexByte(authority, ':')
	if colon < 0 {
		return authority, "", false, true
	}
	if colon == 0 || colon == len(authority)-1 || strings.IndexByte(authority[colon+1:], ':') >= 0 {
		return "", "", false, false
	}
	return authority[:colon], authority[colon+1:], true, true
}

func validNonDefaultTLSOriginPort(port string) bool {
	if len(port) == 0 || len(port) > 5 || port[0] == '0' {
		return false
	}
	var value int
	for i := range len(port) {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		value = value*10 + int(c-'0')
	}
	return value >= 1 && value <= 65535 && value != 443
}

func validCanonicalDNS(host string) bool {
	if len(host) == 0 || len(host) > 253 || host[0] == '.' || host[len(host)-1] == '.' {
		return false
	}
	if strings.IndexByte(host, '.') < 0 {
		return false
	}
	var lastLabel string
	rem := host
	for {
		label, next, more := strings.Cut(rem, ".")
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.HasPrefix(label, "xn--") {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
		lastLabel = label
		if !more {
			break
		}
		rem = next
	}
	return len(lastLabel) >= 2 && allLowerASCIIAlpha(lastLabel)
}

func allLowerASCIIAlpha(s string) bool {
	for i := range len(s) {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}
