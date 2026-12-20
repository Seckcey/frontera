package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	PurposeStaff = "staff"

	InitialJoinBudget    = 12 * time.Second
	MaxProgressAllowance = 8 * time.Second
	MaxHardLifetime      = 24 * time.Hour
	MaxLeaseTTL          = 3 * time.Second
	MaxLeaseTTLMs        = int64(MaxLeaseTTL / time.Millisecond)
	StopConfirmBudget    = 3 * time.Second

	TypeManifest  = "frontera-manifest-v2"
	TypeChallenge = "frontera-challenge-v2"
	TypeLease     = "frontera-lease-v2"
	TypeStop      = "frontera-stop-v2"
	TypeStopped   = "frontera-stopped-v2"
	TypeEnded     = "frontera-ended-v2"

	ReasonJoinTimeout     = "join_timeout"
	ReasonProgressTimeout = "progress_timeout"
	ReasonLeaseExpired    = "lease_expired"
	ReasonHardExpiry      = "hard_expiry"
	ReasonLaneDropped     = "lane_dropped"
	ReasonStopConfirmed   = "stop_confirmed"
	ReasonStopUnconfirmed = "stop_unconfirmed"
)

// Payload is what a session carries. It is chosen before the session begins, the signed manifest tells it to both ends, and
// nothing changes it afterwards.
type Payload string

const (
	PayloadNone      Payload = ""                    // Plain pictures. Such a session names no payload.
	PayloadConsoleV1 Payload = "frontera_console_v1" // Follows the Windows screen. Its records are FC01.
	PayloadConsoleV2 Payload = "frontera_console_v2" // The same with FC02 records, over a line that may fall silent for some seconds.
)

// Console says whether the session follows the Windows screen.
func (p Payload) Console() bool {
	return p == PayloadConsoleV1 || p == PayloadConsoleV2 || p == PayloadConsoleV3
}

// Valid says whether this relay knows the payload.
func (p Payload) Valid() bool { return p == PayloadNone || p.Console() }

// payloadLimits are the limits that depend on the payload. Stop and everything after it have the same ones for every session.
type payloadLimits struct {
	lease, progress, write time.Duration // The longest signed lease, the time between two words of the browser, and one ordinary write.
	queuedFrames           int           // Media frames that may wait for one end. The limits on their bytes are the same for all.
	burstFrames            float64       // Media frames that may arrive from one end at once.
}

func (p Payload) limits() payloadLimits {
	if p == PayloadConsoleV2 || p == PayloadConsoleV3 {
		// A line can be silent for six seconds, and then everything arrives at once. Until a viewer notices, it may send up to 24
		// events and 120 more a second, and the leases go on. That is about 250 small frames in ten seconds.
		return payloadLimits{lease: 10 * time.Second, progress: 15 * time.Second, write: 12 * time.Second, queuedFrames: 512, burstFrames: 512}
	}
	return payloadLimits{lease: MaxLeaseTTL, progress: MaxProgressAllowance, write: writeTimeout, queuedFrames: mediaQueueDepth, burstFrames: mediaBurstFrames}
}

// Role identifies one of the two distinct endpoints in a screen-sharing session.
type Role string

const (
	RoleViewer Role = "viewer"
	RoleHost   Role = "host"
)

// Lane identifies one of the two WSS transport lanes per endpoint role.
type Lane string

const (
	LaneControl Lane = "control"
	LaneMedia   Lane = "media"
)

// State represents the explicit lifecycle state of a Session.
type State string

const (
	StateJoining  State = "joining"
	StateActive   State = "active"
	StateStopping State = "stopping"
	StateStopped  State = "stopped"
	StateExpired  State = "expired"
)

var (
	ErrInvalidAuthority   = errors.New("tunnel: invalid authority")
	ErrInvalidTime        = errors.New("tunnel: invalid timestamp")
	ErrInvalidScope       = errors.New("tunnel: invalid session scope")
	ErrInvalidOrigin      = errors.New("tunnel: invalid audience origin")
	ErrInvalidRole        = errors.New("tunnel: invalid role")
	ErrInvalidLane        = errors.New("tunnel: invalid lane")
	ErrInvalidKey         = errors.New("tunnel: invalid public key")
	ErrAlreadyRegistered  = errors.New("tunnel: role already registered")
	ErrInvalidTicket      = errors.New("tunnel: invalid or spent ticket")
	ErrManifestNotReady   = errors.New("tunnel: manifest not issued yet")
	ErrSessionNotActive   = errors.New("tunnel: session is not active")
	ErrSessionNotStopping = errors.New("tunnel: session is not stopping")
	ErrSessionEnded       = errors.New("tunnel: session has ended")
	ErrMalformedEnvelope  = errors.New("tunnel: malformed signed envelope")
	ErrInvalidSignature   = errors.New("tunnel: signature verification failed")
	ErrMalformedPayload   = errors.New("tunnel: malformed message payload")
	ErrInvalidChallenge   = errors.New("tunnel: invalid or stale challenge")
)

// Signed wraps raw base64url-encoded JSON body bytes and the Ed25519 signature
// over those exact JSON bytes so verifiers can authenticate before JSON parsing.
type Signed struct {
	Body      string `json:"body"`
	Signature string `json:"signature"`
}

// Manifest is the immutable authority-signed session manifest frozen once both
// viewer and host endpoints have registered.
type Manifest struct {
	Type         string  `json:"type"`
	SID          string  `json:"sid"`
	Binding      string  `json:"binding"`
	Purpose      string  `json:"purpose"`
	ViewerOrigin string  `json:"viewerOrigin"`
	HostOrigin   string  `json:"hostOrigin"`
	ViewerKX     string  `json:"viewerKx"`
	HostKX       string  `json:"hostKx"`
	ViewerSign   string  `json:"viewerSign"`
	HostSign     string  `json:"hostSign"`
	HardExpiryMs int64   `json:"hardExpiryMs"`
	DirectPair   string  `json:"directPair,omitempty"`
	Payload      Payload `json:"payload,omitempty"` // Only of a session that does not carry plain pictures.
}

// LeaseChallenge is the client-signed control-lane lease request body.
type LeaseChallenge struct {
	Type   string `json:"type"`
	Digest string `json:"digest"`
	Role   Role   `json:"role"`
	Seq    uint64 `json:"seq"`
	Nonce  string `json:"nonce"`
}

// Lease is the authority-signed short lease granted in response to a valid challenge.
type Lease struct {
	Type      string `json:"type"`
	Digest    string `json:"digest"`
	Role      Role   `json:"role"`
	Seq       uint64 `json:"seq"`
	Nonce     string `json:"nonce"`
	TTLMs     int64  `json:"ttlMs"`
	ExpiresMs int64  `json:"expiresMs"`
}

// StopNotice is the authority-signed stop command carrying the random 32-byte
// host stop challenge.
type StopNotice struct {
	Type       string `json:"type"`
	Digest     string `json:"digest"`
	Challenge  string `json:"challenge"`
	DeadlineMs int64  `json:"deadlineMs"`
}

// StopConfirmation is the host-signed stop receipt sent after host cleanup.
type StopConfirmation struct {
	Type      string `json:"type"`
	Digest    string `json:"digest"`
	Challenge string `json:"challenge"`
}

// EndedNotice is the authority-signed terminal notification matching the session
// manifest digest.
type EndedNotice struct {
	Type      string `json:"type"`
	Digest    string `json:"digest"`
	Reason    string `json:"reason"`
	Confirmed bool   `json:"confirmed"`
	EndedMs   int64  `json:"endedMs"`
}

// SessionConfig defines the immutable scope required to open a new Session.
// If SessionID is all-zero, a cryptographically random 16-byte ID is generated.
// If GrantExpiry is non-zero, the session is grant-managed and bounded by a
// renewable broker-supplied device grant deadline conservatively floored to Unix
// milliseconds (never rounded up, strictly future, and at most HardExpiry); a zero
// GrantExpiry leaves the session standalone and bounded by HardExpiry.
type SessionConfig struct {
	SessionID    [16]byte
	Binding      [32]byte
	Purpose      string
	DirectPair   string
	Payload      Payload
	ViewerOrigin string
	HostOrigin   string
	HardExpiry   time.Time
	GrantExpiry  time.Time
}

// Tickets holds the single-use raw base64url WSS admission tickets for a role.
type Tickets struct {
	Control string
	Media   string
}

// Status reports a consistent snapshot of session readiness and forwarding policy.
type Status struct {
	State              State
	Reason             string
	ManifestIssued     bool
	ViewerRegistered   bool
	HostRegistered     bool
	ViewerControlReady bool
	ViewerMediaReady   bool
	HostControlReady   bool
	HostMediaReady     bool
	ViewerLeaseLive    bool
	HostLeaseLive      bool
	ViewerLeaseExpires time.Time
	HostLeaseExpires   time.Time
	ForwardingAllowed  bool
	StopConfirmed      bool
}

// clockSource is an unexported hook allowing deterministic synthetic wall and
// monotonic clocks in tests while production uses Go's time.Now() + time.Since.
type clockSource interface {
	Now() (wall time.Time, mono time.Duration)
}

// Authority holds an unexported Ed25519 signing keypair and creates scoped sessions.
type Authority struct {
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	clock clockSource
}

// NewAuthority creates an Authority with a freshly generated Ed25519 keypair.
func NewAuthority() (*Authority, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Authority{
		pub:  bytes.Clone(pub),
		priv: bytes.Clone(priv),
	}, nil
}

// PublicKey returns a defensive copy of the authority's Ed25519 public key.
func (a *Authority) PublicKey() ed25519.PublicKey {
	if a == nil {
		return nil
	}
	return bytes.Clone(a.pub)
}

// String redacts internal key material.
func (a *Authority) String() string {
	return "tunnel.Authority{REDACTED}"
}

// GoString redacts internal key material.
func (a *Authority) GoString() string {
	return "tunnel.Authority{REDACTED}"
}

func (a *Authority) signJSON(payload any) (Signed, []byte, []byte, error) {
	return signJSON(a.priv, payload)
}

func (a *Authority) sampleClock() (wall time.Time, baseMono time.Time, synthMono time.Duration) {
	if a.clock != nil {
		w, m := a.clock.Now()
		return w, time.Time{}, m
	}
	cur := time.Now()
	return cur, cur, 0
}

type laneSlot struct {
	ticketValid bool
	admitted    bool
	digest      [32]byte
}

type roleState struct {
	registered      bool
	kx              [32]byte
	sign            [32]byte
	control         laneSlot
	media           laneSlot
	hasPendingNonce bool
	pendingNonce    [32]byte
	lastSeq         uint64
	hasLease        bool
	leaseExpiry     time.Time
}

// Session manages immutable endpoint registration, WSS ticket admission,
// authority-signed manifests, broker progress bounds, short leases, and stop confirmation.
type Session struct {
	auth          *Authority
	clock         clockSource
	baseMono      time.Time
	baseSynthMono time.Duration
	id            [16]byte
	idB64         string
	binding       [32]byte
	bindingB64    string
	directPair    string
	payload       Payload
	limits        payloadLimits
	viewerOrigin  string
	hostOrigin    string
	createdAt     time.Time
	hardExpiry    time.Time
	joinDeadline  time.Time
	hasGrantBound bool
	resCh         chan bool

	mu                sync.Mutex
	anchorWall        time.Time
	anchorMono        time.Duration
	maxNow            time.Time
	grantExpiry       time.Time
	state             State
	reason            string
	viewer            roleState
	host              roleState
	manifestIssued    bool
	manifestSigned    Signed
	manifestWire      []byte
	manifestDigest    [32]byte
	manifestDigestB64 string
	progressDeadline  time.Time
	stopDeadline      time.Time
	stopChallenge     [32]byte
	hasStopChallenge  bool
	stopConfirmed     bool
	stopNoticeWire    []byte
	endedNoticeWire   []byte
	direct            directSession
	resolved          bool
}

// NewSession validates the fixed scope and constructs a new Session in StateJoining.
func (a *Authority) NewSession(cfg SessionConfig, now time.Time) (*Session, error) {
	if a == nil || len(a.priv) != ed25519.PrivateKeySize || len(a.pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidAuthority
	}
	if err := validateEd25519PublicKey(a.pub); err != nil || !bytes.Equal(a.priv[32:], a.pub) {
		return nil, ErrInvalidAuthority
	}
	if !isValidEpochTime(now) {
		return nil, ErrInvalidTime
	}
	clockWallRaw, baseMono, baseSynthMono := a.sampleClock()
	if !isValidEpochTime(clockWallRaw) {
		return nil, ErrInvalidTime
	}
	callerWall := stripMonoUTC(now)
	trustedWall := stripMonoUTC(clockWallRaw)
	effCreate := maxTime(callerWall, trustedWall)

	if !isValidEpochTime(cfg.HardExpiry) {
		return nil, ErrInvalidScope
	}
	hardExpiry := stripMonoUTC(cfg.HardExpiry)
	if !hardExpiry.After(effCreate) || hardExpiry.Sub(callerWall) > MaxHardLifetime || hardExpiry.Sub(effCreate) > MaxHardLifetime {
		return nil, ErrInvalidScope
	}
	if hardExpiry.UnixMilli() <= effCreate.UnixMilli() {
		return nil, ErrInvalidScope
	}
	var (
		hasGrantBound bool
		grantExpiry   time.Time
	)
	if !cfg.GrantExpiry.IsZero() {
		var err error
		grantExpiry, err = validateGrantDeadline(cfg.GrantExpiry, effCreate, hardExpiry)
		if err != nil {
			return nil, err
		}
		hasGrantBound = true
	}
	if isZero(cfg.Binding[:]) {
		return nil, ErrInvalidScope
	}
	if cfg.DirectPair != "" {
		pin, err := hex.DecodeString(cfg.DirectPair)
		if cfg.Payload != PayloadConsoleV3 || err != nil || len(pin) != 32 || !directNonzero(pin) || hex.EncodeToString(pin) != cfg.DirectPair {
			return nil, ErrMalformedPayload
		}
	}
	if cfg.Purpose != PurposeStaff || !cfg.Payload.Valid() {
		return nil, ErrInvalidScope
	}
	viewerOrigin, err := parseHTTPSOrigin(cfg.ViewerOrigin)
	if err != nil {
		return nil, err
	}
	hostOrigin, err := parseHTTPSOrigin(cfg.HostOrigin)
	if err != nil {
		return nil, err
	}
	if viewerOrigin == hostOrigin {
		return nil, ErrInvalidOrigin
	}

	sid := cfg.SessionID
	if isZero(sid[:]) {
		for isZero(sid[:]) {
			if _, err := rand.Read(sid[:]); err != nil {
				return nil, err
			}
		}
	}

	joinDeadline := minTime(effCreate.Add(InitialJoinBudget), hardExpiry)

	var direct directSession
	if cfg.Payload == PayloadConsoleV3 {
		// An expiry can occur without a Stop request. Give even that negative
		// verdict a fresh scope without doing random I/O under the session lock.
		if _, err := rand.Read(direct.failure[:]); err != nil || !directNonzero(direct.failure[:]) {
			return nil, ErrInvalidScope
		}
		direct.wall = stripMonoUTC(clockWallRaw)
	}
	return &Session{
		direct:        direct,
		auth:          a,
		clock:         a.clock,
		baseMono:      baseMono,
		baseSynthMono: baseSynthMono,
		id:            sid,
		idB64:         encodeB64URL(sid[:]),
		binding:       cfg.Binding,
		bindingB64:    encodeB64URL(cfg.Binding[:]),
		directPair:    cfg.DirectPair,
		payload:       cfg.Payload,
		limits:        cfg.Payload.limits(),
		viewerOrigin:  viewerOrigin,
		hostOrigin:    hostOrigin,
		createdAt:     callerWall,
		hardExpiry:    hardExpiry,
		joinDeadline:  joinDeadline,
		hasGrantBound: hasGrantBound,
		resCh:         make(chan bool, 1),
		anchorWall:    effCreate,
		anchorMono:    0,
		maxNow:        effCreate,
		grantExpiry:   grantExpiry,
		state:         StateJoining,
	}, nil
}

// String redacts internal secrets.
func (s *Session) String() string {
	return "tunnel.Session{" + s.idB64 + "}"
}

// GoString redacts internal secrets.
func (s *Session) GoString() string {
	return "tunnel.Session{" + s.idB64 + "}"
}

// ID returns the 16-byte session identifier.
func (s *Session) ID() [16]byte {
	return s.id
}

// IDString returns the raw base64url representation of the 16-byte session ID.
func (s *Session) IDString() string {
	return s.idB64
}

// Binding returns the 32-byte authorization binding digest.
func (s *Session) Binding() [32]byte {
	return s.binding
}

// ViewerOrigin returns the canonical validated HTTPS viewer origin.
func (s *Session) ViewerOrigin() string {
	return s.viewerOrigin
}

// HostOrigin returns the canonical validated HTTPS host origin.
func (s *Session) HostOrigin() string {
	return s.hostOrigin
}

// HardExpiry returns the immutable hard-expiry timestamp of the session.
func (s *Session) HardExpiry() time.Time {
	return s.hardExpiry
}

// AuthorityPublicKey returns a defensive copy of the signing authority's Ed25519 public key.
func (s *Session) AuthorityPublicKey() ed25519.PublicKey {
	return s.auth.PublicKey()
}

// Result returns the single-value boolean outcome channel (true iff host stop was
// confirmed in time; false on any unconfirmed stop or timeout/expiry).
func (s *Session) Result() <-chan bool {
	return s.resCh
}

// Register immutably records a role's ephemeral X25519 KX and Ed25519 signing
// public keys once and returns single-use control and media WSS tickets.
func (s *Session) Register(role Role, kxPub, signPub []byte, now time.Time) (Tickets, error) {
	callerWall, ok := validateCallerTime(now, s.createdAt)
	if !ok {
		s.mu.Lock()
		s.advanceLocked(s.observeTrustedLocked())
		s.mu.Unlock()
		return Tickets{}, ErrInvalidTime
	}
	if role != RoleViewer && role != RoleHost {
		return Tickets{}, ErrInvalidRole
	}
	if err := validateX25519PublicKey(kxPub); err != nil {
		return Tickets{}, ErrInvalidKey
	}
	if err := validateEd25519PublicKey(signPub); err != nil {
		return Tickets{}, ErrInvalidKey
	}
	if bytes.Equal(kxPub, signPub) {
		return Tickets{}, ErrInvalidKey
	}
	if bytes.Equal(kxPub, s.auth.pub) || bytes.Equal(signPub, s.auth.pub) {
		return Tickets{}, ErrInvalidKey
	}

	var kxCopy, signCopy [32]byte
	copy(kxCopy[:], kxPub)
	copy(signCopy[:], signPub)

	// Draw ticket randomness before acquiring s.mu so no I/O occurs under lock.
	var rawControl, rawMedia [32]byte
	defer func() {
		clear(rawControl[:])
		clear(rawMedia[:])
	}()
	if _, err := rand.Read(rawControl[:]); err != nil {
		return Tickets{}, err
	}
	for {
		if _, err := rand.Read(rawMedia[:]); err != nil {
			return Tickets{}, err
		}
		if !bytes.Equal(rawControl[:], rawMedia[:]) {
			break
		}
	}

	controlTicket := encodeB64URL(rawControl[:])
	mediaTicket := encodeB64URL(rawMedia[:])
	controlDigest := computeTicketDigest(s.id, role, LaneControl, rawControl[:])
	mediaDigest := computeTicketDigest(s.id, role, LaneMedia, rawMedia[:])

	s.mu.Lock()
	defer s.mu.Unlock()

	effNow := s.observeTimeLocked(callerWall)
	s.advanceLocked(effNow)

	if s.state != StateJoining {
		if s.state == StateStopped || s.state == StateExpired || s.state == StateStopping {
			return Tickets{}, ErrSessionEnded
		}
		return Tickets{}, ErrAlreadyRegistered
	}

	target, other := s.rolePairLocked(role)
	if target.registered {
		return Tickets{}, ErrAlreadyRegistered
	}
	if other.registered {
		if bytes.Equal(kxCopy[:], other.kx[:]) ||
			bytes.Equal(signCopy[:], other.sign[:]) ||
			bytes.Equal(kxCopy[:], other.sign[:]) ||
			bytes.Equal(signCopy[:], other.kx[:]) {
			return Tickets{}, ErrInvalidKey
		}
	}

	target.registered = true
	target.kx = kxCopy
	target.sign = signCopy
	target.control = laneSlot{
		ticketValid: true,
		digest:      controlDigest,
	}
	target.media = laneSlot{
		ticketValid: true,
		digest:      mediaDigest,
	}

	if s.viewer.registered && s.host.registered && !s.manifestIssued {
		if err := s.issueManifestLocked(effNow); err != nil {
			return Tickets{}, err
		}
	}

	return Tickets{
		Control: controlTicket,
		Media:   mediaTicket,
	}, nil
}

func (s *Session) issueManifestLocked(now time.Time) error {
	m := Manifest{
		Type:         TypeManifest,
		SID:          s.idB64,
		Binding:      s.bindingB64,
		Purpose:      PurposeStaff,
		ViewerOrigin: s.viewerOrigin,
		HostOrigin:   s.hostOrigin,
		ViewerKX:     encodeB64URL(s.viewer.kx[:]),
		HostKX:       encodeB64URL(s.host.kx[:]),
		ViewerSign:   encodeB64URL(s.viewer.sign[:]),
		HostSign:     encodeB64URL(s.host.sign[:]),
		HardExpiryMs: s.hardExpiry.UnixMilli(),
		DirectPair:   s.directPair,
		Payload:      s.payload,
	}
	signed, bodyBytes, wireBytes, err := s.auth.signJSON(m)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(bodyBytes)
	s.manifestIssued = true
	s.manifestSigned = signed
	s.manifestWire = wireBytes
	s.manifestDigest = digest
	s.manifestDigestB64 = encodeB64URL(digest[:])
	s.progressDeadline = minTime(now.Add(s.limits.progress), s.hardExpiry)
	return nil
}

// SignedManifest returns the immutable Ed25519-signed manifest once both roles have registered.
func (s *Session) SignedManifest() (Signed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.manifestIssued {
		return Signed{}, ErrManifestNotReady
	}
	return s.manifestSigned, nil
}

// SignedManifestBytes returns a defensive copy of the marshaled Signed manifest JSON.
func (s *Session) SignedManifestBytes() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.manifestIssued {
		return nil, ErrManifestNotReady
	}
	return bytes.Clone(s.manifestWire), nil
}

// ManifestDigest returns a defensive copy of the 32-byte SHA-256 digest of the
// exact marshaled Manifest body bytes.
func (s *Session) ManifestDigest() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.manifestIssued {
		return nil, ErrManifestNotReady
	}
	return bytes.Clone(s.manifestDigest[:]), nil
}

// ManifestDigestString returns the raw base64url encoding of the 32-byte manifest digest.
func (s *Session) ManifestDigestString() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.manifestIssued {
		return "", ErrManifestNotReady
	}
	return s.manifestDigestB64, nil
}

// Admit redeems a single-use WSS ticket for an exact role and lane. A role may
// admit its lanes while waiting for the other role to register or connect.
func (s *Session) Admit(role Role, lane Lane, ticket string, now time.Time) error {
	callerWall, ok := validateCallerTime(now, s.createdAt)
	if !ok {
		s.mu.Lock()
		s.advanceLocked(s.observeTrustedLocked())
		s.mu.Unlock()
		return ErrInvalidTime
	}
	if role != RoleViewer && role != RoleHost {
		return ErrInvalidRole
	}
	if lane != LaneControl && lane != LaneMedia {
		return ErrInvalidLane
	}
	rawTicket, err := decodeB64URLFixed(ticket, 32)
	if err != nil {
		return ErrInvalidTicket
	}
	defer clear(rawTicket)
	candidate := computeTicketDigest(s.id, role, lane, rawTicket)

	s.mu.Lock()
	defer s.mu.Unlock()

	effNow := s.observeTimeLocked(callerWall)
	s.advanceLocked(effNow)

	if s.state != StateJoining {
		if s.state == StateStopping || s.state == StateStopped || s.state == StateExpired {
			return ErrSessionEnded
		}
		return ErrInvalidTicket
	}

	rs, _ := s.rolePairLocked(role)
	slot := rs.laneSlot(lane)

	match := subtle.ConstantTimeCompare(candidate[:], slot.digest[:]) == 1
	if !rs.registered || !slot.ticketValid || slot.admitted || !match {
		return ErrInvalidTicket
	}

	slot.ticketValid = false
	clear(slot.digest[:])
	slot.admitted = true

	if s.viewer.registered && s.host.registered && s.allLanesAdmittedLocked() {
		s.state = StateActive
	}
	return nil
}

// Disconnect records the closure of an admitted WSS lane with no automatic reentry.
// On an active session, forwarding is disabled synchronously and the session enters
// the same bounded signed Stop receipt window if host control remains admitted, or
// finishes unconfirmed immediately if host control is lost.
func (s *Session) Disconnect(role Role, lane Lane, now time.Time) {
	if (role != RoleViewer && role != RoleHost) || (lane != LaneControl && lane != LaneMedia) {
		return
	}
	callerWall, ok := validateCallerTime(now, s.createdAt)

	var (
		challenge    [32]byte
		challengePtr *[32]byte
	)
	defer clear(challenge[:])
	if !(role == RoleHost && lane == LaneControl) {
		if _, err := rand.Read(challenge[:]); err == nil {
			challengePtr = &challenge
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var effNow time.Time
	if ok {
		effNow = s.observeTimeLocked(callerWall)
	} else {
		effNow = s.observeTrustedLocked()
	}
	s.advanceLocked(effNow)

	rs, _ := s.rolePairLocked(role)
	slot := rs.laneSlot(lane)
	if !slot.admitted {
		return
	}
	slot.admitted = false

	switch s.state {
	case StateJoining:
		s.expireLocked(ReasonLaneDropped, effNow)
	case StateActive:
		if s.payload == PayloadConsoleV3 {
			s.direct.unclean = true // a mandatory lane failed before revocation
		}
		if err := s.stopLocked(challengePtr, effNow); err != nil {
			s.finishUnconfirmedStopLocked(effNow)
		}
	case StateStopping:
		if (role == RoleHost || s.payload == PayloadConsoleV3) && lane == LaneControl {
			s.finishUnconfirmedStopLocked(effNow)
		}
	}
}

// RefreshProgress is the trusted broker method that refreshes the staff progress
// allowance of this payload once both endpoints are registered. It never revives a
// lapsed session and never extends the initial join or hard-expiry budgets.
func (s *Session) RefreshProgress(now time.Time) error {
	callerWall, ok := validateCallerTime(now, s.createdAt)
	if !ok {
		s.mu.Lock()
		s.advanceLocked(s.observeTrustedLocked())
		s.mu.Unlock()
		return ErrInvalidTime
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	effNow := s.observeTimeLocked(callerWall)
	s.advanceLocked(effNow)

	if s.state != StateJoining && s.state != StateActive {
		return ErrSessionEnded
	}
	if s.manifestIssued {
		next := minTime(effNow.Add(s.limits.progress), s.hardExpiry)
		if next.After(s.progressDeadline) {
			s.progressDeadline = next
		}
	}
	return nil
}

// ExtendGrant is the trusted broker method that advances a grant-managed session's
// device-grant deadline after enrolled device renewal. Deadlines are conservatively
// floored to Unix milliseconds (never rounded up), must be nondecreasing, strictly
// in the future against trusted and caller time, and at most HardExpiry. Session
// deadlines are advanced under lock before any extension attempt, standalone
// sessions always refuse, ended or stopping sessions are never revived, and
// HardExpiry, signed manifests, join, progress, and existing leases are unchanged.
func (s *Session) ExtendGrant(deadline, now time.Time) error {
	callerWall, ok := validateCallerTime(now, s.createdAt)
	if !ok {
		s.mu.Lock()
		s.advanceLocked(s.observeTrustedLocked())
		s.mu.Unlock()
		return ErrInvalidTime
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	effNow := s.observeTimeLocked(callerWall)
	s.advanceLocked(effNow)

	if !s.hasGrantBound {
		return ErrInvalidScope
	}
	if s.state != StateJoining && s.state != StateActive {
		return ErrSessionEnded
	}

	floored, err := validateGrantDeadline(deadline, effNow, s.hardExpiry)
	if err != nil {
		return err
	}
	if floored.Before(s.grantExpiry) {
		return ErrInvalidScope
	}
	s.grantExpiry = floored
	return nil
}

// validateGrantDeadline checks epoch validity, enforces raw <= hardExpiry, floors
// conservatively to Unix milliseconds without rounding up, and requires the floored
// deadline to remain strictly after effNow.
func validateGrantDeadline(raw, effNow, hardExpiry time.Time) (time.Time, error) {
	if !isValidEpochTime(raw) {
		return time.Time{}, ErrInvalidScope
	}
	d := stripMonoUTC(raw)
	if d.After(hardExpiry) {
		return time.Time{}, ErrInvalidScope
	}
	floored := time.UnixMilli(d.UnixMilli()).UTC()
	if !floored.After(effNow) {
		return time.Time{}, ErrInvalidScope
	}
	return floored, nil
}

// IssueChallenge generates a fresh single-use 32-byte random control-lane nonce
// for the given role on an active, unexpired session, superseding any prior nonce
// for that role.
func (s *Session) IssueChallenge(role Role, now time.Time) (string, error) {
	callerWall, ok := validateCallerTime(now, s.createdAt)
	if !ok {
		s.mu.Lock()
		s.advanceLocked(s.observeTrustedLocked())
		s.mu.Unlock()
		return "", ErrInvalidTime
	}
	if role != RoleViewer && role != RoleHost {
		return "", ErrInvalidRole
	}

	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	effNow := s.observeTimeLocked(callerWall)
	s.advanceLocked(effNow)

	if s.state == StateStopping || s.state == StateStopped || s.state == StateExpired {
		clear(nonce[:])
		return "", ErrSessionEnded
	}
	if s.state != StateActive {
		clear(nonce[:])
		return "", ErrSessionNotActive
	}

	rs, _ := s.rolePairLocked(role)
	rs.pendingNonce = nonce
	rs.hasPendingNonce = true
	return encodeB64URL(nonce[:]), nil
}

// IssueLease authenticates a role-signed frontera-challenge-v2 envelope on an
// active, unexpired session and returns an authority-signed frontera-lease-v2
// JSON envelope bounded by the longest lease of this payload, broker progress,
// optional device grant, and hard expiry. It counts from now on, so a reply that
// arrives late has used up that much of it.
func (s *Session) IssueLease(role Role, signedChallenge []byte, now time.Time) ([]byte, error) {
	callerWall, ok := validateCallerTime(now, s.createdAt)
	if !ok {
		s.mu.Lock()
		s.advanceLocked(s.observeTrustedLocked())
		s.mu.Unlock()
		return nil, ErrInvalidTime
	}
	if role != RoleViewer && role != RoleHost {
		return nil, ErrInvalidRole
	}

	bodyBytes, sigBytes, err := parseSignedEnvelope(signedChallenge)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	effNow := s.observeTimeLocked(callerWall)
	s.advanceLocked(effNow)

	if s.state == StateStopping || s.state == StateStopped || s.state == StateExpired {
		return nil, ErrSessionEnded
	}
	if s.state != StateActive {
		return nil, ErrSessionNotActive
	}

	rs, _ := s.rolePairLocked(role)
	if !ed25519.Verify(rs.sign[:], bodyBytes, sigBytes) {
		return nil, ErrInvalidSignature
	}

	ch, rawDigest, rawNonce, err := parseLeaseChallengeStrict(bodyBytes)
	if err != nil {
		return nil, err
	}
	if ch.Role != role {
		return nil, ErrInvalidRole
	}
	if subtle.ConstantTimeCompare(rawDigest, s.manifestDigest[:]) != 1 {
		return nil, ErrInvalidChallenge
	}
	if !rs.hasPendingNonce || subtle.ConstantTimeCompare(rawNonce, rs.pendingNonce[:]) != 1 {
		return nil, ErrInvalidChallenge
	}
	if ch.Seq == 0 || ch.Seq <= rs.lastSeq {
		return nil, ErrInvalidChallenge
	}

	bound := minTime(effNow.Add(s.limits.lease), minTime(s.progressDeadline, s.hardExpiry))
	if s.hasGrantBound {
		bound = minTime(bound, s.grantExpiry)
	}
	expiresMs := bound.UnixMilli()
	leaseExpiry := time.UnixMilli(expiresMs).UTC()
	remaining := leaseExpiry.Sub(effNow)
	if remaining < time.Millisecond {
		s.expireLocked(s.nearestBoundReasonLocked(), effNow)
		return nil, ErrSessionEnded
	}
	ttlMs := int64(remaining / time.Millisecond)

	rs.hasPendingNonce = false
	clear(rs.pendingNonce[:])
	rs.lastSeq = ch.Seq
	rs.hasLease = true
	rs.leaseExpiry = leaseExpiry
	if s.payload == PayloadConsoleV3 && s.viewer.lastSeq > s.direct.viewerSeq && s.host.lastSeq > s.direct.hostSeq {
		s.direct.viewerSeq, s.direct.hostSeq = s.viewer.lastSeq, s.host.lastSeq
		s.direct.grant = minTime(s.viewer.leaseExpiry, s.host.leaseExpiry)
	}

	lease := Lease{
		Type:      TypeLease,
		Digest:    s.manifestDigestB64,
		Role:      role,
		Seq:       ch.Seq,
		Nonce:     ch.Nonce,
		TTLMs:     ttlMs,
		ExpiresMs: expiresMs,
	}
	_, _, wireBytes, err := s.auth.signJSON(lease)
	if err != nil {
		return nil, err
	}
	return wireBytes, nil
}

// Status evaluates deadlines against trusted time and returns the session status
// snapshot. Invalid caller timestamps never authorize live leases or forwarding.
func (s *Session) Status(now time.Time) Status {
	callerWall, ok := validateCallerTime(now, s.createdAt)

	s.mu.Lock()
	defer s.mu.Unlock()

	var effNow time.Time
	if ok {
		effNow = s.observeTimeLocked(callerWall)
	} else {
		effNow = s.observeTrustedLocked()
	}
	s.advanceLocked(effNow)

	viewerLive := ok && s.state == StateActive && s.viewer.hasLease && effNow.Before(s.viewer.leaseExpiry)
	hostLive := ok && s.state == StateActive && s.host.hasLease && effNow.Before(s.host.leaseExpiry)

	var vExp, hExp time.Time
	if s.viewer.hasLease {
		vExp = s.viewer.leaseExpiry
	}
	if s.host.hasLease {
		hExp = s.host.leaseExpiry
	}

	return Status{
		State:              s.state,
		Reason:             s.reason,
		ManifestIssued:     s.manifestIssued,
		ViewerRegistered:   s.viewer.registered,
		HostRegistered:     s.host.registered,
		ViewerControlReady: s.viewer.control.admitted,
		ViewerMediaReady:   s.viewer.media.admitted,
		HostControlReady:   s.host.control.admitted,
		HostMediaReady:     s.host.media.admitted,
		ViewerLeaseLive:    viewerLive,
		HostLeaseLive:      hostLive,
		ViewerLeaseExpires: vExp,
		HostLeaseExpires:   hExp,
		ForwardingAllowed:  ok && s.state == StateActive && s.allLanesAdmittedLocked() && viewerLive && hostLive,
		StopConfirmed:      s.stopConfirmed,
	}
}

// CanForward reports whether encrypted media forwarding is permitted at now.
func (s *Session) CanForward(now time.Time) bool {
	return s.Status(now).ForwardingAllowed
}

// Stop is idempotent, immediately prevents forwarding, revokes any unused tickets,
// and leaves at most 3s (bounded by hard expiry) for a host-signed stop confirmation
// when a manifest and admitted host control lane exist. It returns a defensive copy
// of the current authority-signed stop or ended notification if a manifest exists.
func (s *Session) Stop(now time.Time) ([]byte, error) {
	callerWall, ok := validateCallerTime(now, s.createdAt)

	// Draw randomness before locking so no I/O happens while holding s.mu.
	var (
		challenge    [32]byte
		challengePtr *[32]byte
	)
	defer clear(challenge[:])
	if _, err := rand.Read(challenge[:]); err == nil {
		challengePtr = &challenge
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var effNow time.Time
	if ok {
		effNow = s.observeTimeLocked(callerWall)
	} else {
		effNow = s.observeTrustedLocked()
	}
	s.advanceLocked(effNow)

	switch s.state {
	case StateStopping:
		return bytes.Clone(s.stopNoticeWire), nil
	case StateStopped, StateExpired:
		return bytes.Clone(s.endedNoticeWire), nil
	}

	if err := s.stopLocked(challengePtr, effNow); err != nil {
		s.finishUnconfirmedStopLocked(effNow)
		return nil, err
	}
	if s.state == StateStopping {
		return bytes.Clone(s.stopNoticeWire), nil
	}
	return bytes.Clone(s.endedNoticeWire), nil
}

func (s *Session) stopLocked(challenge *[32]byte, effNow time.Time) error {
	if s.state == StateStopping || s.state == StateStopped || s.state == StateExpired {
		return nil
	}

	s.revokeUnusedLocked()

	if !s.manifestIssued || !s.host.control.admitted || challenge == nil || (s.payload == PayloadConsoleV3 && !s.viewer.control.admitted) {
		s.finishUnconfirmedStopLocked(effNow)
		return nil
	}

	rawDeadline := minTime(effNow.Add(StopConfirmBudget), s.hardExpiry)
	deadlineMs := rawDeadline.UnixMilli()
	stopDeadline := time.UnixMilli(deadlineMs).UTC()
	if !stopDeadline.After(effNow) {
		s.finishUnconfirmedStopLocked(effNow)
		return nil
	}

	notice := StopNotice{
		Type:       TypeStop,
		Digest:     s.manifestDigestB64,
		Challenge:  encodeB64URL(challenge[:]),
		DeadlineMs: deadlineMs,
	}
	var wireBytes []byte
	var err error
	if s.payload == PayloadConsoleV3 {
		s.direct.start = effNow
		s.direct.startWall = s.direct.wall
		s.direct.startMono = s.anchorMono
		wireBytes, err = s.auth.signDirect(DirectRecord{Op: DirectStop, Role: DirectAuthority,
			Digest: s.manifestDigest[:], Challenge: challenge[:], Started: uint64(effNow.UnixMilli()), Deadline: uint64(deadlineMs)})
	} else {
		_, _, wireBytes, err = s.auth.signJSON(notice)
	}
	if err != nil {
		return err
	}

	s.state = StateStopping
	s.stopDeadline = stopDeadline
	s.stopChallenge = *challenge
	s.hasStopChallenge = true
	s.stopNoticeWire = wireBytes
	return nil
}

// ConfirmStop verifies a host-only signed frontera-stopped-v2 confirmation within
// the 3s stop budget, finalizes the session as confirmed, resolves Result() with
// true, and returns a defensive copy of the authority-signed ended notification.
func (s *Session) ConfirmStop(signedConfirmation []byte, now time.Time) ([]byte, error) {
	callerWall, ok := validateCallerTime(now, s.createdAt)
	if !ok {
		s.mu.Lock()
		s.advanceLocked(s.observeTrustedLocked())
		s.mu.Unlock()
		return nil, ErrInvalidTime
	}

	bodyBytes, sigBytes, err := parseSignedEnvelope(signedConfirmation)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	effNow := s.observeTimeLocked(callerWall)
	s.advanceLocked(effNow)

	if s.payload == PayloadConsoleV3 || s.state != StateStopping || !s.hasStopChallenge || !s.manifestIssued || !s.host.registered {
		return nil, ErrSessionNotStopping
	}

	if !ed25519.Verify(s.host.sign[:], bodyBytes, sigBytes) {
		return nil, ErrInvalidSignature
	}

	rawDigest, rawChallenge, err := parseStopConfirmationStrict(bodyBytes)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(rawDigest, s.manifestDigest[:]) != 1 {
		return nil, ErrInvalidChallenge
	}
	if subtle.ConstantTimeCompare(rawChallenge, s.stopChallenge[:]) != 1 {
		return nil, ErrInvalidChallenge
	}

	s.hasStopChallenge = false
	clear(s.stopChallenge[:])
	s.state = StateStopped
	s.reason = ReasonStopConfirmed
	s.stopConfirmed = true
	s.issueEndedNoticeLocked(ReasonStopConfirmed, true, effNow)
	s.resolveLocked(true)
	return bytes.Clone(s.endedNoticeWire), nil
}

// StopNotification returns a defensive copy of the signed stop notice if issued.
func (s *Session) StopNotification() ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.stopNoticeWire) == 0 {
		return nil, false
	}
	return bytes.Clone(s.stopNoticeWire), true
}

// EndedNotification advances deadlines at now and returns a defensive copy of the
// authority-signed ended notification if the session has terminated after manifest issuance.
func (s *Session) EndedNotification(now time.Time) ([]byte, bool) {
	callerWall, ok := validateCallerTime(now, s.createdAt)

	s.mu.Lock()
	defer s.mu.Unlock()

	var effNow time.Time
	if ok {
		effNow = s.observeTimeLocked(callerWall)
	} else {
		effNow = s.observeTrustedLocked()
	}
	s.advanceLocked(effNow)

	if len(s.endedNoticeWire) == 0 {
		return nil, false
	}
	return bytes.Clone(s.endedNoticeWire), true
}

func (s *Session) sampleTrustedLocked() (wallNow time.Time, monoElapsed time.Duration) {
	if s.clock != nil {
		w, m := s.clock.Now()
		d := m - s.baseSynthMono
		if d < 0 {
			d = 0
		}
		return stripMonoUTC(w), d
	}
	elapsed := time.Since(s.baseMono)
	if elapsed < 0 {
		elapsed = 0
	}
	return stripMonoUTC(time.Now()), elapsed
}

func (s *Session) observeTrustedLocked() time.Time {
	wallNow, monoElapsed := s.sampleTrustedLocked()
	deltaMono := monoElapsed - s.anchorMono
	if s.payload == PayloadConsoleV3 {
		if !s.direct.start.IsZero() && (deltaMono < 0 || wallNow.Before(s.direct.wall)) {
			s.direct.unclean = true
		}
		s.direct.wall = wallNow
	}
	if deltaMono < 0 {
		deltaMono = 0
	}
	eff := s.anchorWall.Add(deltaMono)
	if !wallNow.IsZero() && isValidEpochTime(wallNow) && wallNow.After(eff) {
		eff = wallNow
	}
	if s.maxNow.After(eff) {
		eff = s.maxNow
	}
	if eff.After(maxJSSafeTime) {
		eff = maxJSSafeTime
	}
	s.anchorWall = eff
	s.anchorMono = monoElapsed
	s.maxNow = eff
	return eff
}

func (s *Session) observeTimeLocked(callerWall time.Time) time.Time {
	eff := s.observeTrustedLocked()
	if callerWall.After(eff) {
		if callerWall.After(maxJSSafeTime) {
			callerWall = maxJSSafeTime
		}
		eff = callerWall
		s.anchorWall = eff
		s.maxNow = eff
	}
	return eff
}

func (s *Session) bothLeasesIssuedLocked() bool {
	return s.viewer.hasLease && s.host.hasLease
}

func (s *Session) advanceLocked(now time.Time) {
	if s.state == StateStopped || s.state == StateExpired {
		return
	}
	if s.state == StateStopping {
		if !now.Before(s.stopDeadline) {
			s.finishUnconfirmedStopLocked(s.stopDeadline)
		}
		return
	}

	var (
		breached       bool
		earliestAt     time.Time
		earliestReason string
	)
	consider := func(deadline time.Time, reason string) {
		if !now.Before(deadline) {
			if !breached || deadline.Before(earliestAt) {
				breached = true
				earliestAt = deadline
				earliestReason = reason
			}
		}
	}

	consider(s.hardExpiry, ReasonHardExpiry)
	if !s.direct.grant.IsZero() {
		consider(s.direct.grant, ReasonLeaseExpired)
	}
	if s.hasGrantBound {
		consider(s.grantExpiry, ReasonLeaseExpired)
	}
	if !s.bothLeasesIssuedLocked() {
		consider(s.joinDeadline, ReasonJoinTimeout)
	}
	if s.manifestIssued {
		consider(s.progressDeadline, ReasonProgressTimeout)
	}
	if s.viewer.hasLease {
		consider(s.viewer.leaseExpiry, ReasonLeaseExpired)
	}
	if s.host.hasLease {
		consider(s.host.leaseExpiry, ReasonLeaseExpired)
	}

	if breached {
		s.expireLocked(earliestReason, earliestAt)
	}
}

func (s *Session) nearestBoundReasonLocked() string {
	bound := s.hardExpiry
	reason := ReasonHardExpiry
	if s.hasGrantBound && s.grantExpiry.Before(bound) {
		bound = s.grantExpiry
		reason = ReasonLeaseExpired
	}
	if s.progressDeadline.Before(bound) {
		reason = ReasonProgressTimeout
	}
	return reason
}

func (s *Session) expireLocked(reason string, endedAt time.Time) {
	s.revokeUnusedLocked()
	s.state = StateExpired
	s.reason = reason
	s.stopConfirmed = false
	s.issueEndedNoticeLocked(reason, false, endedAt)
	s.resolveLocked(false)
}

func (s *Session) finishUnconfirmedStopLocked(endedAt time.Time) {
	s.hasStopChallenge = false
	clear(s.stopChallenge[:])
	s.state = StateStopped
	s.reason = ReasonStopUnconfirmed
	s.stopConfirmed = false
	s.issueEndedNoticeLocked(ReasonStopUnconfirmed, false, endedAt)
	s.resolveLocked(false)
}

func (s *Session) issueEndedNoticeLocked(reason string, confirmed bool, endedAt time.Time) {
	if !s.manifestIssued || len(s.endedNoticeWire) > 0 {
		return
	}
	endedMs := endedAt.UnixMilli()
	if endedMs < 1 {
		endedMs = 1
	} else if endedMs > maxJSSafeInt {
		endedMs = maxJSSafeInt
	}
	if s.payload == PayloadConsoleV3 {
		challenge := s.direct.failure[:]
		if notice, err := DecodeDirect(s.stopNoticeWire, DirectAuthority); err == nil {
			challenge = notice.Challenge
		}
		code := map[string]byte{ReasonStopUnconfirmed: 2, ReasonJoinTimeout: 3, ReasonProgressTimeout: 4,
			ReasonLeaseExpired: 5, ReasonHardExpiry: 6, ReasonLaneDropped: 7}[reason]
		s.endedNoticeWire, _ = s.auth.signDirect(DirectRecord{Op: DirectEnded, Role: DirectAuthority,
			Digest: s.manifestDigest[:], Challenge: challenge, Ended: uint64(endedMs), Reason: code})
		return
	}
	ended := EndedNotice{
		Type:      TypeEnded,
		Digest:    s.manifestDigestB64,
		Reason:    reason,
		Confirmed: confirmed,
		EndedMs:   endedMs,
	}
	_, _, wireBytes, err := s.auth.signJSON(ended)
	if err == nil {
		s.endedNoticeWire = wireBytes
	}
}

func (s *Session) revokeUnusedLocked() {
	s.viewer.clearTransient()
	s.host.clearTransient()
}

func (s *Session) resolveLocked(confirmed bool) {
	if s.resolved {
		return
	}
	s.resolved = true
	s.resCh <- confirmed
	close(s.resCh)
}

func (s *Session) rolePairLocked(role Role) (target *roleState, other *roleState) {
	if role == RoleViewer {
		return &s.viewer, &s.host
	}
	return &s.host, &s.viewer
}

func (s *Session) allLanesAdmittedLocked() bool {
	return s.viewer.control.admitted &&
		s.viewer.media.admitted &&
		s.host.control.admitted &&
		s.host.media.admitted
}

func (r *roleState) laneSlot(lane Lane) *laneSlot {
	if lane == LaneControl {
		return &r.control
	}
	return &r.media
}

func (r *roleState) clearTransient() {
	r.control.ticketValid = false
	clear(r.control.digest[:])
	r.media.ticketValid = false
	clear(r.media.digest[:])
	r.hasPendingNonce = false
	clear(r.pendingNonce[:])
}

// Only the endpoints see barrier debt. Each attests to its own clean settlement.
// The authority independently accounts for the lanes, clocks and both signatures.
type directSession struct {
	wall, grant, start time.Time
	startWall          time.Time
	startMono          time.Duration
	viewerSeq, hostSeq uint64
	unclean            bool
	failure            [32]byte
	host, viewer       []byte
	decision           DirectStopCheck
}

func (s *Session) verifyDirect(role DirectRole, text, signature []byte) bool {
	var key ed25519.PublicKey
	switch role {
	case DirectHost:
		key = s.host.sign[:]
	case DirectViewer:
		key = s.viewer.sign[:]
	case DirectAuthority:
		key = s.auth.pub
	default:
		return false
	}
	return ed25519.Verify(key, text, signature)
}

func (s *Session) directClockLocked(now time.Time) DirectStopCheck {
	elapsed := s.anchorMono - s.direct.startMono
	return DirectStopCheck{NowMS: uint64(now.UnixMilli()), ElapsedMS: uint64(elapsed.Milliseconds()),
		Clean: elapsed >= 0 && elapsed < StopConfirmBudget && !s.direct.unclean && s.host.control.admitted && s.viewer.control.admitted && now.Before(s.stopDeadline)}
}

// ConfirmDirectStop consumes one binary control message on its authenticated lane.
// An identical repeat is harmless. Nothing can repair a contradictory collection.
func (s *Session) ConfirmDirectStop(role Role, wire []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.payload != PayloadConsoleV3 || s.state != StateStopping {
		return ErrSessionNotStopping
	}
	caller, valid := validateCallerTime(now, s.createdAt)
	at := s.observeTimeLocked(caller)
	reject := func() error {
		s.finishUnconfirmedStopLocked(minTime(at, s.stopDeadline))
		return ErrMalformedPayload
	}
	if !valid || caller.Before(s.direct.startWall) || !at.Before(s.stopDeadline) || len(wire) != DirectReceiptBytes {
		return reject()
	}
	from, op, dst := DirectHost, DirectHostStopped, &s.direct.host
	if role == RoleViewer {
		from, op, dst = DirectViewer, DirectViewerStopped, &s.direct.viewer
	} else if role != RoleHost {
		return reject()
	}
	if *dst != nil {
		if bytes.Equal(wire, *dst) {
			return nil
		}
		return reject()
	}
	r, err := DecodeDirectScoped(wire, from, DirectControlLane, s.manifestDigest[:], 0, 0, 0)
	if err != nil || r.Op != op || !bytes.Equal(r.Challenge, s.stopChallenge[:]) || !directVerified(wire, from, s.verifyDirect) {
		return reject()
	}
	at = s.observeTrustedLocked()
	if !at.Before(s.stopDeadline) {
		return reject()
	}
	*dst = bytes.Clone(wire)
	if s.direct.host == nil || s.direct.viewer == nil {
		return nil
	}
	pair, ok := DirectStopEvidence(s.manifestDigest[:], s.stopNoticeWire, s.direct.host, s.direct.viewer, s.directClockLocked(at), s.verifyDirect)
	at = s.observeTrustedLocked()
	if !ok || !s.directClockLocked(at).Clean {
		return reject()
	}
	end, err := s.auth.signDirect(DirectRecord{Op: DirectEnded, Role: DirectAuthority, Digest: s.manifestDigest[:],
		Challenge: s.stopChallenge[:], Ended: uint64(at.UnixMilli()), Reason: 1, Evidence: pair})
	at = s.observeTrustedLocked()
	if err != nil || !DirectConfirmed(s.manifestDigest[:], s.stopNoticeWire, end, s.directClockLocked(at), s.verifyDirect) {
		return reject()
	}
	at = s.observeTrustedLocked()
	s.direct.decision = s.directClockLocked(at)
	if !s.direct.decision.Clean {
		return reject()
	}
	s.hasStopChallenge = false
	clear(s.stopChallenge[:])
	s.endedNoticeWire = end
	s.state, s.reason, s.stopConfirmed = StateStopped, ReasonStopConfirmed, true
	s.resolveLocked(true)
	return nil
}

// VerifiedStopResult rechecks the immutable decision for this exact session. A
// later broker poll neither refreshes nor shortens the original proof window.
func (s *Session) VerifiedStopResult() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == StateStopped && s.stopConfirmed && (s.payload != PayloadConsoleV3 ||
		DirectConfirmed(s.manifestDigest[:], s.stopNoticeWire, s.endedNoticeWire, s.direct.decision, s.verifyDirect))
}
