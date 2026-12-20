package managed

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

const (
	ticketLifetime  = 60 * time.Second
	grantLifetime   = 60 * time.Second
	sessionLifetime = 30 * time.Minute
	maxTickets      = 256
	maxSessions     = 64
	ticketBytes     = 32
	sessionIDBytes  = 16
)

type Outcome string

const (
	Allowed              Outcome = "allowed"
	InvalidActor         Outcome = "invalid_actor"
	EndpointDenied       Outcome = "endpoint_denied"
	StaffDenied          Outcome = "staff_denied"
	OutOfScope           Outcome = "scope_denied"
	AuthorityUnavailable Outcome = "authority_unavailable"
	EnrollmentChanged    Outcome = "enrollment_changed"
	BindingMismatch      Outcome = "binding_mismatch"
	InvalidDeviceProof   Outcome = "invalid_device_proof"
	InvalidTicket        Outcome = "invalid_ticket"
	InvalidSession       Outcome = "invalid_session"
	Expired              Outcome = "expired"
	InProgress           Outcome = "in_progress"
	Capacity             Outcome = "capacity"
	Stopped              Outcome = "stopped"
)

// Audit contains nonsecret identifiers and the outcome for the invoked action.
// The adapter records the action and decides which outcomes to expose to clients.
// A staff revocation includes a tenant ID without a client or agent ID.
type Audit struct {
	Outcome     Outcome
	StaffID     StaffID
	Destination Destination
	Generation  uint64
	SessionID   string
}

type LaunchTicket struct {
	// Token belongs to the authenticated staff side. Only Challenge goes to the device.
	Token     string
	ExpiresAt time.Time
	Challenge DeviceChallenge
}

// SessionBinding is returned by value. Broker state owns the binding and
// only changes the grant expiration on renewal.
type SessionBinding struct {
	ID string
	StaffID
	Enrollment
	HardDeadline time.Time
}

type Grant struct {
	Binding          SessionBinding
	ExpiresAt        time.Time
	RenewalChallenge DeviceChallenge
}

type StopResult struct {
	Audit
	InvalidatedTickets int
	StoppedSessions    int
}

type ticketPhase uint8

const (
	preparing ticketPhase = iota
	ready
	redeeming
)

type ticket struct {
	actor      StaffID
	dest       Destination
	enrollment Enrollment
	expires    time.Time
	phase      ticketPhase
}

func (t *ticket) challenge(digest [sha256.Size]byte) DeviceChallenge {
	return DeviceChallenge{
		Operation: LaunchDeviceProof, StaffID: t.actor, Enrollment: t.enrollment, Nonce: digest,
	}
}

type session struct {
	grant    Grant
	renewing bool
}

// Broker holds volatile authorization state for one broker process.
type Broker struct {
	authority Authority
	now       func() time.Time
	lookups   chan struct{}

	mu       sync.Mutex
	tickets  map[[sha256.Size]byte]*ticket
	sessions map[string]*session
}

// NewBroker creates a single in-memory broker. A nil clock uses time.Now.
func NewBroker(authority Authority, clock func() time.Time) *Broker {
	if clock == nil {
		clock = time.Now
	}
	return &Broker{
		authority: authority,
		now:       clock,
		lookups:   make(chan struct{}, maxLookups),
		tickets:   make(map[[sha256.Size]byte]*ticket),
		sessions:  make(map[string]*session),
	}
}

// Connect resolves the selected destination and issues one short-lived ticket.
func (b *Broker) Connect(ctx context.Context, actor StaffID, dest Destination) (LaunchTicket, Audit) {
	audit := Audit{StaffID: actor, Destination: dest, Outcome: InvalidActor}
	if actor <= 0 {
		return LaunchTicket{}, audit
	}
	audit.Outcome = EndpointDenied
	if !dest.valid() {
		return LaunchTicket{}, audit
	}

	token := randomToken(ticketBytes)
	digest := sha256.Sum256([]byte(token))
	b.mu.Lock()
	now := b.now()
	b.expire(now)
	if len(b.tickets) >= maxTickets || b.tickets[digest] != nil {
		b.mu.Unlock()
		audit.Outcome = Capacity
		return LaunchTicket{}, audit
	}
	pending := &ticket{actor: actor, dest: dest, expires: now.Add(ticketLifetime)}
	b.tickets[digest] = pending
	b.mu.Unlock()

	snapshot := b.currentAccess(ctx, actor, dest)

	b.mu.Lock()
	defer b.mu.Unlock()
	audit.Outcome = Stopped
	if b.tickets[digest] != pending {
		return LaunchTicket{}, audit
	}
	now = b.now()
	audit.Outcome = snapshot.evaluate(now, actor, dest)
	if ctx.Err() != nil {
		audit.Outcome = AuthorityUnavailable
	}
	if !now.Before(pending.expires) {
		audit.Outcome = Expired
	}
	if audit.Outcome != Allowed {
		delete(b.tickets, digest)
		return LaunchTicket{}, audit
	}
	pending.enrollment = snapshot.Endpoint.Enrollment
	pending.expires = earlier(pending.expires, snapshot.ValidUntil)
	pending.phase = ready
	audit.Generation = pending.enrollment.Generation
	return LaunchTicket{Token: token, ExpiresAt: pending.expires, Challenge: pending.challenge(digest)}, audit
}

// Redeem authenticates the ticket's device against the broker's launch
// challenge. A matching proof consumes the ticket even when authority denies it.
func (b *Broker) Redeem(ctx context.Context, actor StaffID, token string, proof DeviceProof) (Grant, Audit) {
	return b.redeem(ctx, actor, token, false, proof)
}

func (b *Broker) redeem(ctx context.Context, actor StaffID, token string, fleet bool, proof DeviceProof) (Grant, Audit) {
	audit := Audit{StaffID: actor}
	if actor <= 0 {
		audit.Outcome = InvalidActor
		return Grant{}, audit
	}
	audit.Outcome = InvalidTicket
	if len(token) != base64.RawURLEncoding.EncodedLen(ticketBytes) {
		return Grant{}, audit
	}
	digest := sha256.Sum256([]byte(token))
	b.mu.Lock()
	pending := b.tickets[digest]
	var challenge DeviceChallenge
	switch {
	case pending == nil || pending.phase != ready:
	case !b.now().Before(pending.expires):
		delete(b.tickets, digest)
		audit.Outcome = Expired
	case pending.actor != actor:
		audit.Outcome = BindingMismatch
	default:
		challenge = pending.challenge(digest)
		audit.Outcome = Allowed
	}
	if pending != nil && pending.actor == actor {
		audit.Destination = pending.dest
		audit.Generation = pending.enrollment.Generation
	}
	b.mu.Unlock()
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}
	if !proof.verifies(challenge) {
		audit.Outcome = InvalidDeviceProof
		return Grant{}, audit
	}

	b.mu.Lock()
	switch {
	case b.tickets[digest] != pending || pending.phase != ready:
		audit.Outcome = InvalidTicket
	case !b.now().Before(pending.expires):
		delete(b.tickets, digest)
		audit.Outcome = Expired
	default:
		pending.phase = redeeming
	}
	b.mu.Unlock()
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}

	snapshot := b.currentAccess(ctx, actor, audit.Destination)

	b.mu.Lock()
	defer b.mu.Unlock()
	audit.Outcome = Stopped
	if b.tickets[digest] != pending {
		return Grant{}, audit
	}
	delete(b.tickets, digest)
	now := b.now()
	audit.Outcome = recheck(ctx, snapshot, now, actor, pending.enrollment, pending.expires)
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}
	b.expire(now)
	var rawID [sessionIDBytes]byte
	rand.Read(rawID[:])
	id := base64.RawURLEncoding.EncodeToString(rawID[:])
	if len(b.sessions) >= maxSessions || b.sessions[id] != nil {
		audit.Outcome = Capacity
		return Grant{}, audit
	}
	binding := SessionBinding{
		ID:           id,
		StaffID:      actor,
		Enrollment:   pending.enrollment,
		HardDeadline: now.Add(sessionLifetime),
	}
	if fleet {
		// The wire binding is immutable. Only the short, revalidated grant
		// can keep this session alive, including after the original login.
		binding.HardDeadline = time.UnixMilli(tunnel.RenewableExpiryMs).UTC()
	}
	grant := Grant{
		Binding:   binding,
		ExpiresAt: grantExpiry(now, binding, snapshot),
		RenewalChallenge: DeviceChallenge{
			Operation: RenewDeviceProof, StaffID: actor, Enrollment: binding.Enrollment, SessionID: rawID,
		},
	}
	rand.Read(grant.RenewalChallenge.Nonce[:])
	b.sessions[id] = &session{grant: grant}
	audit.SessionID = id
	return grant, audit
}

// Renew requires the current device challenge and a live authority check.
// A valid proof followed by a failed authority check retires the session.
func (b *Broker) Renew(ctx context.Context, actor StaffID, id string, proof DeviceProof) (Grant, Audit) {
	audit := Audit{StaffID: actor}
	if actor <= 0 {
		audit.Outcome = InvalidActor
		return Grant{}, audit
	}
	audit.Outcome = InvalidSession
	if len(id) != base64.RawURLEncoding.EncodedLen(sessionIDBytes) {
		return Grant{}, audit
	}
	b.mu.Lock()
	current := b.sessions[id]
	var challenge DeviceChallenge
	switch {
	case current == nil:
	case current.grant.Binding.StaffID != actor:
		audit.Outcome = BindingMismatch
	case !b.now().Before(current.grant.ExpiresAt):
		delete(b.sessions, id)
		audit.Outcome = Expired
	case current.renewing:
		audit.Outcome = InProgress
	default:
		challenge = current.grant.RenewalChallenge
		audit.Outcome = Allowed
	}
	if current != nil && current.grant.Binding.StaffID == actor {
		audit.Destination = current.grant.Binding.Destination
		audit.Generation = current.grant.Binding.Generation
	}
	b.mu.Unlock()
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}
	if !proof.verifies(challenge) {
		audit.Outcome = InvalidDeviceProof
		return Grant{}, audit
	}

	b.mu.Lock()
	switch {
	case b.sessions[id] != current:
		audit.Outcome = InvalidSession
	case !b.now().Before(current.grant.ExpiresAt):
		delete(b.sessions, id)
		audit.Outcome = Expired
	case current.grant.RenewalChallenge != challenge:
		audit.Outcome = InvalidDeviceProof
	case current.renewing:
		audit.Outcome = InProgress
	default:
		current.renewing = true
	}
	b.mu.Unlock()
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}
	audit.SessionID = id

	snapshot := b.currentAccess(ctx, actor, audit.Destination)

	b.mu.Lock()
	defer b.mu.Unlock()
	audit.Outcome = Stopped
	if b.sessions[id] != current {
		return Grant{}, audit
	}
	now := b.now()
	audit.Outcome = recheck(ctx, snapshot, now, actor, current.grant.Binding.Enrollment, current.grant.ExpiresAt)
	if audit.Outcome != Allowed {
		delete(b.sessions, id)
		return Grant{}, audit
	}
	current.grant.ExpiresAt = grantExpiry(now, current.grant.Binding, snapshot)
	rand.Read(current.grant.RenewalChallenge.Nonce[:])
	current.renewing = false
	return current.grant, audit
}

// Stop invalidates outstanding tickets and sessions for an exact destination,
// including reads of the authority currently in progress. The trusted
// adapter uses it to apply a local Stop or a destination revocation.
func (b *Broker) Stop(dest Destination) StopResult {
	audit := Audit{Destination: dest, Outcome: EndpointDenied}
	if !dest.valid() {
		return StopResult{Audit: audit}
	}
	return b.invalidate(audit, func(_ StaffID, candidate Destination) bool {
		return candidate == dest
	})
}

// RevokeStaff applies a trusted access-loss event to outstanding tickets and
// sessions for one staff member in one tenant. Subsequent Connect calls depend
// on the current authority, which owns the staff member's eligibility.
func (b *Broker) RevokeStaff(tenantID int64, actor StaffID) StopResult {
	audit := Audit{StaffID: actor, Destination: Destination{TenantID: tenantID}}
	if actor <= 0 {
		audit.Outcome = InvalidActor
		return StopResult{Audit: audit}
	}
	if tenantID <= 0 {
		audit.Outcome = EndpointDenied
		return StopResult{Audit: audit}
	}
	return b.invalidate(audit, func(candidate StaffID, dest Destination) bool {
		return candidate == actor && dest.TenantID == tenantID
	})
}

func (b *Broker) invalidate(audit Audit, matches func(StaffID, Destination) bool) StopResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expire(b.now())
	audit.Outcome = Stopped
	result := StopResult{Audit: audit}
	for digest, pending := range b.tickets {
		if matches(pending.actor, pending.dest) {
			delete(b.tickets, digest)
			result.InvalidatedTickets++
		}
	}
	for id, current := range b.sessions {
		binding := current.grant.Binding
		if matches(binding.StaffID, binding.Destination) {
			delete(b.sessions, id)
			result.StoppedSessions++
		}
	}
	return result
}

func (b *Broker) expire(now time.Time) {
	for digest, pending := range b.tickets {
		if !now.Before(pending.expires) {
			delete(b.tickets, digest)
		}
	}
	for id, current := range b.sessions {
		if !now.Before(current.grant.ExpiresAt) {
			delete(b.sessions, id)
		}
	}
}

func recheck(ctx context.Context, snapshot Snapshot, now time.Time, actor StaffID, enrollment Enrollment, expires time.Time) Outcome {
	if !now.Before(expires) {
		return Expired
	}
	if ctx.Err() != nil {
		return AuthorityUnavailable
	}
	outcome := snapshot.evaluate(now, actor, enrollment.Destination)
	if outcome == Allowed && snapshot.Endpoint.Enrollment != enrollment {
		return EnrollmentChanged
	}
	return outcome
}

func grantExpiry(now time.Time, binding SessionBinding, snapshot Snapshot) time.Time {
	return earlier(earlier(now.Add(grantLifetime), binding.HardDeadline), snapshot.ValidUntil)
}

func earlier(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}

func randomToken(size int) string {
	raw := make([]byte, size)
	rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}
