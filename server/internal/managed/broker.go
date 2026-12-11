package managed

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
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
	Token     string
	ExpiresAt time.Time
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
	Binding   SessionBinding
	ExpiresAt time.Time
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
	return LaunchTicket{Token: token, ExpiresAt: pending.expires}, audit
}

// Redeem requires the authenticated staff and device named by the ticket. A
// matching attempt consumes the ticket even when current authority denies it.
func (b *Broker) Redeem(ctx context.Context, actor StaffID, endpoint AuthenticatedEndpoint, token string) (Grant, Audit) {
	audit := Audit{StaffID: actor, Destination: endpoint.Destination, Generation: endpoint.Generation}
	if actor <= 0 {
		audit.Outcome = InvalidActor
		return Grant{}, audit
	}
	if !endpoint.Enrollment.valid() {
		audit.Outcome = EndpointDenied
		return Grant{}, audit
	}
	audit.Outcome = InvalidTicket
	if len(token) != base64.RawURLEncoding.EncodedLen(ticketBytes) {
		return Grant{}, audit
	}
	digest := sha256.Sum256([]byte(token))
	b.mu.Lock()
	pending := b.tickets[digest]
	switch {
	case pending == nil || pending.phase != ready:
	case !b.now().Before(pending.expires):
		delete(b.tickets, digest)
		audit.Outcome = Expired
	case pending.actor != actor || pending.enrollment != endpoint.Enrollment:
		audit.Outcome = BindingMismatch
	default:
		pending.phase = redeeming
		audit.Outcome = Allowed
	}
	b.mu.Unlock()
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}

	snapshot := b.currentAccess(ctx, actor, endpoint.Destination)

	b.mu.Lock()
	defer b.mu.Unlock()
	audit.Outcome = Stopped
	if b.tickets[digest] != pending {
		return Grant{}, audit
	}
	delete(b.tickets, digest)
	now := b.now()
	audit.Outcome = recheck(ctx, snapshot, now, actor, endpoint.Enrollment, pending.expires)
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}
	b.expire(now)
	id := randomToken(sessionIDBytes)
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
	grant := Grant{Binding: binding, ExpiresAt: grantExpiry(now, binding, snapshot)}
	b.sessions[id] = &session{grant: grant}
	audit.SessionID = id
	return grant, audit
}

// Renew checks the same binding against a live snapshot before extending a
// still-current grant. A failed authority check retires the session.
func (b *Broker) Renew(ctx context.Context, actor StaffID, endpoint AuthenticatedEndpoint, id string) (Grant, Audit) {
	audit := Audit{StaffID: actor, Destination: endpoint.Destination, Generation: endpoint.Generation}
	if actor <= 0 {
		audit.Outcome = InvalidActor
		return Grant{}, audit
	}
	if !endpoint.Enrollment.valid() {
		audit.Outcome = EndpointDenied
		return Grant{}, audit
	}
	audit.Outcome = InvalidSession
	if len(id) != base64.RawURLEncoding.EncodedLen(sessionIDBytes) {
		return Grant{}, audit
	}
	b.mu.Lock()
	current := b.sessions[id]
	switch {
	case current == nil:
	case current.grant.Binding.StaffID != actor || current.grant.Binding.Enrollment != endpoint.Enrollment:
		audit.Outcome = BindingMismatch
	case !b.now().Before(current.grant.ExpiresAt):
		delete(b.sessions, id)
		audit.Outcome = Expired
	case current.renewing:
		audit.Outcome = InProgress
	default:
		current.renewing = true
		audit.Outcome = Allowed
	}
	b.mu.Unlock()
	if audit.Outcome != Allowed {
		return Grant{}, audit
	}
	audit.SessionID = id

	snapshot := b.currentAccess(ctx, actor, endpoint.Destination)

	b.mu.Lock()
	defer b.mu.Unlock()
	audit.Outcome = Stopped
	if b.sessions[id] != current {
		return Grant{}, audit
	}
	now := b.now()
	audit.Outcome = recheck(ctx, snapshot, now, actor, endpoint.Enrollment, current.grant.ExpiresAt)
	if audit.Outcome != Allowed {
		delete(b.sessions, id)
		return Grant{}, audit
	}
	current.grant.ExpiresAt = grantExpiry(now, current.grant.Binding, snapshot)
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
