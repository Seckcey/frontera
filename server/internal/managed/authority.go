// Package managed authorizes enrolled support sessions in a single broker.
package managed

import (
	"context"
	"crypto/sha256"
	"time"
)

const (
	authorityTimeout = 2 * time.Second
	maxLookups       = 16
)

// StaffID is the Milepost identity established by the staff authentication adapter.
type StaffID int64

// Destination selects one agent in one tenant and client.
type Destination struct {
	TenantID int64
	ClientID int64
	AgentID  int64
}

func (d Destination) valid() bool {
	return d.TenantID > 0 && d.ClientID > 0 && d.AgentID > 0
}

// Enrollment is the authority's current binding to one device key. A new
// enrollment must have a new generation even when it uses the same device key.
type Enrollment struct {
	Destination
	Generation    uint64
	DeviceKeyHash [sha256.Size]byte
}

func (e Enrollment) valid() bool {
	return e.Destination.valid() && e.Generation > 0 && e.DeviceKeyHash != [sha256.Size]byte{}
}

// AuthenticatedEndpoint is populated by the adapter after it authenticates
// the device using the dedicated enrollment key.
type AuthenticatedEndpoint struct {
	Enrollment
}

type Role string

const (
	RoleAdmin Role = "admin"
	RoleTech  Role = "tech"
)

type State uint8

const (
	StateUnknown State = iota
	StateActive
	StateInactive
	StateArchived
	StateRetired
	StateIsolated
	StateRevoked
)

type Scope uint8

const (
	ScopeUnknown Scope = iota
	ScopeDenied
	ScopeAllowed
)

type StaffState struct {
	ID          StaffID
	TenantID    int64
	Role        Role
	Identity    State
	Membership  State
	TenantScope Scope
	ClientScope Scope
	AgentScope  Scope
}

type EndpointState struct {
	Enrollment Enrollment
	Tenant     State
	Client     State
	Device     State
	Status     State
}

// Snapshot describes one live authority read for the requested staff member
// and destination. CheckedAt is the time of that read on the broker's clock.
// ValidUntil is the earliest known expiry of the authority in this snapshot.
type Snapshot struct {
	Staff      StaffState
	Endpoint   EndpointState
	CheckedAt  time.Time
	ValidUntil time.Time
}

// Authority resolves both sides and all scopes in one current read. The
// adapter must honor cancellation and may serve concurrent calls.
type Authority interface {
	CurrentAccess(context.Context, StaffID, Destination) (Snapshot, error)
}

func (s Snapshot) evaluate(now time.Time, actor StaffID, dest Destination) Outcome {
	if !now.Before(s.ValidUntil) {
		return AuthorityUnavailable
	}
	staff := s.Staff
	if staff.ID != actor || staff.Identity != StateActive || staff.Membership != StateActive ||
		(staff.Role != RoleAdmin && staff.Role != RoleTech) {
		return StaffDenied
	}
	if staff.TenantID <= 0 || staff.TenantID != dest.TenantID ||
		staff.TenantScope != ScopeAllowed || staff.ClientScope != ScopeAllowed || staff.AgentScope != ScopeAllowed {
		return OutOfScope
	}
	endpoint := s.Endpoint
	if endpoint.Enrollment.Destination != dest || !endpoint.Enrollment.valid() ||
		endpoint.Tenant != StateActive || endpoint.Client != StateActive ||
		endpoint.Device != StateActive || endpoint.Status != StateActive {
		return EndpointDenied
	}
	return Allowed
}

func (b *Broker) currentAccess(ctx context.Context, actor StaffID, dest Destination) Snapshot {
	if b.authority == nil || ctx.Err() != nil {
		return Snapshot{}
	}
	ctx, cancel := context.WithTimeout(ctx, authorityTimeout)
	defer cancel()

	select {
	case b.lookups <- struct{}{}:
	default:
		return Snapshot{}
	}
	started := b.now()
	result := make(chan Snapshot, 1)
	go func() {
		defer func() { <-b.lookups }()
		snapshot, err := b.authority.CurrentAccess(ctx, actor, dest)
		if err != nil {
			snapshot = Snapshot{}
		}
		result <- snapshot
	}()

	select {
	case snapshot := <-result:
		if ctx.Err() == nil && !snapshot.CheckedAt.Before(started) && !snapshot.CheckedAt.After(b.now()) {
			return snapshot
		}
	case <-ctx.Done():
	}
	return Snapshot{}
}
