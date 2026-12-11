package managed

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const operator StaffID = 42

func destination() Destination {
	return Destination{TenantID: 1, ClientID: 2, AgentID: 3}
}

func enrolled(dest Destination) Enrollment {
	return Enrollment{Destination: dest, Generation: 7, DeviceKeyHash: sha256.Sum256([]byte("synthetic device key"))}
}

type testClock struct {
	elapsed atomic.Int64
}

func (c *testClock) now() time.Time {
	return time.Unix(1_800_000_000, c.elapsed.Load()).UTC()
}

func (c *testClock) advance(duration time.Duration) {
	c.elapsed.Add(int64(duration))
}

type authorityFunc func(context.Context, StaffID, Destination) (Snapshot, error)

func (f authorityFunc) CurrentAccess(ctx context.Context, actor StaffID, dest Destination) (Snapshot, error) {
	return f(ctx, actor, dest)
}

func currentSnapshot(clock *testClock, actor StaffID, dest Destination) Snapshot {
	now := clock.now()
	return Snapshot{
		Staff: StaffState{
			ID: actor, TenantID: dest.TenantID, Role: RoleTech, Identity: StateActive, Membership: StateActive,
			TenantScope: ScopeAllowed, ClientScope: ScopeAllowed, AgentScope: ScopeAllowed,
		},
		Endpoint: EndpointState{
			Enrollment: enrolled(dest), Tenant: StateActive, Client: StateActive,
			Device: StateActive, Status: StateActive,
		},
		CheckedAt:  now,
		ValidUntil: now.Add(5 * time.Minute),
	}
}

func brokerWithSnapshot(clock *testClock, update func(*Snapshot)) *Broker {
	return NewBroker(authorityFunc(func(_ context.Context, actor StaffID, dest Destination) (Snapshot, error) {
		snapshot := currentSnapshot(clock, actor, dest)
		if update != nil {
			update(&snapshot)
		}
		return snapshot, nil
	}), clock.now)
}

func connect(t *testing.T, b *Broker, actor StaffID, dest Destination) LaunchTicket {
	t.Helper()
	ticket, audit := b.Connect(t.Context(), actor, dest)
	if audit.Outcome != Allowed || ticket.Token == "" {
		t.Fatalf("Connect outcome = %v", audit)
	}
	return ticket
}

func redeem(t *testing.T, b *Broker, actor StaffID, device Enrollment, ticket LaunchTicket) Grant {
	t.Helper()
	grant, audit := b.Redeem(t.Context(), actor, AuthenticatedEndpoint{device}, ticket.Token)
	if audit.Outcome != Allowed || grant.Binding.ID == "" {
		t.Fatalf("Redeem outcome = %v", audit)
	}
	return grant
}

func TestConnectForEnrolledStaff(t *testing.T) {
	for _, role := range []Role{RoleAdmin, RoleTech} {
		t.Run(string(role), func(t *testing.T) {
			clock := &testClock{}
			b := brokerWithSnapshot(clock, func(s *Snapshot) { s.Staff.Role = role })
			dest := destination()
			ticket := connect(t, b, operator, dest)
			if want := clock.now().Add(time.Minute); ticket.ExpiresAt != want {
				t.Fatalf("ticket expires at %s, want %s", ticket.ExpiresAt, want)
			}
			if b.tickets[sha256.Sum256([]byte(ticket.Token))] == nil {
				t.Fatal("issued ticket missing from digest index")
			}
			device := enrolled(dest)
			grant := redeem(t, b, operator, device, ticket)
			binding := grant.Binding
			if binding.StaffID != operator || binding.Enrollment != device ||
				binding.HardDeadline != clock.now().Add(30*time.Minute) ||
				grant.ExpiresAt != clock.now().Add(time.Minute) {
				t.Fatalf("unexpected initial grant: %+v", grant)
			}
			grant.Binding.Generation++
			clock.advance(20 * time.Second)
			next, audit := b.Renew(t.Context(), operator, AuthenticatedEndpoint{device}, binding.ID)
			if audit.Outcome != Allowed || audit.SessionID != binding.ID || audit.Generation != device.Generation ||
				next.Binding != binding || next.ExpiresAt != clock.now().Add(time.Minute) {
				t.Fatalf("unexpected renewal: %+v, %+v", next, audit)
			}
		})
	}
}

func TestConnectRequiresMatchingCurrentAuthority(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Snapshot)
		want   Outcome
	}{
		{"employee", func(s *Snapshot) { s.Staff.Role = "employee" }, StaffDenied},
		{"other role", func(s *Snapshot) { s.Staff.Role = "owner" }, StaffDenied},
		{"case sensitive role", func(s *Snapshot) { s.Staff.Role = "Admin" }, StaffDenied},
		{"inactive identity", func(s *Snapshot) { s.Staff.Identity = StateInactive }, StaffDenied},
		{"inactive membership", func(s *Snapshot) { s.Staff.Membership = StateInactive }, StaffDenied},
		{"different staff", func(s *Snapshot) { s.Staff.ID++ }, StaffDenied},
		{"different staff tenant", func(s *Snapshot) { s.Staff.TenantID++ }, OutOfScope},
		{"missing staff tenant", func(s *Snapshot) { s.Staff.TenantID = 0 }, OutOfScope},
		{"tenant scope", func(s *Snapshot) { s.Staff.TenantScope = ScopeDenied }, OutOfScope},
		{"client scope", func(s *Snapshot) { s.Staff.ClientScope = ScopeDenied }, OutOfScope},
		{"agent scope", func(s *Snapshot) { s.Staff.AgentScope = ScopeUnknown }, OutOfScope},
		{"different tenant", func(s *Snapshot) { s.Endpoint.Enrollment.TenantID++ }, EndpointDenied},
		{"different client", func(s *Snapshot) { s.Endpoint.Enrollment.ClientID++ }, EndpointDenied},
		{"different agent", func(s *Snapshot) { s.Endpoint.Enrollment.AgentID++ }, EndpointDenied},
		{"inactive tenant", func(s *Snapshot) { s.Endpoint.Tenant = StateInactive }, EndpointDenied},
		{"archived client", func(s *Snapshot) { s.Endpoint.Client = StateArchived }, EndpointDenied},
		{"archived device", func(s *Snapshot) { s.Endpoint.Device = StateArchived }, EndpointDenied},
		{"retired device", func(s *Snapshot) { s.Endpoint.Device = StateRetired }, EndpointDenied},
		{"isolated device", func(s *Snapshot) { s.Endpoint.Device = StateIsolated }, EndpointDenied},
		{"no enrollment", func(s *Snapshot) { s.Endpoint.Status = StateUnknown }, EndpointDenied},
		{"revoked enrollment", func(s *Snapshot) { s.Endpoint.Status = StateRevoked }, EndpointDenied},
		{"no generation", func(s *Snapshot) { s.Endpoint.Enrollment.Generation = 0 }, EndpointDenied},
		{"no key", func(s *Snapshot) { s.Endpoint.Enrollment.DeviceKeyHash = [sha256.Size]byte{} }, EndpointDenied},
		{"expired authority", func(s *Snapshot) { s.ValidUntil = s.CheckedAt }, AuthorityUnavailable},
		{"cached authority", func(s *Snapshot) { s.CheckedAt = s.CheckedAt.Add(-time.Nanosecond) }, AuthorityUnavailable},
		{"future authority", func(s *Snapshot) { s.CheckedAt = s.CheckedAt.Add(time.Nanosecond) }, AuthorityUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := brokerWithSnapshot(&testClock{}, tc.change)
			ticket, audit := b.Connect(t.Context(), operator, destination())
			if ticket != (LaunchTicket{}) || audit.Outcome != tc.want || len(b.tickets) != 0 {
				t.Fatalf("Connect outcome = %v, want %v and no ticket", audit, tc.want)
			}
		})
	}
}

func TestInvalidInputsBypassAuthority(t *testing.T) {
	var reads atomic.Int32
	b := brokerWithSnapshot(&testClock{}, func(*Snapshot) { reads.Add(1) })
	if _, a := b.Connect(t.Context(), 0, destination()); a.Outcome != InvalidActor {
		t.Fatalf("invalid staff outcome = %v", a)
	}
	for _, dest := range []Destination{{0, 2, 3}, {1, -2, 3}, {1, 2, 0}} {
		if _, a := b.Connect(t.Context(), operator, dest); a.Outcome != EndpointDenied {
			t.Fatalf("invalid destination outcome = %v", a)
		}
	}
	if _, a := b.Redeem(t.Context(), operator, AuthenticatedEndpoint{}, ""); a.Outcome != EndpointDenied {
		t.Fatalf("invalid device proof outcome = %v", a)
	}
	if _, a := b.Renew(t.Context(), -1, AuthenticatedEndpoint{enrolled(destination())}, ""); a.Outcome != InvalidActor {
		t.Fatalf("invalid staff renewal outcome = %v", a)
	}
	if reads.Load() != 0 {
		t.Fatal("invalid inputs reached the authority")
	}
}

func TestTicketAndSessionRequireExactAuthenticatedBindings(t *testing.T) {
	clock := &testClock{}
	b := brokerWithSnapshot(clock, nil)
	device := enrolled(destination())
	ticket := connect(t, b, operator, device.Destination)
	otherTenant, otherClient, otherAgent, otherGeneration, otherKey := device, device, device, device, device
	otherTenant.TenantID++
	otherClient.ClientID++
	otherAgent.AgentID++
	otherGeneration.Generation++
	otherKey.DeviceKeyHash[0] ^= 1

	attempts := []struct {
		actor StaffID
		proof Enrollment
	}{
		{operator + 1, device},
		{operator, otherTenant},
		{operator, otherClient},
		{operator, otherAgent},
		{operator, otherGeneration},
		{operator, otherKey},
	}
	for _, attempt := range attempts {
		if _, a := b.Redeem(t.Context(), attempt.actor, AuthenticatedEndpoint{attempt.proof}, ticket.Token); a.Outcome != BindingMismatch {
			t.Fatalf("mismatched ticket outcome = %v", a)
		}
	}
	grant := redeem(t, b, operator, device, ticket)
	for _, attempt := range attempts {
		if _, a := b.Renew(t.Context(), attempt.actor, AuthenticatedEndpoint{attempt.proof}, grant.Binding.ID); a.Outcome != BindingMismatch {
			t.Fatalf("mismatched session outcome = %v", a)
		}
	}
	if _, a := b.Renew(t.Context(), operator, AuthenticatedEndpoint{device}, grant.Binding.ID); a.Outcome != Allowed {
		t.Fatalf("correct renewal outcome = %v", a)
	}
	if _, a := b.Redeem(t.Context(), operator, AuthenticatedEndpoint{device}, ticket.Token); a.Outcome != InvalidTicket {
		t.Fatalf("ticket replay outcome = %v", a)
	}
}

func TestConcurrentTicketReplayGrantsOneSession(t *testing.T) {
	b := brokerWithSnapshot(&testClock{}, nil)
	device := enrolled(destination())
	ticket := connect(t, b, operator, device.Destination)
	start := make(chan struct{})
	const workers = 24
	outcomes := make(chan Outcome, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			_, audit := b.Redeem(t.Context(), operator, AuthenticatedEndpoint{device}, ticket.Token)
			outcomes <- audit.Outcome
		})
	}
	close(start)
	wg.Wait()
	close(outcomes)
	granted := 0
	for outcome := range outcomes {
		switch outcome {
		case Allowed:
			granted++
		case InvalidTicket:
		default:
			t.Fatalf("concurrent redemption outcome = %q", outcome)
		}
	}
	if granted != 1 || len(b.sessions) != 1 {
		t.Fatalf("concurrent replay created %d grants and %d sessions", granted, len(b.sessions))
	}
}

func TestAccessChangeRetiresPriorTicketAndSession(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Snapshot)
		want   Outcome
	}{
		{"re-enrollment using the same device key", func(s *Snapshot) { s.Endpoint.Enrollment.Generation++ }, EnrollmentChanged},
		{"device key replacement", func(s *Snapshot) { s.Endpoint.Enrollment.DeviceKeyHash[0] ^= 1 }, EnrollmentChanged},
		{"enrollment revocation", func(s *Snapshot) { s.Endpoint.Status = StateRevoked }, EndpointDenied},
		{"device isolation", func(s *Snapshot) { s.Endpoint.Device = StateIsolated }, EndpointDenied},
		{"role loss", func(s *Snapshot) { s.Staff.Role = "employee" }, StaffDenied},
		{"staff deactivation", func(s *Snapshot) { s.Staff.Membership = StateInactive }, StaffDenied},
		{"lost client access", func(s *Snapshot) { s.Staff.ClientScope = ScopeDenied }, OutOfScope},
		{"stale authority", func(s *Snapshot) { s.CheckedAt = s.CheckedAt.Add(-time.Second) }, AuthorityUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var changed atomic.Bool
			b := brokerWithSnapshot(&testClock{}, func(s *Snapshot) {
				if changed.Load() {
					tc.change(s)
				}
			})
			device := enrolled(destination())
			proof := AuthenticatedEndpoint{device}
			grant := redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
			pending := connect(t, b, operator, device.Destination)
			changed.Store(true)
			if _, a := b.Redeem(t.Context(), operator, proof, pending.Token); a.Outcome != tc.want {
				t.Fatalf("changed access redemption outcome = %v, want %v", a, tc.want)
			}
			if _, a := b.Renew(t.Context(), operator, proof, grant.Binding.ID); a.Outcome != tc.want {
				t.Fatalf("changed access renewal outcome = %v, want %v", a, tc.want)
			}
			if tc.want == EnrollmentChanged {
				s := Snapshot{Endpoint: EndpointState{Enrollment: device}}
				tc.change(&s)
				replacement := s.Endpoint.Enrollment
				newGrant := redeem(t, b, operator, replacement, connect(t, b, operator, device.Destination))
				if newGrant.Binding.Enrollment != replacement {
					t.Fatalf("replacement grant did not bind the current enrollment: %+v", newGrant.Binding)
				}
			}
			changed.Store(false)
			if _, a := b.Redeem(t.Context(), operator, proof, pending.Token); a.Outcome != InvalidTicket {
				t.Fatalf("old ticket revived after restored authority: %v", a)
			}
			if _, a := b.Renew(t.Context(), operator, proof, grant.Binding.ID); a.Outcome != InvalidSession {
				t.Fatalf("old session revived after restored authority: %v", a)
			}
		})
	}
}

func TestTicketAndGrantExpireWithoutRevival(t *testing.T) {
	clock := &testClock{}
	b := brokerWithSnapshot(clock, nil)
	device := enrolled(destination())
	proof := AuthenticatedEndpoint{device}
	grant := redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
	pending := connect(t, b, operator, device.Destination)
	clock.advance(time.Minute)
	if _, a := b.Redeem(t.Context(), operator, proof, pending.Token); a.Outcome != Expired {
		t.Fatalf("expired ticket outcome = %v", a)
	}
	if _, a := b.Renew(t.Context(), operator, proof, grant.Binding.ID); a.Outcome != Expired {
		t.Fatalf("expired grant outcome = %v", a)
	}
	if _, a := b.Renew(t.Context(), operator, proof, grant.Binding.ID); a.Outcome != InvalidSession {
		t.Fatalf("expired grant revived: %v", a)
	}
}

func TestRenewalCannotExtendHardDeadline(t *testing.T) {
	clock := &testClock{}
	b := brokerWithSnapshot(clock, nil)
	device := enrolled(destination())
	proof := AuthenticatedEndpoint{device}
	initial := redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
	grant := initial
	for range 30 {
		clock.advance(59 * time.Second)
		next, a := b.Renew(t.Context(), operator, proof, grant.Binding.ID)
		if a.Outcome != Allowed || next.Binding != initial.Binding ||
			next.ExpiresAt.After(clock.now().Add(time.Minute)) || next.ExpiresAt.After(initial.Binding.HardDeadline) {
			t.Fatalf("renewal outcome = %v, grant = %+v", a, next)
		}
		grant = next
	}
	if grant.ExpiresAt != initial.Binding.HardDeadline {
		t.Fatalf("final grant expires at %s, want %s", grant.ExpiresAt, initial.Binding.HardDeadline)
	}
	clock.advance(30 * time.Second)
	if _, a := b.Renew(t.Context(), operator, proof, grant.Binding.ID); a.Outcome != Expired {
		t.Fatalf("hard deadline renewal outcome = %v", a)
	}
}

func TestTicketAndGrantRespectEarlierAuthorityExpiry(t *testing.T) {
	clock := &testClock{}
	b := brokerWithSnapshot(clock, func(s *Snapshot) { s.ValidUntil = s.CheckedAt.Add(15 * time.Second) })
	device := enrolled(destination())
	ticket := connect(t, b, operator, device.Destination)
	grant := redeem(t, b, operator, device, ticket)
	if want := clock.now().Add(15 * time.Second); ticket.ExpiresAt != want || grant.ExpiresAt != want {
		t.Fatalf("authority expires at %s, ticket and grant expire at %s and %s", want, ticket.ExpiresAt, grant.ExpiresAt)
	}
}

func TestStopInvalidatesOnlyTheExactDestination(t *testing.T) {
	b := brokerWithSnapshot(&testClock{}, nil)
	device := enrolled(destination())
	otherClient := device
	otherClient.ClientID++
	otherTenant := device
	otherTenant.TenantID++
	grant := redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
	ticket := connect(t, b, operator, device.Destination)
	otherGrant := redeem(t, b, operator, otherClient, connect(t, b, operator, otherClient.Destination))
	otherTicket := connect(t, b, operator, otherTenant.Destination)

	result := b.Stop(device.Destination)
	if result.Outcome != Stopped || result.InvalidatedTickets != 1 || result.StoppedSessions != 1 {
		t.Fatalf("Stop result = %+v", result)
	}
	if _, a := b.Redeem(t.Context(), operator, AuthenticatedEndpoint{device}, ticket.Token); a.Outcome != InvalidTicket {
		t.Fatalf("stopped ticket outcome = %v", a)
	}
	if _, a := b.Renew(t.Context(), operator, AuthenticatedEndpoint{device}, grant.Binding.ID); a.Outcome != InvalidSession {
		t.Fatalf("stopped session outcome = %v", a)
	}
	if _, a := b.Renew(t.Context(), operator, AuthenticatedEndpoint{otherClient}, otherGrant.Binding.ID); a.Outcome != Allowed {
		t.Fatalf("different client session outcome = %v", a)
	}
	redeem(t, b, operator, otherTenant, otherTicket)
}

func TestRevokeStaffInvalidatesOnlyMatchingTenantAndStaff(t *testing.T) {
	b := brokerWithSnapshot(&testClock{}, nil)
	dest := destination()
	otherClient := dest
	otherClient.ClientID++
	otherTenant := dest
	otherTenant.TenantID++
	cases := []struct {
		actor   StaffID
		device  Enrollment
		revoked bool
	}{
		{operator, enrolled(dest), true},
		{operator, enrolled(otherClient), true},
		{operator + 1, enrolled(dest), false},
		{operator, enrolled(otherTenant), false},
	}
	tickets := make([]LaunchTicket, len(cases))
	grants := make([]Grant, len(cases))
	for i, tc := range cases {
		tickets[i] = connect(t, b, tc.actor, tc.device.Destination)
		grants[i] = redeem(t, b, tc.actor, tc.device, connect(t, b, tc.actor, tc.device.Destination))
	}

	if got := b.RevokeStaff(0, operator); got.Outcome != EndpointDenied || got.StoppedSessions != 0 || got.InvalidatedTickets != 0 {
		t.Fatalf("staff revocation without tenant = %+v", got)
	}
	if got := b.RevokeStaff(dest.TenantID, 0); got.Outcome != InvalidActor || got.StoppedSessions != 0 || got.InvalidatedTickets != 0 {
		t.Fatalf("staff revocation without actor = %+v", got)
	}
	result := b.RevokeStaff(dest.TenantID, operator)
	if result.Outcome != Stopped || result.StaffID != operator ||
		result.Destination != (Destination{TenantID: dest.TenantID}) ||
		result.StoppedSessions != 2 || result.InvalidatedTickets != 2 {
		t.Fatalf("staff revocation result = %+v", result)
	}

	for i, tc := range cases {
		proof := AuthenticatedEndpoint{tc.device}
		_, ticketAudit := b.Redeem(t.Context(), tc.actor, proof, tickets[i].Token)
		_, grantAudit := b.Renew(t.Context(), tc.actor, proof, grants[i].Binding.ID)
		wantTicket, wantGrant := Allowed, Allowed
		if tc.revoked {
			wantTicket, wantGrant = InvalidTicket, InvalidSession
		}
		if ticketAudit.Outcome != wantTicket || grantAudit.Outcome != wantGrant {
			t.Fatalf("after staff revocation, redemption = %+v and renewal = %+v", ticketAudit, grantAudit)
		}
	}
	redeem(t, b, operator, enrolled(dest), connect(t, b, operator, dest))
}

func TestInvalidationWinsAgainstInFlightAuthorityReads(t *testing.T) {
	for _, invalidation := range []struct {
		name  string
		apply func(*Broker, Destination)
	}{
		{"destination stop", func(b *Broker, dest Destination) { b.Stop(dest) }},
		{"staff revocation", func(b *Broker, dest Destination) { b.RevokeStaff(dest.TenantID, operator) }},
	} {
		for _, action := range []string{"connect", "redeem", "renew"} {
			t.Run(invalidation.name+"/"+action, func(t *testing.T) {
				clock := &testClock{}
				entered, release := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				var block atomic.Bool
				b := NewBroker(authorityFunc(func(ctx context.Context, actor StaffID, dest Destination) (Snapshot, error) {
					if block.Load() {
						close(entered)
						select {
						case <-ctx.Done():
						case <-release:
						}
					}
					return currentSnapshot(clock, actor, dest), nil
				}), clock.now)

				device := enrolled(destination())
				grant := redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
				ticket := connect(t, b, operator, device.Destination)
				block.Store(true)
				done := make(chan Outcome, 1)
				go func() {
					var audit Audit
					switch action {
					case "connect":
						_, audit = b.Connect(t.Context(), operator, device.Destination)
					case "redeem":
						_, audit = b.Redeem(t.Context(), operator, AuthenticatedEndpoint{device}, ticket.Token)
					case "renew":
						_, audit = b.Renew(t.Context(), operator, AuthenticatedEndpoint{device}, grant.Binding.ID)
					}
					done <- audit.Outcome
				}()
				select {
				case <-entered:
				case outcome := <-done:
					t.Fatalf("in-flight %s finished before authority was read, outcome = %v", action, outcome)
				}
				invalidation.apply(b, device.Destination)
				unblock()
				if outcome := <-done; outcome != Stopped {
					t.Fatalf("in-flight %s after invalidation = %v", action, outcome)
				}
			})
		}
	}
}

func TestStalledAuthorityIsBoundedEvenWithoutCancellationSupport(t *testing.T) {
	clock := &testClock{}
	entered, release := make(chan struct{}, maxLookups), make(chan struct{})
	defer close(release)
	b := NewBroker(authorityFunc(func(ctx context.Context, actor StaffID, dest Destination) (Snapshot, error) {
		entered <- struct{}{}
		<-release
		return currentSnapshot(clock, actor, dest), nil
	}), clock.now)
	for range maxLookups {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan Outcome, 1)
		go func() {
			_, audit := b.Connect(ctx, operator, destination())
			done <- audit.Outcome
		}()
		<-entered
		cancel()
		if outcome := <-done; outcome != AuthorityUnavailable {
			t.Fatalf("cancelled authority result = %v", outcome)
		}
	}
	if _, audit := b.Connect(t.Context(), operator, destination()); audit.Outcome != AuthorityUnavailable {
		t.Fatalf("saturated authority result = %v", audit)
	}
	if len(b.tickets) != 0 || len(b.lookups) != maxLookups {
		t.Fatalf("stalled authority left %d tickets and %d in-flight reads", len(b.tickets), len(b.lookups))
	}
}

func TestAuthorityErrorRejectsAndRetiresGrant(t *testing.T) {
	clock := &testClock{}
	var unavailable atomic.Bool
	b := NewBroker(authorityFunc(func(_ context.Context, actor StaffID, dest Destination) (Snapshot, error) {
		s := currentSnapshot(clock, actor, dest)
		if unavailable.Load() {
			return s, errors.New("synthetic authority failure")
		}
		return s, nil
	}), clock.now)
	device := enrolled(destination())
	grant := redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
	unavailable.Store(true)
	proof := AuthenticatedEndpoint{device}
	if _, audit := b.Renew(t.Context(), operator, proof, grant.Binding.ID); audit.Outcome != AuthorityUnavailable {
		t.Fatalf("broken authority outcome = %v", audit)
	}
	unavailable.Store(false)
	if _, audit := b.Renew(t.Context(), operator, proof, grant.Binding.ID); audit.Outcome != InvalidSession {
		t.Fatalf("session revived after authority outage: %v", audit)
	}
}

func TestTicketAndSessionLimitsReclaimExpiredState(t *testing.T) {
	clock := &testClock{}
	b := brokerWithSnapshot(clock, nil)
	device := enrolled(destination())
	for range maxTickets {
		connect(t, b, operator, device.Destination)
	}
	if _, audit := b.Connect(t.Context(), operator, device.Destination); audit.Outcome != Capacity {
		t.Fatalf("ticket limit outcome = %v", audit)
	}
	clock.advance(time.Minute)
	for range maxSessions {
		redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
	}
	pending := connect(t, b, operator, device.Destination)
	if _, audit := b.Redeem(t.Context(), operator, AuthenticatedEndpoint{device}, pending.Token); audit.Outcome != Capacity {
		t.Fatalf("session limit outcome = %v", audit)
	}
	clock.advance(time.Minute)
	redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
	if len(b.sessions) != 1 || len(b.tickets) != 0 {
		t.Fatalf("reclaimed state has %d sessions and %d tickets", len(b.sessions), len(b.tickets))
	}
}
