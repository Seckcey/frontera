package main

import "time"

const (
	managedJoinWindow = 12 * time.Second
	managedStaffTTL   = 8 * time.Second
)

type managedIdentity struct {
	technician string
	business   string
	device     string
}

type managedSession struct {
	identity      managedIdentity
	staffDeadline time.Time
}

// managedMediaTransport never calls into the authorization broker. It shares
// the service lock and signaling lifecycle with the existing session protocol.
type managedMediaTransport struct {
	app      *service
	identity managedIdentity
}

func (transport managedMediaTransport) StartManagedMedia(deadline time.Time) (string, string, bool) {
	s := transport.app
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.closing || s.pairing != nil || len(s.sessions) >= maxSessions || !now.Before(deadline) {
		return "", "", false
	}
	id := randomToken(16)
	for s.sessions[id] != nil {
		id = randomToken(16)
	}
	joinDeadline := now.Add(managedJoinWindow)
	if deadline.Before(joinDeadline) {
		joinDeadline = deadline
	}
	current := &session{
		id: id, joinDeadline: joinDeadline, lifetime: deadline, iceServers: []iceServer{},
		managed: &managedSession{identity: transport.identity, staffDeadline: joinDeadline},
	}
	s.sessions[id] = current
	return id, current.seats[host].issueKey(), true
}

func (transport managedMediaTransport) ClaimManagedViewer(id string) (string, bool) {
	s := transport.app
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	current := s.availableManagedSession(id, now)
	if current == nil || current.phase != joining || current.seats[viewer].issued {
		return "", false
	}
	current.refreshManagedStaff(now)
	return current.seats[viewer].issueKey(), true
}

func (transport managedMediaTransport) RefreshManagedMedia(id string) bool {
	s := transport.app
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	current := s.availableManagedSession(id, now)
	if current == nil {
		return false
	}
	if current.seats[viewer].issued {
		current.refreshManagedStaff(now)
		if current.phase == active {
			s.sendLease(current, now)
		}
	}
	return current.phase < stopping
}

func (transport managedMediaTransport) StopManagedMedia(id string) {
	s := transport.app
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if current := s.availableManagedSession(id, now); current != nil {
		s.beginStop(current, "authorization_ended", now)
	}
}

func (s *service) availableManagedSession(id string, now time.Time) *session {
	current := s.sessions[id]
	if current == nil || current.managed == nil {
		return nil
	}
	s.checkExpiry(current, now)
	if current.phase >= stopping {
		return nil
	}
	return current
}

func (current *session) refreshManagedStaff(now time.Time) {
	current.managed.staffDeadline = now.Add(managedStaffTTL)
	if current.lifetime.Before(current.managed.staffDeadline) {
		current.managed.staffDeadline = current.lifetime
	}
}
