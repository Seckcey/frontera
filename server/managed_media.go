package main

import (
	"strconv"
	"strings"
	"time"
)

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
	assigned      bool
	staffDeadline time.Time
	stopReceipt   chan bool
}

// managedMediaTransport never calls into the authorization broker. It shares
// the service lock and signaling lifecycle with the existing session protocol.
type managedMediaTransport struct {
	app      *service
	identity managedIdentity
}

func (transport managedMediaTransport) StartManagedMedia(id string, deadline time.Time) (string, <-chan bool, bool) {
	return transport.startMedia(id, deadline, transport.identity, false)
}

func (transport managedMediaTransport) StartAssignedMedia(id string, deadline time.Time) (string, <-chan bool, bool) {
	identity := managedIdentity{technician: "Employee", business: "Work from home", device: "Assigned computer"}
	return transport.startMedia(id, deadline, identity, true)
}

func (transport managedMediaTransport) startMedia(id string, deadline time.Time, identity managedIdentity, assigned bool) (string, <-chan bool, bool) {
	s := transport.app
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.closing || s.pairing != nil || id == "" || s.sessions[id] != nil || len(s.sessions) >= maxSessions || !now.Before(deadline) {
		return "", nil, false
	}
	joinDeadline := now.Add(managedJoinWindow)
	if deadline.Before(joinDeadline) {
		joinDeadline = deadline
	}
	current := &session{
		id: id, joinDeadline: joinDeadline, lifetime: deadline, iceServers: []iceServer{},
		managed: &managedSession{identity: identity, assigned: assigned, staffDeadline: joinDeadline, stopReceipt: make(chan bool, 1)},
	}
	if s.relay != nil {
		current.iceServers = []iceServer{s.relay.issue(joinDeadline)}
	}
	s.sessions[id] = current
	return current.seats[host].issueKey(), current.managed.stopReceipt, true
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
	if !s.refreshManagedStaff(current, now) {
		return "", false
	}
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
		if !s.refreshManagedStaff(current, now) {
			return false
		}
		if current.phase == active {
			s.sendLease(current, now)
		}
	}
	return current.phase < stopping
}

func (transport managedMediaTransport) ManagedMediaActive(id string) bool {
	s := transport.app
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.availableManagedSession(id, time.Now())
	return current != nil && current.phase == active
}

func (transport managedMediaTransport) ExtendManagedMedia(id string, deadline time.Time) bool {
	s := transport.app
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	current := s.availableManagedSession(id, now)
	if current == nil || current.phase != active || !now.Before(deadline) {
		return false
	}
	// Only the signed device bound changes. Staff progress owns media leases.
	current.lifetime = deadline
	return true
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

func (s *service) refreshManagedStaff(current *session, now time.Time) bool {
	deadline := now.Add(managedStaffTTL)
	if current.lifetime.Before(deadline) {
		deadline = current.lifetime
	}
	if len(current.iceServers) != 0 && !s.relay.extendManagedCredential(current.iceServers[0].Username, deadline) {
		s.beginStop(current, "expired", now)
		return false
	}
	current.managed.staffDeadline = deadline
	return true
}

func (s *service) allowsManagedSDP(current *session, sdp string) bool {
	if current.managed == nil || len(current.iceServers) == 0 {
		return true
	}
	relay := s.relay
	username := current.iceServers[0].Username
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if !time.Now().Before(relay.creds[username].expires) {
		return false
	}
	found := false
	for _, line := range strings.Split(sdp, "\n") {
		attribute, ok := strings.CutPrefix(line, "a=")
		if !ok {
			continue
		}
		name, value, ok := strings.Cut(attribute, ":")
		if !strings.EqualFold(strings.TrimSpace(name), "candidate") {
			continue
		}
		if !ok || name != "candidate" {
			return false
		}
		fields := strings.Fields(value)
		if len(fields) < 8 || !strings.EqualFold(fields[2], "udp") || fields[4] != relay.bindIP.String() ||
			fields[6] != "typ" || fields[7] != "relay" {
			return false
		}
		port, err := strconv.Atoi(fields[5])
		allocation := relay.ports[port]
		if err != nil || allocation == nil || allocation.username != username {
			return false
		}
		found = true
	}
	return found
}
