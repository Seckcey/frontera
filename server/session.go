package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"time"
)

type participant int

const (
	host participant = iota
	viewer
)

type phase int

const (
	joining phase = iota
	awaitingOffer
	awaitingAnswer
	active
	stopping
	finished
)

type sessionTiming struct {
	join     time.Duration
	lifetime time.Duration
	lease    time.Duration
	renew    time.Duration
	receipt  time.Duration
}

type seat struct {
	keyHash  [sha256.Size]byte
	issued   bool
	consumed bool
	peer     *peer
}

type session struct {
	id           string
	phase        phase
	seats        [2]seat
	joinDeadline time.Time
	lifetime     time.Time
	iceServers   []iceServer
	pairCodeHash [sha256.Size]byte
	managed      *managedSession

	offerPin      string
	answerPin     string
	seq           uint64
	leaseDeadline time.Time
	nextRenewal   time.Time
	stopDeadline  time.Time
	stopReason    string
}

func tokenSize(size int) int { return base64.RawURLEncoding.EncodedLen(size) }

func randomToken(size int) string {
	data := make([]byte, size)
	rand.Read(data)
	return base64.RawURLEncoding.EncodeToString(data)
}

func (seat *seat) issueKey() string {
	key := randomToken(32)
	seat.keyHash = sha256.Sum256([]byte(key))
	seat.issued = true
	return key
}

func (s *service) newInvitation(now time.Time, relayRequested bool) (any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || len(s.sessions) >= maxSessions {
		return nil, false
	}
	id := randomToken(16)
	for s.sessions[id] != nil {
		id = randomToken(16)
	}
	current := &session{
		id: id, joinDeadline: now.Add(s.timing.join), lifetime: now.Add(s.timing.lifetime), iceServers: []iceServer{},
	}
	hostKey := current.seats[host].issueKey()
	var pairCode string
	if s.pairing != nil {
		var ok bool
		pairCode, ok = s.pairing.issueCode(current)
		if !ok {
			return nil, false
		}
	}
	if relayRequested {
		current.iceServers = []iceServer{s.relay.issue(current.lifetime)}
	}
	s.sessions[id] = current
	if s.pairing != nil {
		return pairedInvitation{
			ID: id, HostKey: hostKey, Relay: true, PairCode: pairCode, ViewerOrigin: s.pairing.config.origin.String(),
		}, true
	}
	return invitation{
		ID: id, HostKey: hostKey, ViewerKey: current.seats[viewer].issueKey(), Relay: relayRequested,
		ICEServers: current.iceServers,
	}, true
}

func (s *service) apply(p *peer, cmd command) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.closed {
		return false
	}
	now := time.Now()
	if p.session == nil {
		if cmd.kind == "join" && s.join(p, cmd, now) {
			return true
		}
		s.rejectLocked(p, "invalid or expired invitation", now)
		return false
	}
	session := p.session
	s.checkExpiry(session, now)
	if p.closed {
		return false
	}
	switch cmd.kind {
	case "offer":
		if p.role == viewer && session.phase == awaitingOffer && s.allowsManagedSDP(session, cmd.sdp) {
			session.offerPin = cmd.fingerprint
			session.phase = awaitingAnswer
			session.seats[host].peer.send(signalMessage{Type: "offer", SDP: cmd.sdp})
			return true
		}
	case "answer":
		if p.role == host && session.phase == awaitingAnswer && session.offerPin != cmd.fingerprint && s.allowsManagedSDP(session, cmd.sdp) {
			session.answerPin = cmd.fingerprint
			session.phase = active
			session.seats[viewer].peer.send(signalMessage{Type: "answer", SDP: cmd.sdp})
			s.sendLease(session, now)
			return true
		}
	case "decline":
		if p.role == host && session.phase == awaitingAnswer {
			s.beginStop(session, "declined", now)
			return true
		}
	case "interrupt", "stop":
		if !p.requestedStop {
			p.requestedStop = true
			reason := "interrupted"
			if cmd.kind == "stop" {
				reason = "host_stopped"
				if p.role == viewer {
					reason = "viewer_stopped"
				}
			}
			s.beginStop(session, reason, now)
			return true
		}
	case "stopped":
		if p.role == host && session.seats[host].peer == p && session.phase == stopping && now.Before(session.stopDeadline) {
			s.finish(session, true)
			return false
		}
	}
	s.rejectLocked(p, "message is out of order or is not allowed for this role", now)
	return false
}

// State transitions and peer notification run under the service lock.
func (s *service) join(p *peer, cmd command, now time.Time) bool {
	role := host
	switch cmd.role {
	case "host":
	case "viewer":
		role = viewer
	default:
		return false
	}
	if ((p.scope == hostSocket || p.scope == managedHostSocket) && role != host) ||
		((p.scope == viewerSocket || p.scope == managedViewerSocket || p.scope == assignedViewerSocket) && role != viewer) {
		return false
	}
	session := s.sessions[cmd.id]
	if s.closing || session == nil || session.phase != joining || !now.Before(session.joinDeadline) {
		return false
	}
	managedScope := p.scope == managedSocket || p.scope == managedHostSocket || p.scope == managedViewerSocket || p.scope == assignedViewerSocket
	if managedScope != (session.managed != nil) {
		return false
	}
	if managed := session.managed; managed != nil {
		if (p.scope == managedViewerSocket && managed.assigned) || (p.scope == assignedViewerSocket && !managed.assigned) {
			return false
		}
		if !now.Before(managed.staffDeadline) {
			s.beginStop(session, "expired", now)
			return false
		}
	}
	seat := &session.seats[role]
	hash := sha256.Sum256([]byte(cmd.key))
	if !seat.issued || seat.consumed || subtle.ConstantTimeCompare(hash[:], seat.keyHash[:]) != 1 {
		return false
	}
	seat.consumed = true
	seat.keyHash = [sha256.Size]byte{}
	seat.peer = p
	p.session = session
	p.role = role
	technician, business, device := "Alex Morgan", "8 West Lab", "DEMO-PC"
	if managed := session.managed; managed != nil {
		technician, business, device = managed.identity.technician, managed.identity.business, managed.identity.device
	}
	p.send(joinedMessage{
		Type: "joined", ID: session.id, Role: cmd.role,
		Technician: technician, Business: business, Device: device,
		Relay: len(session.iceServers) != 0, ICEServers: session.iceServers,
	})
	if session.seats[host].peer != nil && session.seats[viewer].peer != nil {
		session.phase = awaitingOffer
		session.broadcast(signalMessage{Type: "ready"})
	}
	return true
}

func (session *session) broadcast(message any) {
	for _, seat := range session.seats {
		seat.peer.send(message)
	}
}

func (s *service) sendLease(session *session, now time.Time) {
	ttl := min(s.timing.lease, session.lifetime.Sub(now))
	if managed := session.managed; managed != nil {
		ttl = min(ttl, managed.staffDeadline.Sub(now))
	}
	ttl = ttl.Truncate(time.Millisecond)
	if ttl <= 0 {
		s.beginStop(session, "expired", now)
		return
	}
	session.seq++
	session.leaseDeadline = now.Add(ttl)
	session.nextRenewal = now.Add(s.timing.renew)
	if ttl < s.timing.lease {
		session.nextRenewal = session.leaseDeadline
	}
	session.broadcast(leaseMessage{
		Type: "lease", ID: session.id, Seq: session.seq, TTLMillis: ttl.Milliseconds(),
		OfferFingerprint: session.offerPin, AnswerFingerprint: session.answerPin,
	})
}

func (s *service) beginStop(session *session, reason string, now time.Time) {
	if session.phase >= stopping {
		return
	}
	session.phase = stopping
	session.stopReason = reason
	session.stopDeadline = now.Add(s.timing.receipt)
	if session.managed != nil {
		for i := range session.seats {
			session.seats[i].issued = false
			session.seats[i].keyHash = [sha256.Size]byte{}
		}
	}
	if s.pairing != nil {
		s.pairing.revokeCode(session)
	}
	if len(session.iceServers) != 0 {
		s.relay.revoke(session.iceServers[0].Username)
	}
	session.broadcast(signalMessage{Type: "stop", Reason: reason})
	if session.seats[host].peer == nil {
		s.finish(session, false)
	}
}

func (s *service) finish(session *session, confirmed bool) {
	if session.phase != stopping {
		return
	}
	session.phase = finished
	session.broadcast(endedMessage{Type: "ended", Confirmed: confirmed, Reason: session.stopReason})
	for i := range session.seats {
		if p := session.seats[i].peer; p != nil {
			p.closeQueue()
			session.seats[i].peer = nil
		}
	}
	delete(s.sessions, session.id)
	if session.managed != nil {
		select {
		case session.managed.stopReceipt <- confirmed:
		default:
		}
	}
}

func (s *service) reject(p *peer, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rejectLocked(p, message, time.Now())
}

func (s *service) rejectLocked(p *peer, message string, now time.Time) {
	p.send(signalMessage{Type: "error", Message: message})
	s.disconnectLocked(p, now)
}

func (s *service) disconnect(p *peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.disconnectLocked(p, time.Now())
}

func (s *service) disconnectLocked(p *peer, now time.Time) {
	if p.closed {
		return
	}
	session := p.session
	p.closeQueue()
	if session == nil {
		return
	}
	session.seats[p.role].peer = nil
	if session.phase == stopping {
		if p.role == host {
			s.finish(session, false)
		}
		return
	}
	reason := "host_disconnected"
	if p.role == viewer {
		reason = "viewer_disconnected"
	}
	s.beginStop(session, reason, now)
}

func (s *service) checkExpiry(session *session, now time.Time) {
	if session.managed != nil && session.phase < stopping && !now.Before(session.managed.staffDeadline) {
		s.beginStop(session, "expired", now)
		return
	}
	switch session.phase {
	case joining, awaitingOffer, awaitingAnswer:
		if !now.Before(session.joinDeadline) || !now.Before(session.lifetime) {
			s.beginStop(session, "expired", now)
		}
	case active:
		if !now.Before(session.leaseDeadline) || !now.Before(session.lifetime) {
			s.beginStop(session, "expired", now)
		}
	case stopping:
		if !now.Before(session.stopDeadline) {
			s.finish(session, false)
		}
	}
}

func (s *service) maintain(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			now := time.Now()
			for _, session := range s.sessions {
				s.checkExpiry(session, now)
				if session.phase == active && session.managed == nil && !now.Before(session.nextRenewal) {
					s.sendLease(session, now)
				}
			}
			if s.pairing != nil {
				s.pairing.expireCodes(now)
			}
			s.mu.Unlock()
		}
	}
}

func (s *service) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closing = true
	now := time.Now()
	for _, session := range s.sessions {
		s.beginStop(session, "service_shutdown", now)
	}
}
