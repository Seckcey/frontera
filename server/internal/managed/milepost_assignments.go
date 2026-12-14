package managed

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	assignmentProofDomain = "frontera-employee-device-proof-v1\x00"
	assignmentFreshness   = 8 * time.Second
	maxAssignmentExpiry   = 253402300799 // 9999-12-31T23:59:59Z in Unix seconds.
)

type assignmentChallenge struct {
	operation  DeviceOperation
	authority  [sha256.Size]byte
	enrollment Enrollment
	session    [sessionIDBytes]byte
	nonce      [sha256.Size]byte
}

func (c assignmentChallenge) signingBytes() []byte {
	data := make([]byte, 0, len(assignmentProofDomain)+1+3*sha256.Size+4*8+sessionIDBytes)
	data = append(data, assignmentProofDomain...)
	data = append(data, byte(c.operation))
	data = append(data, c.authority[:]...)
	binding := c.enrollment
	for _, field := range [...]uint64{
		uint64(binding.TenantID), uint64(binding.ClientID), uint64(binding.AgentID), binding.Generation,
	} {
		data = binary.BigEndian.AppendUint64(data, field)
	}
	data = append(data, binding.DeviceKeyHash[:]...)
	data = append(data, c.session[:]...)
	return append(data, c.nonce[:]...)
}

type milepostAssignment struct {
	authority    [sha256.Size]byte
	expiresAt    time.Time
	freshUntil   time.Time
	pendingUntil time.Time
	hardUntil    time.Time
	challenge    assignmentChallenge
	timer        *time.Timer
}

func (r *milepostRequest) parseAssignmentFields(fields map[string]json.RawMessage) bool {
	if r.op == "wfh_poll" {
		return len(fields) == 6 && r.parsePublicKey(fields["public_key"])
	}
	if !unmarshalMilepostHex(fields["authority"], r.authority[:]) || r.authority == [sha256.Size]byte{} {
		return false
	}
	switch r.op {
	case "wfh_connect", "wfh_progress", "wfh_viewer", "wfh_stop":
		r.expiresAt = positiveMilepostID(fields["expires_at"])
		if r.expiresAt == 0 || r.expiresAt > maxAssignmentExpiry {
			return false
		}
		if r.op == "wfh_connect" {
			return len(fields) == 7
		}
		return len(fields) == 8 && unmarshalMilepostHex(fields["attempt"], r.attempt[:]) &&
			r.attempt != [milepostAttemptBytes]byte{}
	case "wfh_prove_media":
		return len(fields) == 8 && r.parsePublicKey(fields["public_key"]) &&
			unmarshalMilepostHex(fields["signature"], r.signature[:])
	case "wfh_challenge_media", "wfh_renew_media":
		if !r.parsePublicKey(fields["public_key"]) ||
			json.Unmarshal(fields["session"], &r.session) != nil || !validMilepostSession(r.session) {
			return false
		}
		if r.op == "wfh_challenge_media" {
			return len(fields) == 8
		}
		return len(fields) == 9 && unmarshalMilepostHex(fields["signature"], r.signature[:])
	default:
		return false
	}
}

func assignmentDeadline(online *milepostRegistration) time.Time {
	attempt := &online.attempt
	assignment := attempt.assignment
	deadline := earlier(earlier(assignment.expiresAt, assignment.freshUntil), online.expiresAt)
	if attempt.mediaID == "" {
		return earlier(earlier(deadline, assignment.pendingUntil), online.assignmentKeyUntil)
	}
	return earlier(deadline, attempt.authorizedUntil)
}

// A timer belongs to one assignment attempt. An already queued callback checks
// both the current attempt and its latest deadline before stopping anything.
func (h *milepostHandler) scheduleAssignment(online *milepostRegistration) {
	assignment := online.attempt.assignment
	delay := assignmentDeadline(online).Sub(h.now())
	if assignment.timer != nil {
		assignment.timer.Reset(delay)
		return
	}
	assignment.timer = time.AfterFunc(delay, func() {
		h.expireAssignment(online, assignment)
	})
}

func (h *milepostHandler) expireAssignment(online *milepostRegistration, assignment *milepostAssignment) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.online[online.enrollment.Destination] != online || online.attempt.assignment != assignment {
		return
	}
	now := h.now()
	if deadline := assignmentDeadline(online); now.Before(deadline) {
		assignment.timer.Reset(deadline.Sub(now))
		return
	}
	h.stop(online)
}

func assignmentResponse(state string, challenge assignmentChallenge) milepostResponse {
	return milepostResponse{
		State: state, Authority: hex.EncodeToString(challenge.authority[:]),
		Challenge: hex.EncodeToString(challenge.signingBytes()),
	}
}

func (h *milepostHandler) applyAssignment(ctx context.Context, online *milepostRegistration, request milepostRequest, now time.Time) (milepostResponse, <-chan bool) {
	unavailable := milepostResponse{State: "unavailable"}
	attempt := &online.attempt
	assignment := attempt.assignment
	switch request.op {
	case "wfh_poll":
		if request.enrollment != online.enrollment {
			return unavailable, nil
		}
		online.expiresAt = now.Add(milepostOnlineLifetime)
		online.assignmentKeyUntil = online.expiresAt
		if assignment != nil && attempt.mediaID == "" {
			return assignmentResponse("challenge", assignment.challenge), nil
		}
		return milepostResponse{State: "registered"}, nil
	case "wfh_connect":
		expiry := time.Unix(request.expiresAt, 0)
		if assignment != nil || attempt.actor != 0 || !now.Before(online.assignmentKeyUntil) || !now.Before(expiry) {
			return unavailable, nil
		}
		challenge := assignmentChallenge{
			operation: LaunchDeviceProof, authority: request.authority, enrollment: online.enrollment,
		}
		var id [milepostAttemptBytes]byte
		rand.Read(id[:])
		rand.Read(challenge.nonce[:])
		if id == [milepostAttemptBytes]byte{} || challenge.nonce == [sha256.Size]byte{} {
			return unavailable, nil
		}
		*attempt = milepostAttempt{id: id, assignment: &milepostAssignment{
			authority: request.authority, expiresAt: expiry, challenge: challenge,
			freshUntil: now.Add(assignmentFreshness), pendingUntil: now.Add(ticketLifetime), hardUntil: now.Add(sessionLifetime),
		}}
		online.receipt = milepostReceipt{}
		h.scheduleAssignment(online)
		return milepostResponse{State: "pending", Attempt: hex.EncodeToString(id[:])}, nil
	}

	if assignment == nil || subtle.ConstantTimeCompare(assignment.authority[:], request.authority[:]) != 1 {
		if request.op == "wfh_stop" {
			return h.claimStopReceipt(online, request)
		}
		return unavailable, nil
	}
	switch request.op {
	case "wfh_progress", "wfh_viewer", "wfh_stop":
		if attempt.id != request.attempt || assignment.expiresAt.Unix() != request.expiresAt {
			return unavailable, nil
		}
		if request.op == "wfh_stop" {
			return h.finishAssignmentStop(online)
		}
		if request.op == "wfh_viewer" {
			if attempt.mediaID == "" {
				return unavailable, nil
			}
			key, ok := h.media.ClaimManagedViewer(attempt.mediaID)
			if !ok || !h.refreshAssignment(ctx, online) {
				return unavailable, nil
			}
			return milepostResponse{State: "authorized", Session: attempt.mediaID, ViewerKey: key}, nil
		}
		if attempt.mediaID != "" && !h.media.RefreshManagedMedia(attempt.mediaID) {
			h.retireEndedMedia(ctx, online, assignmentDeadline(online))
			return unavailable, nil
		}
		if !h.refreshAssignment(ctx, online) {
			return unavailable, nil
		}
		if attempt.mediaID == "" {
			return milepostResponse{State: "pending"}, nil
		}
		return milepostResponse{State: "authorized"}, nil
	case "wfh_prove_media", "wfh_challenge_media", "wfh_renew_media":
		if request.enrollment != online.enrollment {
			return unavailable, nil
		}
		return h.applyAssignmentProof(ctx, online, request), nil
	default:
		return unavailable, nil
	}
}

func (h *milepostHandler) refreshAssignment(ctx context.Context, online *milepostRegistration) bool {
	now := h.now()
	if ctx.Err() != nil || !now.Before(assignmentDeadline(online)) {
		h.stop(online)
		return false
	}
	online.attempt.assignment.freshUntil = now.Add(assignmentFreshness)
	h.scheduleAssignment(online)
	return true
}

func (h *milepostHandler) finishAssignmentStop(online *milepostRegistration) (milepostResponse, <-chan bool) {
	media, receipt := online.attempt.mediaID != "", online.attempt.stopReceipt
	h.stop(online)
	if media {
		return milepostResponse{State: "stop_unconfirmed"}, receipt
	}
	return milepostResponse{State: "stopped"}, nil
}

func (h *milepostHandler) applyAssignmentProof(ctx context.Context, online *milepostRegistration, request milepostRequest) milepostResponse {
	unavailable := milepostResponse{State: "unavailable"}
	attempt := &online.attempt
	assignment := attempt.assignment
	launch := request.op == "wfh_prove_media"
	if launch {
		if attempt.mediaID != "" {
			return unavailable
		}
	} else {
		if attempt.mediaID == "" || attempt.mediaID != request.session || !h.media.ManagedMediaActive(attempt.mediaID) {
			return unavailable
		}
		if request.op == "wfh_challenge_media" {
			if ctx.Err() != nil || !h.now().Before(assignmentDeadline(online)) {
				h.stop(online)
				return unavailable
			}
			return assignmentResponse("renewal", assignment.challenge)
		}
	}
	proof := DeviceProof{PublicKey: request.publicKey[:], Signature: request.signature[:]}
	if !proof.verifiesTranscript(online.enrollment.DeviceKeyHash, assignment.challenge.signingBytes()) {
		return unavailable
	}
	now := h.now()
	if ctx.Err() != nil || !now.Before(assignmentDeadline(online)) {
		h.stop(online)
		return unavailable
	}
	next := assignment.challenge
	next.operation = RenewDeviceProof
	rand.Read(next.nonce[:])
	if next.nonce == [sha256.Size]byte{} || next.nonce == assignment.challenge.nonce {
		h.stop(online)
		return unavailable
	}
	grantCap := earlier(assignment.expiresAt, assignment.hardUntil)
	if launch {
		rand.Read(next.session[:])
		if next.session == [sessionIDBytes]byte{} {
			h.stop(online)
			return unavailable
		}
		session := base64.RawURLEncoding.EncodeToString(next.session[:])
		deadline := earlier(earlier(online.expiresAt, online.assignmentKeyUntil), grantCap)
		key, receipt, ok := h.assignments.StartAssignedMedia(session, deadline)
		if !ok {
			h.stop(online)
			return unavailable
		}
		attempt.mediaID, attempt.stopReceipt, attempt.authorizedUntil = session, receipt, deadline
		if ctx.Err() != nil || !h.now().Before(assignmentDeadline(online)) {
			h.stop(online)
			return unavailable
		}
		assignment.challenge = next
		h.scheduleAssignment(online)
		return milepostResponse{State: "authorized", Session: session, HostKey: key}
	}

	registrationDue := now.Add(milepostOnlineLifetime)
	deadline := earlier(registrationDue, grantCap)
	if !h.media.ExtendManagedMedia(attempt.mediaID, deadline) {
		h.retireEndedMedia(ctx, online, assignmentDeadline(online))
		return unavailable
	}
	if ctx.Err() != nil || !h.now().Before(assignmentDeadline(online)) {
		h.stop(online)
		return unavailable
	}
	online.expiresAt, online.assignmentKeyUntil = registrationDue, registrationDue
	attempt.authorizedUntil, assignment.challenge = deadline, next
	h.scheduleAssignment(online)
	return milepostResponse{State: "renewed"}
}
