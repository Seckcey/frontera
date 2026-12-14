package managed

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"
)

const (
	milepostOnlineLifetime = 45 * time.Second
	milepostStopWait       = 3500 * time.Millisecond
	milepostMaxOnline      = 1024
)

type milepostAccess struct {
	actor      StaffID
	role       Role
	enrollment Enrollment
}

type milepostAccessKey struct{}

type milepostAuthority struct {
	now func() time.Time
}

func (a milepostAuthority) CurrentAccess(ctx context.Context, actor StaffID, dest Destination) (Snapshot, error) {
	access, ok := ctx.Value(milepostAccessKey{}).(milepostAccess)
	if !ok || access.actor != actor || access.enrollment.Destination != dest {
		return Snapshot{}, errors.New("missing current Milepost authority")
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	now := a.now()
	return Snapshot{
		Staff: StaffState{
			ID: actor, TenantID: dest.TenantID, Role: access.role, Identity: StateActive, Membership: StateActive,
			TenantScope: ScopeAllowed, ClientScope: ScopeAllowed, AgentScope: ScopeAllowed,
		},
		Endpoint: EndpointState{
			Enrollment: access.enrollment, Tenant: StateActive, Client: StateActive, Device: StateActive, Status: StateActive,
		},
		CheckedAt:  now,
		ValidUntil: now.Add(grantLifetime),
	}, nil
}

type milepostAttempt struct {
	id              [milepostAttemptBytes]byte
	actor           StaffID
	role            Role
	ticket          LaunchTicket
	authorizedUntil time.Time
	mediaID         string
	mediaChallenge  DeviceChallenge
	stopReceipt     <-chan bool
	assignment      *milepostAssignment
}

type milepostRegistration struct {
	enrollment         Enrollment
	expiresAt          time.Time
	assignmentKeyUntil time.Time
	superseded         bool
	attempt            milepostAttempt
	receipt            milepostReceipt
}

type milepostHandler struct {
	authorization []byte
	now           func() time.Time
	broker        *Broker
	media         MilepostMedia
	scope         MilepostScope
	assignments   assignmentMedia

	mu     sync.Mutex
	online map[Destination]*milepostRegistration
}

// NewMilepostHandler accepts one-shot attestations from the private Milepost
// adapter. The trusted caller authenticates the operation and resolves the live
// endpoint and, if present, staff access before sending each request.
func NewMilepostHandler(secret string) (http.Handler, error) {
	handler, err := newMilepostHandler(secret, time.Now)
	if err != nil {
		return nil, err
	}
	return handler, nil
}

// MilepostMedia connects an opted-in adapter to an in-process signaling service.
// Methods run under the handler lock and must never wait for a receipt or call
// back into the handler. The receive-only channel carries one media finish result.
type MilepostMedia interface {
	StartManagedMedia(id string, deadline time.Time) (hostKey string, stopReceipt <-chan bool, ok bool)
	ClaimManagedViewer(id string) (key string, ok bool)
	RefreshManagedMedia(id string) bool
	ManagedMediaActive(id string) bool
	ExtendManagedMedia(id string, deadline time.Time) bool
	StopManagedMedia(id string)
}

// An assignment-capable transport must mark the media as employee-owned before
// issuing either credential. Other lifecycle methods stay common.
type assignmentMedia interface {
	StartAssignedMedia(id string, deadline time.Time) (hostKey string, stopReceipt <-chan bool, ok bool)
}

// MilepostScope limits a private media pilot to one destination and staff user.
type MilepostScope struct {
	Destination Destination
	StaffID     StaffID
}

func NewMilepostMediaHandler(secret string, media MilepostMedia, scopes ...MilepostScope) (http.Handler, error) {
	return newMilepostMediaHandler(secret, media, time.Now, scopes)
}

// NewMilepostMediaHandlerWithAssignments additionally permits assignment
// attestations for exactly the pinned destination. Staff retain their own pin.
func NewMilepostMediaHandlerWithAssignments(secret string, media MilepostMedia, scope MilepostScope) (http.Handler, error) {
	assignments, ok := media.(assignmentMedia)
	if !ok {
		return nil, errors.New("Milepost assignment media transport is required")
	}
	handler, err := newMilepostMediaHandler(secret, media, time.Now, []MilepostScope{scope})
	if err != nil {
		return nil, err
	}
	handler.assignments = assignments
	return handler, nil
}

func newMilepostMediaHandler(secret string, media MilepostMedia, clock func() time.Time, scopes []MilepostScope) (*milepostHandler, error) {
	if media == nil {
		return nil, errors.New("Milepost media transport is required")
	}
	if len(scopes) > 1 || (len(scopes) == 1 && (!scopes[0].Destination.valid() || scopes[0].StaffID <= 0)) {
		return nil, errors.New("invalid Milepost media scope")
	}
	handler, err := newMilepostHandler(secret, clock)
	if err != nil {
		return nil, err
	}
	handler.media = media
	if len(scopes) == 1 {
		handler.scope = scopes[0]
	}
	return handler, nil
}

func newMilepostHandler(secret string, clock func() time.Time) (*milepostHandler, error) {
	var raw [milepostSecretBytes]byte
	if !decodeMilepostHex(secret, raw[:]) || raw == [milepostSecretBytes]byte{} {
		return nil, errors.New("invalid Milepost adapter secret")
	}
	return &milepostHandler{
		authorization: []byte("Bearer " + secret),
		now:           clock,
		broker:        NewBroker(milepostAuthority{now: clock}, clock),
		online:        make(map[Destination]*milepostRegistration),
	}, nil
}

func (h *milepostHandler) apply(ctx context.Context, request milepostRequest) milepostResponse {
	response, receipt := h.applyLocked(ctx, request)
	if receipt == nil {
		return response
	}
	ctx, cancel := context.WithTimeout(ctx, milepostStopWait)
	defer cancel()
	select {
	case confirmed := <-receipt:
		if confirmed && ctx.Err() == nil {
			response.State = "stop_confirmed"
		}
	case <-ctx.Done():
	}
	return response
}

func (h *milepostHandler) applyLocked(ctx context.Context, request milepostRequest) (milepostResponse, <-chan bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	unavailable := milepostResponse{State: "unavailable"}
	if request.op != "stop" && request.op != "wfh_stop" && ctx.Err() != nil {
		return unavailable, nil
	}
	dest := request.enrollment.Destination
	assignment := request.assignmentOperation()
	if (assignment && h.assignments == nil) || (h.scope.StaffID != 0 &&
		(dest != h.scope.Destination || (!assignment && request.op != "poll" && request.actor != h.scope.StaffID))) {
		return unavailable, nil
	}
	now := h.now()
	h.expire(now)
	online := h.online[dest]
	if online == nil {
		switch {
		case request.op == "status":
			return milepostResponse{State: "waiting"}, nil
		case (request.op == "poll" || request.op == "wfh_poll") && len(h.online) < milepostMaxOnline:
			registered := &milepostRegistration{
				enrollment: request.enrollment, expiresAt: now.Add(milepostOnlineLifetime),
			}
			if assignment {
				registered.assignmentKeyUntil = registered.expiresAt
			}
			h.online[dest] = registered
			return milepostResponse{State: "registered"}, nil
		default:
			return unavailable, nil
		}
	}
	if online.superseded {
		return unavailable, nil
	}
	if request.enrollment.Generation != online.enrollment.Generation {
		// Generations are opaque. Retire authorization immediately and hold the
		// old pin only to its original deadline so late old polls cannot extend it.
		h.stop(online)
		online.superseded = true
		return unavailable, nil
	}
	if request.op == "status" {
		return milepostResponse{State: "ready", Binding: hex.EncodeToString(online.enrollment.DeviceKeyHash[:])}, nil
	}
	if assignment {
		return h.applyAssignment(ctx, online, request, now)
	}
	if request.enrollment != online.enrollment {
		return unavailable, nil
	}

	attempt := &online.attempt
	switch request.op {
	case "poll":
		online.expiresAt = now.Add(milepostOnlineLifetime)
		if attempt.ticket.Token == "" {
			return milepostResponse{State: "registered"}, nil
		}
		return milepostResponse{
			State: "challenge", StaffID: attempt.actor,
			Challenge: hex.EncodeToString(attempt.ticket.Challenge.SigningBytes()),
		}, nil
	case "connect":
		if attempt.actor != 0 || attempt.assignment != nil {
			return unavailable, nil
		}
		var id [milepostAttemptBytes]byte
		rand.Read(id[:])
		if id == [milepostAttemptBytes]byte{} {
			return unavailable, nil
		}
		ctx = context.WithValue(ctx, milepostAccessKey{}, request.milepostAccess)
		ticket, audit := h.broker.Connect(ctx, request.actor, dest)
		if audit.Outcome != Allowed {
			return unavailable, nil
		}
		*attempt = milepostAttempt{id: id, actor: request.actor, role: request.role, ticket: ticket}
		online.receipt = milepostReceipt{}
		return milepostResponse{State: "pending", Attempt: hex.EncodeToString(id[:])}, nil
	case "prove", "prove_media":
		media := request.op == "prove_media"
		if attempt.ticket.Token == "" || attempt.actor != request.actor || (media && attempt.role != request.role) {
			return unavailable, nil
		}
		ctx = context.WithValue(ctx, milepostAccessKey{}, request.milepostAccess)
		grant, audit := h.broker.Redeem(ctx, request.actor, attempt.ticket.Token, DeviceProof{
			PublicKey: request.publicKey[:], Signature: request.signature[:],
		})
		switch audit.Outcome {
		case Allowed:
			attempt.ticket = LaunchTicket{}
			attempt.authorizedUntil = grant.ExpiresAt
			if media {
				deadline := earlier(online.expiresAt, grant.ExpiresAt)
				id := grant.Binding.ID
				if !validMilepostSession(id) {
					h.stop(online)
					return unavailable, nil
				}
				key, receipt, ok := h.media.StartManagedMedia(id, deadline)
				if !ok {
					h.stop(online)
					return unavailable, nil
				}
				attempt.authorizedUntil = deadline
				attempt.mediaID = id
				attempt.mediaChallenge = grant.RenewalChallenge
				attempt.stopReceipt = receipt
				return milepostResponse{State: "authorized", Session: id, HostKey: key}, nil
			}
			return milepostResponse{State: "authorized"}, nil
		case InvalidDeviceProof:
			return unavailable, nil
		default:
			h.stop(online)
			return unavailable, nil
		}
	case "challenge_media", "renew_media":
		return h.applyMediaRenewal(ctx, online, request), nil
	case "progress", "stop", "viewer":
		if attempt.actor != request.actor || attempt.id != request.attempt ||
			(attempt.mediaID != "" && attempt.role != request.role) {
			if request.op == "stop" {
				return h.claimStopReceipt(online, request)
			}
			return unavailable, nil
		}
		if request.op == "stop" {
			media, receipt := attempt.mediaID != "", attempt.stopReceipt
			h.stop(online)
			if media {
				return milepostResponse{State: "stop_unconfirmed"}, receipt
			}
			return milepostResponse{State: "stopped"}, nil
		}
		if request.op == "viewer" {
			if attempt.mediaID == "" {
				return unavailable, nil
			}
			key, ok := h.media.ClaimManagedViewer(attempt.mediaID)
			if !ok {
				return unavailable, nil
			}
			return milepostResponse{State: "authorized", Session: attempt.mediaID, ViewerKey: key}, nil
		}
		if attempt.ticket.Token != "" {
			return milepostResponse{State: "pending"}, nil
		}
		if attempt.mediaID != "" {
			if !h.media.RefreshManagedMedia(attempt.mediaID) {
				h.retireEndedMedia(ctx, online, earlier(online.expiresAt, attempt.authorizedUntil))
				return unavailable, nil
			}
		}
		return milepostResponse{State: "authorized"}, nil
	default:
		return unavailable, nil
	}
}

func (h *milepostHandler) applyMediaRenewal(ctx context.Context, online *milepostRegistration, request milepostRequest) milepostResponse {
	unavailable := milepostResponse{State: "unavailable"}
	attempt := &online.attempt
	if attempt.mediaID == "" || attempt.mediaID != request.session || attempt.actor != request.actor ||
		attempt.role != request.role || !h.media.ManagedMediaActive(attempt.mediaID) {
		return unavailable
	}
	if request.op == "challenge_media" {
		return milepostResponse{
			State: "renewal", StaffID: attempt.actor, Challenge: hex.EncodeToString(attempt.mediaChallenge.SigningBytes()),
		}
	}

	ctx = context.WithValue(ctx, milepostAccessKey{}, request.milepostAccess)
	grant, audit := h.broker.Renew(ctx, request.actor, attempt.mediaID, DeviceProof{
		PublicKey: request.publicKey[:], Signature: request.signature[:],
	})
	if audit.Outcome == InvalidDeviceProof {
		return unavailable
	}
	now := h.now()
	registrationDeadline := now.Add(milepostOnlineLifetime)
	deviceDeadline := earlier(registrationDeadline, grant.ExpiresAt)
	if audit.Outcome != Allowed || ctx.Err() != nil || !now.Before(online.expiresAt) ||
		!now.Before(attempt.authorizedUntil) {
		h.stop(online)
		return unavailable
	}
	if !h.media.ExtendManagedMedia(attempt.mediaID, deviceDeadline) {
		h.retireEndedMedia(ctx, online, earlier(online.expiresAt, attempt.authorizedUntil))
		return unavailable
	}
	online.expiresAt = registrationDeadline
	attempt.authorizedUntil = deviceDeadline
	attempt.mediaChallenge = grant.RenewalChallenge
	return milepostResponse{State: "renewed"}
}

func (h *milepostHandler) expire(now time.Time) {
	for dest, online := range h.online {
		if !now.Before(online.expiresAt) {
			h.stop(online)
			delete(h.online, dest)
			continue
		}
		if online.receipt.result != nil && !now.Before(online.receipt.until) {
			online.receipt = milepostReceipt{}
		}
		attempt := online.attempt
		if (attempt.assignment != nil && !now.Before(assignmentDeadline(online))) ||
			(attempt.ticket.Token != "" && !now.Before(attempt.ticket.ExpiresAt)) ||
			(!attempt.authorizedUntil.IsZero() && !now.Before(attempt.authorizedUntil)) {
			h.stop(online)
		}
	}
}

func (h *milepostHandler) stop(online *milepostRegistration) {
	attempt := &online.attempt
	if id := attempt.mediaID; id != "" {
		h.media.StopManagedMedia(id)
	}
	if attempt.actor != 0 {
		h.broker.Stop(online.enrollment.Destination)
	}
	if attempt.assignment != nil && attempt.assignment.timer != nil {
		attempt.assignment.timer.Stop()
	}
	*attempt = milepostAttempt{}
	online.receipt = milepostReceipt{}
}
