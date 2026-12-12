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
}

type milepostRegistration struct {
	enrollment Enrollment
	expiresAt  time.Time
	superseded bool
	attempt    milepostAttempt
}

type milepostHandler struct {
	authorization []byte
	now           func() time.Time
	broker        *Broker
	media         MilepostMedia
	scope         MilepostScope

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
// Methods run under the handler lock and must never call back into the handler.
type MilepostMedia interface {
	StartManagedMedia(id string, deadline time.Time) (hostKey string, ok bool)
	ClaimManagedViewer(id string) (key string, ok bool)
	RefreshManagedMedia(id string) bool
	ManagedMediaActive(id string) bool
	ExtendManagedMedia(id string, deadline time.Time) bool
	StopManagedMedia(id string)
}

// MilepostScope limits a private media pilot to one destination and staff user.
type MilepostScope struct {
	Destination Destination
	StaffID     StaffID
}

func NewMilepostMediaHandler(secret string, media MilepostMedia, scopes ...MilepostScope) (http.Handler, error) {
	if media == nil {
		return nil, errors.New("Milepost media transport is required")
	}
	if len(scopes) > 1 || (len(scopes) == 1 && (!scopes[0].Destination.valid() || scopes[0].StaffID <= 0)) {
		return nil, errors.New("invalid Milepost media scope")
	}
	handler, err := newMilepostHandler(secret, time.Now)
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
	h.mu.Lock()
	defer h.mu.Unlock()
	unavailable := milepostResponse{State: "unavailable"}
	if ctx.Err() != nil {
		return unavailable
	}
	dest := request.enrollment.Destination
	if h.scope.StaffID != 0 && (dest != h.scope.Destination || (request.op != "poll" && request.actor != h.scope.StaffID)) {
		return unavailable
	}
	now := h.now()
	h.expire(now)
	online := h.online[dest]
	if online == nil {
		switch {
		case request.op == "status":
			return milepostResponse{State: "waiting"}
		case request.op == "poll" && len(h.online) < milepostMaxOnline:
			h.online[dest] = &milepostRegistration{
				enrollment: request.enrollment, expiresAt: now.Add(milepostOnlineLifetime),
			}
			return milepostResponse{State: "registered"}
		default:
			return unavailable
		}
	}
	if online.superseded {
		return unavailable
	}
	if request.enrollment.Generation != online.enrollment.Generation {
		// Generations are opaque. Retire authorization immediately and hold the
		// old pin only to its original deadline so late old polls cannot extend it.
		h.stop(online)
		online.superseded = true
		return unavailable
	}
	if request.op == "status" {
		return milepostResponse{State: "ready", Binding: hex.EncodeToString(online.enrollment.DeviceKeyHash[:])}
	}
	if request.enrollment != online.enrollment {
		return unavailable
	}

	attempt := &online.attempt
	switch request.op {
	case "poll":
		online.expiresAt = now.Add(milepostOnlineLifetime)
		if attempt.ticket.Token == "" {
			return milepostResponse{State: "registered"}
		}
		return milepostResponse{
			State: "challenge", StaffID: attempt.actor,
			Challenge: hex.EncodeToString(attempt.ticket.Challenge.SigningBytes()),
		}
	case "connect":
		if attempt.actor != 0 {
			return unavailable
		}
		var id [milepostAttemptBytes]byte
		rand.Read(id[:])
		if id == [milepostAttemptBytes]byte{} {
			return unavailable
		}
		ctx = context.WithValue(ctx, milepostAccessKey{}, request.milepostAccess)
		ticket, audit := h.broker.Connect(ctx, request.actor, dest)
		if audit.Outcome != Allowed {
			return unavailable
		}
		*attempt = milepostAttempt{id: id, actor: request.actor, role: request.role, ticket: ticket}
		return milepostResponse{State: "pending", Attempt: hex.EncodeToString(id[:])}
	case "prove", "prove_media":
		media := request.op == "prove_media"
		if attempt.ticket.Token == "" || attempt.actor != request.actor || (media && attempt.role != request.role) {
			return unavailable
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
					return unavailable
				}
				key, ok := h.media.StartManagedMedia(id, deadline)
				if !ok {
					h.stop(online)
					return unavailable
				}
				attempt.authorizedUntil = deadline
				attempt.mediaID = id
				attempt.mediaChallenge = grant.RenewalChallenge
				return milepostResponse{State: "authorized", Session: id, HostKey: key}
			}
			return milepostResponse{State: "authorized"}
		case InvalidDeviceProof:
			return unavailable
		default:
			h.stop(online)
			return unavailable
		}
	case "challenge_media", "renew_media":
		return h.applyMediaRenewal(ctx, online, request)
	case "progress", "stop", "viewer":
		if attempt.actor != request.actor || attempt.id != request.attempt {
			return unavailable
		}
		if request.op == "stop" {
			h.stop(online)
			return milepostResponse{State: "stopped"}
		}
		if request.op == "viewer" {
			if attempt.mediaID == "" || attempt.role != request.role {
				return unavailable
			}
			key, ok := h.media.ClaimManagedViewer(attempt.mediaID)
			if !ok {
				return unavailable
			}
			return milepostResponse{State: "authorized", Session: attempt.mediaID, ViewerKey: key}
		}
		if attempt.ticket.Token != "" {
			return milepostResponse{State: "pending"}
		}
		if attempt.mediaID != "" {
			if attempt.role != request.role {
				return unavailable
			}
			if !h.media.RefreshManagedMedia(attempt.mediaID) {
				h.stop(online)
				return unavailable
			}
		}
		return milepostResponse{State: "authorized"}
	default:
		return unavailable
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
		!now.Before(attempt.authorizedUntil) || !h.media.ExtendManagedMedia(attempt.mediaID, deviceDeadline) {
		h.stop(online)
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
		attempt := online.attempt
		if (attempt.ticket.Token != "" && !now.Before(attempt.ticket.ExpiresAt)) ||
			(!attempt.authorizedUntil.IsZero() && !now.Before(attempt.authorizedUntil)) {
			h.stop(online)
		}
	}
}

func (h *milepostHandler) stop(online *milepostRegistration) {
	if online.attempt.actor != 0 {
		if id := online.attempt.mediaID; id != "" {
			h.media.StopManagedMedia(id)
		}
		h.broker.Stop(online.enrollment.Destination)
		online.attempt = milepostAttempt{}
	}
}
