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
	ticket          LaunchTicket
	authorizedUntil time.Time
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
	now := h.now()
	h.expire(now)
	dest := request.enrollment.Destination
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
		*attempt = milepostAttempt{id: id, actor: request.actor, ticket: ticket}
		return milepostResponse{State: "pending", Attempt: hex.EncodeToString(id[:])}
	case "prove":
		if attempt.ticket.Token == "" || attempt.actor != request.actor {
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
			return milepostResponse{State: "authorized"}
		case InvalidDeviceProof:
			return unavailable
		default:
			h.stop(online)
			return unavailable
		}
	case "progress", "stop":
		if attempt.actor != request.actor || attempt.id != request.attempt {
			return unavailable
		}
		if request.op == "stop" {
			h.stop(online)
			return milepostResponse{State: "stopped"}
		}
		if attempt.ticket.Token != "" {
			return milepostResponse{State: "pending"}
		}
		return milepostResponse{State: "authorized"}
	default:
		return unavailable
	}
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
		h.broker.Stop(online.enrollment.Destination)
		online.attempt = milepostAttempt{}
	}
}
