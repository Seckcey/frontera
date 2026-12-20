package managed

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/Seckcey/frontera/server/internal/tunnel"
)

const staffTunnelPendingLeaseLifetime = 15 * time.Second

type staffTunnelAdmission struct {
	fleet      bool
	lease      [staffTunnelKeyBytes]byte
	openNonce  [staffTunnelKeyBytes]byte
	enrollment Enrollment
	payload    tunnel.Payload            // What these parts speak. Nothing under this admission ever has another one.
	candidate  [staffTunnelKeyBytes]byte // The PC's installed parts, as Milepost has approved them.
}

func (a staffTunnelAdmission) onlineLifetime() time.Duration {
	if a.fleet {
		return fleetOnlineLifetime
	}
	return milepostOnlineLifetime
}

func (a staffTunnelAdmission) matches(enrollment Enrollment, lease [staffTunnelKeyBytes]byte) bool {
	return a.lease == lease && a.enrollment == enrollment
}

type staffTunnelPendingLease struct {
	staffTunnelAdmission
	until time.Time
}

func (h *StaffTunnelHandler) applyRegistrationOpen(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}
	var lease [staffTunnelKeyBytes]byte
	if _, err := rand.Read(lease[:]); err != nil || lease == ([staffTunnelKeyBytes]byte{}) {
		return unavailable
	}
	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	now := h.now()
	work := h.expireTimestampsLocked(now)
	resp := h.openRegistrationLocked(req, lease, now)
	h.mu.Unlock()
	h.runRetireWork(work)
	return resp
}

func (h *StaffTunnelHandler) openRegistrationLocked(req staffTunnelRequest, lease [staffTunnelKeyBytes]byte, now time.Time) staffTunnelResponse {
	var admission staffTunnelAdmission
	switch {
	case h.online != nil:
		if !h.online.superseded {
			admission = h.online.staffTunnelAdmission
		}
	case h.pendingLease != nil:
		admission = h.pendingLease.staffTunnelAdmission
	case !h.registrationSettlingLocked() && (h.retiredLease.enrollment != req.enrollment || h.retiredLease.openNonce != req.nonce):
		admission = staffTunnelAdmission{fleet: req.fleet, lease: lease, openNonce: req.nonce, enrollment: req.enrollment, payload: req.payload, candidate: req.candidate}
		h.pendingLease = &staffTunnelPendingLease{staffTunnelAdmission: admission, until: now.Add(staffTunnelPendingLeaseLifetime)}
	}
	if admission.enrollment != req.enrollment || admission.openNonce != req.nonce ||
		admission.fleet != req.fleet || admission.payload != req.payload || admission.candidate != req.candidate {
		return staffTunnelResponse{State: staffTunnelUnavailableState}
	}
	return staffTunnelLeaseResponse(req, "opened", admission.lease)
}

func (h *StaffTunnelHandler) applyRegistrationStatus(ctx context.Context, req staffTunnelRequest) staffTunnelResponse {
	unavailable := staffTunnelResponse{State: staffTunnelUnavailableState}
	retired := req.enrollment
	retired.Generation = req.retiredGeneration
	h.mu.Lock()
	if h.closed || ctx.Err() != nil {
		h.mu.Unlock()
		return unavailable
	}
	work := h.expireTimestampsLocked(h.now())
	state := h.registrationStateLocked(retired, req.lease)
	h.mu.Unlock()
	h.runRetireWork(work)
	if state == staffTunnelUnavailableState {
		return unavailable
	}
	return staffTunnelLeaseResponse(req, state, req.lease)
}

func (h *StaffTunnelHandler) registrationStateLocked(retired Enrollment, lease [staffTunnelKeyBytes]byte) string {
	if h.online != nil && h.online.lease == lease {
		if h.online.enrollment != retired {
			return staffTunnelUnavailableState
		}
		return "pending"
	}
	if h.pendingLease != nil && h.pendingLease.lease == lease {
		if h.pendingLease.enrollment != retired {
			return staffTunnelUnavailableState
		}
		return "pending"
	}
	if h.retiredLease.lease == lease && h.retiredLease.enrollment != retired {
		return staffTunnelUnavailableState
	}
	if h.registrationSettlingLocked() || (h.attempt != nil && h.attempt.enrollment == retired) {
		return "pending"
	}
	// Only a lease already issued by this process can pass Poll. An unknown lease
	// remains fenced across a restart. This answers whether it can still be used,
	// including when the original response was lost, without asserting signed Stop.
	return "expired"
}

func (h *StaffTunnelHandler) registrationSettlingLocked() bool {
	return h.reservations != 0 || h.pendingOutcomes != 0
}

func staffTunnelLeaseResponse(req staffTunnelRequest, state string, lease [staffTunnelKeyBytes]byte) staffTunnelResponse {
	resp := staffTunnelResponse{
		Protocol:          staffTunnelProtocol,
		State:             state,
		Lease:             hex.EncodeToString(lease[:]),
		Nonce:             hex.EncodeToString(req.nonce[:]),
		Binding:           hex.EncodeToString(req.enrollment.DeviceKeyHash[:]),
		Generation:        req.enrollment.Generation,
		RetiredGeneration: req.retiredGeneration,
	}
	if req.payload.Console() {
		resp.Payload = req.payload
		resp.CandidateSHA256 = hex.EncodeToString(req.candidate[:])
	}
	return resp
}

func sanitizeStaffTunnelLeaseResponse(req staffTunnelRequest, resp, unavailable staffTunnelResponse) staffTunnelResponse {
	var lease [staffTunnelKeyBytes]byte
	if !decodeMilepostHex(resp.Lease, lease[:]) || lease == ([staffTunnelKeyBytes]byte{}) {
		return unavailable
	}
	if req.op == "registration_open" {
		if resp.State != "opened" {
			return unavailable
		}
	} else if lease != req.lease || (resp.State != "pending" && resp.State != "expired") {
		return unavailable
	}
	expected := staffTunnelLeaseResponse(req, resp.State, lease)
	if resp != expected {
		return unavailable
	}
	return expected
}
